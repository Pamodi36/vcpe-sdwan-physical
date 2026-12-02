from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Literal

from pydantic import ValidationError

from .clock_sync import ClockSyncChecker
from .influx import InfluxWriter
from .interface_resolver import InterfaceResolutionError, InterfaceResolver
from .job_store import JobStore
from .models import (
    FlowMonitoringRequest,
    JobView,
    MetricSample,
    PassiveSnapshot,
    TunnelMonitoringRequest,
)
from .passive_tcp import PassiveManager
from .probes import run_iperf3
from .rule_engine import RuleEngine
from .settings import Settings
from .stamp import run_stamp

LOG = logging.getLogger(__name__)

JobType = Literal["flow", "tunnel"]


@dataclass(slots=True)
class JobHandle:
    job_type: JobType
    key: str
    interface: str
    request: FlowMonitoringRequest | TunnelMonitoringRequest
    task: asyncio.Task
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    run_count: int = 0
    consecutive_failures: int = 0
    last_run_at: datetime | None = None
    last_error: str | None = None
    last_sample: MetricSample | None = None
    last_passive: PassiveSnapshot | None = None
    state: str = "starting"
    last_compliance_mono: float | None = None
    last_bandwidth_mono: float | None = None

    @property
    def uses_passive(self) -> bool:
        return "passive" in self.request.probe_tools


class JobManager:
    def __init__(
        self,
        settings: Settings,
        resolver: InterfaceResolver,
        writer: InfluxWriter,
        passive: PassiveManager,
        clock_checker: ClockSyncChecker,
        store: JobStore | None = None,
    ) -> None:
        self.settings = settings
        self.resolver = resolver
        self.writer = writer
        self.passive = passive
        self.clock_checker = clock_checker
        self.store = store
        self.rule_engine = RuleEngine()
        self._jobs: dict[str, JobHandle] = {}
        self._lock = asyncio.Lock()
        self._lifecycle_lock = asyncio.Lock()
        # iperf3 tests are serialized: an iperf3 server accepts one client at a time,
        # and parallel tests would saturate the links that STAMP is measuring.
        self._bandwidth_lock = asyncio.Lock()
        self._bandwidth_running_since: float | None = None
        self._bandwidth_windows: deque[tuple[float, float]] = deque(maxlen=64)

    @staticmethod
    def flow_key(flow_id: str, wan_link: str) -> str:
        return f"flow:{flow_id}:{wan_link}"

    @staticmethod
    def tunnel_key(tunnel_id: str) -> str:
        return f"tunnel:{tunnel_id}"

    # ------------------------------------------------------------------ lifecycle

    async def start_flow(self, request: FlowMonitoringRequest, *, require_interface: bool = True) -> tuple[JobHandle, bool]:
        interface = self.resolver.resolve_wan(request.wan_link, require_present=require_interface)
        return await self._start("flow", self.flow_key(request.flow_id, request.wan_link), interface, request)

    async def start_tunnel(self, request: TunnelMonitoringRequest, *, require_interface: bool = True) -> tuple[JobHandle, bool]:
        interface = self.resolver.resolve_tunnel(request.tunnel_id, require_present=require_interface)
        return await self._start("tunnel", self.tunnel_key(request.tunnel_id), interface, request)

    async def _start(self, job_type: JobType, key: str, interface: str, request) -> tuple[JobHandle, bool]:
        async with self._lifecycle_lock:
            async with self._lock:
                previous = self._jobs.get(key)
            if (
                previous is not None
                and not previous.task.done()
                and previous.request == request
                and previous.interface == interface
            ):
                # Agent startup reconciliation may re-POST identical desired state.
                return previous, False
            # Keep the passive observer while a job is replaced: releasing it here
            # would throw away the capture history the new job is about to use.
            updated = await self._stop_key(key, missing_ok=True, forget=False, release_passive=False)
            task = asyncio.create_task(self._worker(key, request, interface), name=f"monitor-{key}")
            handle = JobHandle(job_type, key, interface, request, task)
            async with self._lock:
                self._jobs[key] = handle
            if previous is not None and previous.interface != interface:
                await self._release_passive_if_unused(previous.interface)
            if self.store is not None:
                self.store.save(key, job_type, request.model_dump(mode="json"))
            return handle, updated

    async def restore(self) -> int:
        """Restart the jobs persisted before the last shutdown."""
        if self.store is None:
            return 0
        restored = 0
        for key, record in self.store.load().items():
            try:
                if record["job_type"] == "flow":
                    await self.start_flow(FlowMonitoringRequest.model_validate(record["request"]), require_interface=False)
                else:
                    await self.start_tunnel(TunnelMonitoringRequest.model_validate(record["request"]), require_interface=False)
                restored += 1
            except (ValidationError, InterfaceResolutionError, KeyError) as exc:
                LOG.error("Dropping persisted monitoring job %s: %s", key, exc)
                self.store.delete(key)
        if restored:
            LOG.info("Restored %s persisted monitoring job(s)", restored)
        return restored

    async def stop_flow(self, flow_id: str, wan_link: str) -> bool:
        async with self._lifecycle_lock:
            return await self._stop_key(self.flow_key(flow_id, wan_link), missing_ok=False, forget=True)

    async def stop_tunnel(self, tunnel_id: str) -> bool:
        async with self._lifecycle_lock:
            return await self._stop_key(self.tunnel_key(tunnel_id), missing_ok=False, forget=True)

    async def _stop_key(self, key: str, *, missing_ok: bool, forget: bool, release_passive: bool = True) -> bool:
        """Called while the lifecycle lock is held; must not reacquire that lock.

        ``forget`` removes the job from persistent storage (explicit DELETE by the
        Agent). Shutdown and job replacement keep it.
        """
        async with self._lock:
            handle = self._jobs.pop(key, None)
        if forget and self.store is not None:
            self.store.delete(key)
        if handle is None:
            if missing_ok:
                return False
            raise KeyError(key)
        if handle.task.done():
            try:
                handle.task.result()
            except asyncio.CancelledError:
                pass
            except Exception:
                LOG.exception("Monitoring job %s had previously failed", key)
        else:
            handle.task.cancel()
            try:
                await handle.task
            except asyncio.CancelledError:
                pass
            except Exception:
                LOG.exception("Monitoring job %s failed while stopping", key)
        if release_passive:
            await self._release_passive_if_unused(handle.interface)
        return True

    async def _release_passive_if_unused(self, interface: str) -> None:
        async with self._lock:
            still_used = any(h.interface == interface and h.uses_passive for h in self._jobs.values())
        if not still_used:
            await asyncio.to_thread(self.passive.release, interface)

    async def stop_all(self) -> None:
        async with self._lifecycle_lock:
            async with self._lock:
                keys = list(self._jobs)
            for key in keys:
                await self._stop_key(key, missing_ok=True, forget=False)

    # ------------------------------------------------------------------ views

    async def list_jobs(self) -> list[JobView]:
        async with self._lock:
            handles = list(self._jobs.values())
        return [self._view(handle) for handle in handles]

    async def counts(self) -> dict[str, int]:
        async with self._lock:
            handles = list(self._jobs.values())
        return {
            "total": len(handles),
            "flows": sum(handle.job_type == "flow" for handle in handles),
            "tunnels": sum(handle.job_type == "tunnel" for handle in handles),
            "failing": sum(handle.state == "error" for handle in handles),
        }

    def _view(self, handle: JobHandle) -> JobView:
        return JobView(
            job_type=handle.job_type,
            job_key=handle.key,
            interface=handle.interface,
            destination_ip=handle.request.destination_ip,
            bandwidth_destination_ip=handle.request.bandwidth_destination_ip,
            probe_tools=list(handle.request.probe_tools),
            interval_sec=handle.request.interval_sec,
            state=handle.state,
            started_at=handle.started_at,
            run_count=handle.run_count,
            consecutive_failures=handle.consecutive_failures,
            last_run_at=handle.last_run_at,
            last_error=handle.last_error,
            last_sample=handle.last_sample,
            last_passive=handle.last_passive,
        )

    # ------------------------------------------------------------------ worker

    async def _worker(self, key: str, request, interface: str) -> None:
        """Fixed-rate measurement loop that survives errors of individual runs.

        A run starts every ``interval_sec`` (or right after the previous one, with a
        short gap, when a run takes longer than the interval). An exception in one
        run is recorded and the job continues: interfaces are recreated by the
        Forwarder, InfluxDB restarts, capture threads die - none of these may stop
        monitoring permanently.
        """
        loop = asyncio.get_running_loop()
        is_flow = isinstance(request, FlowMonitoringRequest)
        if not self.settings.run_probe_immediately:
            await asyncio.sleep(request.interval_sec)
        while True:
            started = loop.time()
            try:
                await self._run_once(key, request, interface, is_flow=is_flow)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                LOG.exception("Monitoring job %s run failed", key)
                async with self._lock:
                    handle = self._jobs.get(key)
                    if handle is not None and handle.task is asyncio.current_task():
                        handle.state = "error"
                        handle.consecutive_failures += 1
                        handle.last_error = f"execution: {type(exc).__name__}: {exc}"
            elapsed = loop.time() - started
            await asyncio.sleep(max(self.settings.run_min_gap_sec, request.interval_sec - elapsed))

    async def _run_once(
        self,
        key: str,
        request: FlowMonitoringRequest | TunnelMonitoringRequest,
        interface: str,
        *,
        is_flow: bool,
    ) -> None:
        async with self._lock:
            handle = self._jobs.get(key)
            if handle is None:
                return
            last_sample = handle.last_sample
            last_compliance = handle.last_compliance_mono
            last_bandwidth = handle.last_bandwidth_mono

        flow_filter = request.flow_filter if isinstance(request, FlowMonitoringRequest) else None
        errors: list[str] = []
        # ICMP/UDP have no TCP passive measurements; do not interpret other TCP
        # packets as evidence for those classes.
        if "passive" in request.probe_tools and (flow_filter is None or flow_filter.protocol in {"tcp", "any"}):
            passive = await asyncio.to_thread(
                self.passive.snapshot, interface,
                request.adaptive.passive_window_sec, flow_filter,
            )
            if passive.error:
                errors.append(f"passive: {passive.error}")
        else:
            passive = PassiveSnapshot()

        now_mono = time.monotonic()
        decision = self.rule_engine.decide(
            passive=passive,
            last_sample=last_sample,
            slo=request.slo,
            policy=request.adaptive,
            seconds_since_compliance=None if last_compliance is None else now_mono - last_compliance,
            seconds_since_bandwidth=None if last_bandwidth is None else now_mono - last_bandwidth,
            iperf_requested="iperf3" in request.probe_tools,
        )

        sample = MetricSample(
            measurement_state=decision.state,
            latency_basis=self.settings.latency_basis,
            passive_tcp_packets=passive.tcp_packets,
            passive_tcp_data_segments=passive.tcp_data_segments,
            passive_retransmissions=passive.retransmissions,
            passive_retransmission_percent=passive.retransmission_percent,
            passive_rtt_ms=passive.passive_rtt_ms,
        )
        sources: list[str] = []

        if "stamp" in request.probe_tools and self.settings.stamp_enabled:
            stamp_started = time.monotonic()
            stamp_result = await run_stamp(
                request.destination_ip,
                interface,
                settings=self.settings,
                clock_checker=self.clock_checker,
                count=decision.probe_count,
                spacing_ms=decision.spacing_ms,
            )
            _apply_stamp(sample, stamp_result)
            sample.bandwidth_test_overlap = self._bandwidth_overlaps(stamp_started, time.monotonic())
            sources.append("stamp")
            if stamp_result.error:
                errors.append(f"stamp: {stamp_result.error}")

        # Passive RTT is an operational fallback (same basis as latency_ms). TCP
        # retransmissions are not converted into packet loss; STAMP remains the
        # active loss measurement source.
        if sample.latency_ms is None and passive.passive_rtt_ms is not None:
            scale = 0.5 if self.settings.latency_basis == "half_rtt" else 1.0
            sample.latency_ms = round(passive.passive_rtt_ms * scale, 3)
            sources.append("passive-tcp")

        sample.metric_source = "+".join(dict.fromkeys(sources)) or "passive-tcp"
        # The sample describes the window that just ended. It is written before any
        # iperf3 test: waiting for the (serialized) bandwidth test of other jobs must
        # not delay - or make stale - the delay/loss metrics the Agent steers on.
        sample.timestamp = datetime.now(timezone.utc)
        wrote_any = False
        if sample.has_any_metric():
            errors.extend(await self._write(key, request, sample, is_flow=is_flow))
            wrote_any = True

        # Bandwidth is sampled independently and less frequently than STAMP, and
        # written as its own point.
        ran_bandwidth = False
        if decision.run_bandwidth:
            bandwidth = MetricSample(
                measurement_state=decision.state,
                metric_source="iperf3",
                latency_basis=self.settings.latency_basis,
            )
            target = request.bandwidth_destination_ip or request.destination_ip
            async with self._bandwidth_lock:
                self._bandwidth_running_since = time.monotonic()
                try:
                    source_ip = await self.resolver.get_ipv4_address(interface)
                    iperf_result = await run_iperf3(
                        target,
                        interface,
                        source_ip,
                        port=self.settings.iperf_port,
                        duration_sec=self.settings.iperf_duration_sec,
                        timeout_sec=self.settings.iperf_process_timeout_sec,
                        bind_device=self.settings.iperf_bind_device,
                        parallel_streams=self.settings.iperf_parallel_streams,
                    )
                    bandwidth.available_bandwidth_kbps = iperf_result.available_bandwidth_kbps
                    if iperf_result.error:
                        errors.append(f"iperf3: {iperf_result.error}")
                except Exception as exc:
                    errors.append(f"iperf3: {exc}")
                finally:
                    self._bandwidth_windows.append((self._bandwidth_running_since, time.monotonic()))
                    self._bandwidth_running_since = None
                    ran_bandwidth = True
            if bandwidth.available_bandwidth_kbps is not None:
                bandwidth.timestamp = datetime.now(timezone.utc)
                errors.extend(await self._write(key, request, bandwidth, is_flow=is_flow))
                wrote_any = True
                sample.available_bandwidth_kbps = bandwidth.available_bandwidth_kbps
                sample.metric_source = "+".join(dict.fromkeys([*sources, "iperf3"]))
            elif last_sample is not None:
                # Keep showing the previous bandwidth estimate in the job view.
                sample.available_bandwidth_kbps = last_sample.available_bandwidth_kbps
        elif last_sample is not None:
            sample.available_bandwidth_kbps = last_sample.available_bandwidth_kbps

        if not wrote_any:
            errors.append("no metrics produced")

        async with self._lock:
            handle = self._jobs.get(key)
            if handle is not None:
                handle.run_count += 1
                handle.last_run_at = sample.timestamp
                handle.last_sample = sample
                handle.last_passive = passive
                handle.last_error = "; ".join(errors) if errors else None
                handle.state = decision.state
                handle.consecutive_failures = 0
                if decision.state in {"VERIFY", "CRITICAL"}:
                    handle.last_compliance_mono = time.monotonic()
                if ran_bandwidth:
                    handle.last_bandwidth_mono = time.monotonic()

        if errors:
            LOG.warning("Monitoring job %s completed with issues: %s", key, "; ".join(errors))
        else:
            LOG.info("Monitoring job %s wrote sample %s", key, sample.model_dump(mode="json"))

    async def _write(self, key: str, request, sample: MetricSample, *, is_flow: bool) -> list[str]:
        if is_flow:
            write: Callable[[], bool] = lambda: self.writer.write_flow(request, sample)
        else:
            write = lambda: self.writer.write_tunnel(request, sample)
        try:
            if not await asyncio.to_thread(write):
                return ["influx: writer disabled or no sample persisted"]
        except Exception as exc:
            LOG.exception("InfluxDB write failed for %s", key)
            return [f"influx: {exc}"]
        return []

    def _bandwidth_overlaps(self, start: float, end: float) -> bool:
        running_since = self._bandwidth_running_since
        if running_since is not None and running_since <= end:
            return True
        return any(b_start <= end and b_end >= start for b_start, b_end in self._bandwidth_windows)


def _apply_stamp(sample: MetricSample, result) -> None:
    sample.latency_ms = result.latency_ms
    sample.jitter_ms = result.jitter_ms
    sample.loss_percent = result.loss_percent
    sample.forward_delay_ms = result.forward_delay_ms
    sample.reverse_delay_ms = result.reverse_delay_ms
    sample.rtt_ms = result.rtt_ms
    sample.rtt_min_ms = result.rtt_min_ms
    sample.rtt_p95_ms = result.rtt_p95_ms
    sample.rtt_max_ms = result.rtt_max_ms
    sample.forward_jitter_ms = result.forward_jitter_ms
    sample.reverse_jitter_ms = result.reverse_jitter_ms
    sample.round_trip_loss_percent = result.round_trip_loss_percent
    sample.forward_loss_percent = result.forward_loss_percent
    sample.reverse_loss_percent = result.reverse_loss_percent
    sample.unattributed_loss_count = result.unattributed_loss_count
    sample.duplicate_count = result.duplicates
    sample.one_way_valid = result.one_way_valid
    sample.clock_error_ms = result.clock_error_ms
    sample.active_probe_count = result.sent
    sample.received_probe_count = result.received
    sample.clock_synchronized = result.clock_synchronized
