"""JobManager tests with fake probes, writer, resolver and passive manager."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest

import app.jobs as jobs_module
from app.clock_sync import ClockSyncChecker
from app.job_store import JobStore
from app.jobs import JobManager
from app.models import FlowMonitoringRequest, PassiveSnapshot, TunnelMonitoringRequest
from app.probes.iperf3 import IperfResult
from app.settings import Settings
from app.stamp import StampResult


class FakeResolver:
    def resolve_wan(self, wan_link, *, require_present=True):
        return {"UPL1": "ens5", "UPL2": "ens6"}.get(wan_link, wan_link)

    def resolve_tunnel(self, tunnel_id, *, require_present=True):
        return tunnel_id

    async def get_ipv4_address(self, interface):
        return "203.0.113.10"


class FakeWriter:
    def __init__(self):
        self.samples = []

    def write_flow(self, request, sample):
        self.samples.append(("flow", request.flow_id, sample))
        return True

    def write_tunnel(self, request, sample):
        self.samples.append(("tunnel", request.tunnel_id, sample))
        return True


class FakePassive:
    def __init__(self):
        self.released = []

    def snapshot(self, interface, window_sec, flow_filter=None):
        return PassiveSnapshot(tcp_packets=500)

    def release(self, interface):
        self.released.append(interface)


def _manager(store=None, **settings_kwargs) -> tuple[JobManager, FakeWriter, FakePassive]:
    settings = Settings(stamp_clock_sync_check=False, run_min_gap_sec=0.01, **settings_kwargs)
    writer = FakeWriter()
    passive = FakePassive()
    manager = JobManager(settings, FakeResolver(), writer, passive, ClockSyncChecker(settings), store)
    return manager, writer, passive


def _ok_stamp(**overrides) -> StampResult:
    values = dict(latency_ms=12.0, jitter_ms=0.5, loss_percent=0.0, rtt_ms=12.0, sent=10, received=10)
    values.update(overrides)
    return StampResult(**values)


async def _wait_for(predicate, timeout=5.0):
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not reached")
        await asyncio.sleep(0.02)


def _flow(**kwargs) -> FlowMonitoringRequest:
    base = dict(flow_id="257", wan_link="UPL1", destination_ip="198.51.100.1", interval_sec=1)
    base.update(kwargs)
    return FlowMonitoringRequest(**base)


def _tunnel(name="wg-upl1-upl1", **kwargs) -> TunnelMonitoringRequest:
    base = dict(tunnel_id=name, destination_ip="10.200.0.2", interval_sec=1)
    base.update(kwargs)
    return TunnelMonitoringRequest(**base)


def test_worker_survives_a_failing_run(monkeypatch):
    # Regression: any exception ended the job task for good ("failed") until the
    # Agent happened to POST the job again.
    calls = {"n": 0}

    async def flaky_stamp(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("interface wg0 disappeared")
        return _ok_stamp()

    monkeypatch.setattr(jobs_module, "run_stamp", flaky_stamp)

    async def scenario():
        manager, writer, _ = _manager()
        await manager.start_flow(_flow(probe_tools=["stamp"]))
        await _wait_for(lambda: writer.samples)
        view = (await manager.list_jobs())[0]
        await manager.stop_all()
        return view

    view = asyncio.run(scenario())
    assert calls["n"] >= 2
    assert view.state != "error"
    assert view.consecutive_failures == 0


def test_sample_timestamp_marks_end_of_window(monkeypatch):
    async def slow_stamp(*args, **kwargs):
        await asyncio.sleep(0.3)
        return _ok_stamp()

    monkeypatch.setattr(jobs_module, "run_stamp", slow_stamp)

    async def scenario():
        manager, writer, _ = _manager()
        started = datetime.now(timezone.utc)
        await manager.start_flow(_flow(probe_tools=["stamp"]))
        await _wait_for(lambda: writer.samples)
        await manager.stop_all()
        return started, writer.samples[0][2]

    started, sample = asyncio.run(scenario())
    assert (sample.timestamp - started).total_seconds() >= 0.3
    assert sample.latency_basis == "rtt"


def test_iperf3_tests_never_run_concurrently(monkeypatch):
    state = {"running": 0, "max": 0, "calls": 0}

    async def fake_iperf(*args, **kwargs):
        state["running"] += 1
        state["calls"] += 1
        state["max"] = max(state["max"], state["running"])
        await asyncio.sleep(0.2)
        state["running"] -= 1
        return IperfResult(50_000.0)

    async def fast_stamp(*args, **kwargs):
        return _ok_stamp()

    monkeypatch.setattr(jobs_module, "run_iperf3", fake_iperf)
    monkeypatch.setattr(jobs_module, "run_stamp", fast_stamp)

    async def scenario():
        manager, writer, _ = _manager()
        for name in ("wg-a", "wg-b", "wg-c"):
            await manager.start_tunnel(_tunnel(name, probe_tools=["stamp", "iperf3"]))
        await _wait_for(lambda: state["calls"] >= 3)
        await manager.stop_all()

    asyncio.run(scenario())
    assert state["max"] == 1


def test_stamp_window_overlapping_iperf3_is_flagged(monkeypatch):
    async def fake_iperf(*args, **kwargs):
        await asyncio.sleep(0.6)
        return IperfResult(50_000.0)

    async def stamp(*args, **kwargs):
        await asyncio.sleep(0.2)
        return _ok_stamp()

    monkeypatch.setattr(jobs_module, "run_iperf3", fake_iperf)
    monkeypatch.setattr(jobs_module, "run_stamp", stamp)

    async def scenario():
        manager, writer, _ = _manager()
        await manager.start_tunnel(_tunnel("wg-load", probe_tools=["iperf3"]))
        await asyncio.sleep(0.05)
        await manager.start_tunnel(_tunnel("wg-measured", probe_tools=["stamp"]))
        await _wait_for(lambda: any(name == "wg-measured" for _, name, _ in writer.samples))
        await manager.stop_all()
        return [s for _, name, s in writer.samples if name == "wg-measured"][0]

    sample = asyncio.run(scenario())
    assert sample.bandwidth_test_overlap is True


def test_identical_repost_keeps_running_job(monkeypatch):
    monkeypatch.setattr(jobs_module, "run_stamp", lambda *a, **k: asyncio.sleep(0, _ok_stamp()))

    async def scenario():
        manager, _, _ = _manager()
        first, updated_first = await manager.start_flow(_flow(probe_tools=["stamp"]))
        second, updated_second = await manager.start_flow(_flow(probe_tools=["stamp"]))
        same = first is second
        third, updated_third = await manager.start_flow(_flow(probe_tools=["stamp"], interval_sec=2))
        await manager.stop_all()
        return same, updated_first, updated_second, updated_third, third is first

    same, u1, u2, u3, third_is_first = asyncio.run(scenario())
    assert same and u1 is False and u2 is False
    assert u3 is True and not third_is_first


def test_jobs_are_persisted_and_restored(tmp_path, monkeypatch):
    # Regression: a restart of vcpe-monitoring lost every job until the Agent
    # reconfigured them, so the Agent only saw stale metrics meanwhile.
    monkeypatch.setattr(jobs_module, "run_stamp", lambda *a, **k: asyncio.sleep(0, _ok_stamp()))

    async def scenario():
        store = JobStore(tmp_path)
        manager, _, _ = _manager(store)
        await manager.start_flow(_flow(probe_tools=["stamp"]))
        await manager.start_tunnel(_tunnel(probe_tools=["stamp"]))
        await manager.stop_all()  # container shutdown: jobs stay persisted

        restarted, _, _ = _manager(JobStore(tmp_path))
        restored = await restarted.restore()
        keys = sorted(job.job_key for job in await restarted.list_jobs())
        await restarted.stop_tunnel("wg-upl1-upl1")  # explicit DELETE forgets the job
        await restarted.stop_all()
        remaining = sorted(JobStore(tmp_path).load())
        return restored, keys, remaining

    restored, keys, remaining = asyncio.run(scenario())
    assert restored == 2
    assert keys == ["flow:257:UPL1", "tunnel:wg-upl1-upl1"]
    assert remaining == ["flow:257:UPL1"]


def test_corrupt_persisted_job_is_dropped(tmp_path):
    store = JobStore(tmp_path)
    store.save("flow:x:UPL1", "flow", {"flow_id": "x"})  # missing required fields

    async def scenario():
        manager, _, _ = _manager(JobStore(tmp_path))
        restored = await manager.restore()
        return restored, await manager.list_jobs()

    restored, jobs = asyncio.run(scenario())
    assert restored == 0 and jobs == []
    assert JobStore(tmp_path).load() == {}


def test_passive_observer_released_with_last_job(monkeypatch):
    monkeypatch.setattr(jobs_module, "run_stamp", lambda *a, **k: asyncio.sleep(0, _ok_stamp()))

    async def scenario():
        manager, _, passive = _manager()
        await manager.start_flow(_flow(flow_id="1", probe_tools=["passive", "stamp"]))
        await manager.start_flow(_flow(flow_id="2", probe_tools=["passive", "stamp"]))
        await manager.stop_flow("1", "UPL1")
        after_first = list(passive.released)
        await manager.stop_flow("2", "UPL1")
        return after_first, list(passive.released)

    after_first, after_second = asyncio.run(scenario())
    assert after_first == []
    assert after_second == ["ens5"]


def test_stop_unknown_job_raises_keyerror():
    async def scenario():
        manager, _, _ = _manager()
        with pytest.raises(KeyError):
            await manager.stop_tunnel("nope")

    asyncio.run(scenario())


def test_stamp_sample_is_written_before_slow_bandwidth_test(monkeypatch):
    # The delay/loss sample must reach InfluxDB without waiting for iperf3 (which is
    # serialized across jobs and can take several seconds); bandwidth follows as its
    # own point.
    async def slow_iperf(*args, **kwargs):
        await asyncio.sleep(0.8)
        return IperfResult(42_000.0)

    monkeypatch.setattr(jobs_module, "run_iperf3", slow_iperf)
    monkeypatch.setattr(jobs_module, "run_stamp", lambda *a, **k: asyncio.sleep(0, _ok_stamp()))

    async def scenario():
        manager, writer, _ = _manager()
        await manager.start_tunnel(_tunnel(probe_tools=["stamp", "iperf3"]))
        await _wait_for(lambda: len(writer.samples) >= 1)
        written_before_iperf_done = len(writer.samples)
        await _wait_for(lambda: len(writer.samples) >= 2)
        view = (await manager.list_jobs())[0]
        await manager.stop_all()
        return written_before_iperf_done, writer.samples[1][2], view

    written_first, bandwidth_point, view = asyncio.run(scenario())
    assert written_first == 1
    assert bandwidth_point.available_bandwidth_kbps == 42_000.0
    assert bandwidth_point.latency_ms is None and bandwidth_point.metric_source == "iperf3"
    assert view.last_sample.available_bandwidth_kbps == 42_000.0
    assert view.last_sample.latency_ms == 12.0
