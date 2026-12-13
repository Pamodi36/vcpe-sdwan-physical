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
    # The generic job tests below patch run_stamp; ICMP selection is tested separately.
    settings_kwargs.setdefault("flow_active_probe", "stamp")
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


# --------------------------------------------------------------------------- ICMP / bandwidth

def _patch_probes(monkeypatch, *, iperf_kbps=50_000.0, iperf_delay=0.0, icmp_answers=True, tcp_answers=True):
    calls = {"icmp": [], "stamp": [], "iperf": [], "tcp": []}

    async def fake_icmp(destination, interface, **kwargs):
        calls["icmp"].append((destination, interface, kwargs))
        from app.probes.icmp import IcmpResult
        if not icmp_answers:
            return IcmpResult(loss_percent=100.0, sent=kwargs["count"], received=0,
                              error="no ICMP echo replies received")
        return IcmpResult(latency_ms=20.0, jitter_ms=1.0, loss_percent=0.0, rtt_ms=20.0,
                          sent=kwargs["count"], received=kwargs["count"])

    async def fake_tcp(destination, port, interface, **kwargs):
        calls["tcp"].append((destination, port, interface, kwargs))
        from app.probes.tcp import TcpResult
        if not tcp_answers:
            return TcpResult(loss_percent=100.0, port=port, sent=kwargs["count"], received=0,
                             error=f"no answer to TCP connects on port {port}")
        return TcpResult(latency_ms=12.0, jitter_ms=0.5, loss_percent=0.0, rtt_ms=12.0, port=port,
                         sent=kwargs["count"], received=kwargs["count"])

    async def fake_stamp(destination, interface, **kwargs):
        calls["stamp"].append((destination, interface, kwargs))
        return _ok_stamp()

    async def fake_iperf(target, interface, source_ip, **kwargs):
        calls["iperf"].append((target, interface))
        await asyncio.sleep(iperf_delay)
        return IperfResult(iperf_kbps)

    monkeypatch.setattr(jobs_module, "run_icmp", fake_icmp)
    monkeypatch.setattr(jobs_module, "run_stamp", fake_stamp)
    monkeypatch.setattr(jobs_module, "run_iperf3", fake_iperf)
    monkeypatch.setattr(jobs_module, "run_tcp_connect", fake_tcp)
    return calls


def test_underlay_flow_uses_icmp_towards_real_destination(monkeypatch):
    # Pamodi's lab classes: flow 260 -> 8.8.8.8/32. 8.8.8.8 never answers STAMP.
    calls = _patch_probes(monkeypatch)

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="icmp")
        await manager.start_flow(_flow(flow_id="260", destination_ip="8.8.8.8", probe_tools=["passive", "stamp"]))
        await manager.start_tunnel(_tunnel(probe_tools=["stamp"]))
        await _wait_for(lambda: len(writer.samples) >= 2)
        await manager.stop_all()
        return writer.samples

    samples = asyncio.run(scenario())
    assert calls["icmp"][0][:2] == ("8.8.8.8", "ens5")
    # The WAN source address selects the Forwarder's per-WAN routing table.
    assert calls["icmp"][0][2]["source_ip"] == "203.0.113.10"
    assert [c[0] for c in calls["stamp"]] == ["10.200.0.2"]  # tunnels keep STAMP
    assert calls["stamp"][0][2]["source_ip"] is None  # a tunnel needs no source rule
    flow_sample = next(s for kind, _, s in samples if kind == "flow")
    assert flow_sample.metric_source.startswith("icmp")
    assert flow_sample.latency_ms == 20.0 and flow_sample.loss_percent == 0.0


def test_icmp_windows_are_paced_for_internet_hosts(monkeypatch):
    calls = _patch_probes(monkeypatch)

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="icmp", icmp_max_probe_count=100, icmp_min_spacing_ms=100)
        # A violated SLO puts the job in CRITICAL: 2000 probes at 5 ms for STAMP.
        await manager.start_flow(_flow(destination_ip="8.8.8.8", slo={"max_latency_ms": 5}))
        await _wait_for(lambda: len(calls["icmp"]) >= 2)
        await manager.stop_all()

    asyncio.run(scenario())
    critical = calls["icmp"][1][2]
    assert critical["count"] == 100 and critical["spacing_ms"] == 100


def test_flow_bandwidth_goes_to_peer_cpe_not_to_destination(monkeypatch):
    calls = _patch_probes(monkeypatch)

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="icmp", bandwidth_targets={"UPL1": "192.0.2.20"})
        await manager.start_flow(_flow(destination_ip="8.8.8.8", slo={"min_bandwidth_kbps": 15000}))
        await _wait_for(lambda: calls["iperf"])
        await _wait_for(lambda: any(s.available_bandwidth_kbps for _, _, s in writer.samples))
        await manager.stop_all()

    asyncio.run(scenario())
    assert calls["iperf"][0] == ("192.0.2.20", "ens5")


def test_flow_bandwidth_without_target_is_reported_not_sent_to_internet(monkeypatch):
    calls = _patch_probes(monkeypatch)

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="icmp")
        await manager.start_flow(_flow(destination_ip="8.8.8.8", slo={"min_bandwidth_kbps": 15000}))
        await _wait_for(lambda: writer.samples)
        view = (await manager.list_jobs())[0]
        await manager.stop_all()
        return view

    view = asyncio.run(scenario())
    assert calls["iperf"] == []
    assert "BANDWIDTH_TARGETS_JSON" in view.last_error


def test_flows_on_same_wan_share_one_bandwidth_test(monkeypatch):
    # Flows 259 and 260 both use UPL1: one iperf3 test serves both.
    calls = _patch_probes(monkeypatch, iperf_delay=0.2)

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="icmp", bandwidth_targets={"default": "192.0.2.20"})
        for flow_id in ("259", "260"):
            await manager.start_flow(_flow(flow_id=flow_id, destination_ip="8.8.8.8", slo={"min_bandwidth_kbps": 1}))
        await _wait_for(lambda: sum(1 for _, _, s in writer.samples if s.metric_source and "iperf3" in s.metric_source) >= 2)
        await manager.stop_all()
        return [s.metric_source for _, _, s in writer.samples if s.metric_source and "iperf3" in s.metric_source]

    sources = asyncio.run(scenario())
    assert len(calls["iperf"]) == 1
    assert "iperf3-shared" in sources


def test_flow_active_probe_stamp_keeps_previous_behaviour(monkeypatch):
    calls = _patch_probes(monkeypatch)

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="stamp")
        await manager.start_flow(_flow(destination_ip="192.0.2.20"))
        await _wait_for(lambda: writer.samples)
        await manager.stop_all()

    asyncio.run(scenario())
    assert calls["icmp"] == [] and calls["stamp"]


def test_flow_probe_without_wan_address_runs_unbound_and_reports_why(monkeypatch):
    calls = _patch_probes(monkeypatch)

    async def no_address(interface):
        raise RuntimeError(f"interface {interface} has no IPv4 address")

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="icmp")
        manager.resolver.get_ipv4_address = no_address
        await manager.start_flow(_flow(destination_ip="8.8.8.8", wan_link="UPL2"))
        await _wait_for(lambda: writer.samples)
        issues = await manager.issues()
        await manager.stop_all()
        return issues

    issues = asyncio.run(scenario())
    assert calls["icmp"][0][1] == "ens6" and calls["icmp"][0][2]["source_ip"] is None
    assert "source address of ens6" in issues[0]["issue"]


def test_flow_stamp_probe_also_uses_the_wan_source(monkeypatch):
    calls = _patch_probes(monkeypatch)

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="stamp")
        await manager.start_flow(_flow(destination_ip="192.0.2.20"))
        await _wait_for(lambda: writer.samples)
        await manager.stop_all()

    asyncio.run(scenario())
    assert calls["stamp"][0][2]["source_ip"] == "203.0.113.10"


def test_issues_are_listed_and_summary_line_is_readable(monkeypatch):
    async def dead_icmp(destination, interface, **kwargs):
        from app.probes.icmp import IcmpResult
        return IcmpResult(loss_percent=100.0, sent=kwargs["count"], received=0, error="no ICMP echo replies received")

    monkeypatch.setattr(jobs_module, "run_icmp", dead_icmp)

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="icmp", flow_tcp_fallback=False)
        await manager.start_flow(_flow(destination_ip="8.8.8.8"))
        await _wait_for(lambda: writer.samples)
        issues = await manager.issues()
        counts = await manager.counts()
        await manager.stop_all()
        return issues, counts, writer.samples[0][2]

    issues, counts, sample = asyncio.run(scenario())
    assert counts["with_issues"] == 1
    assert issues[0]["job"] == "flow:257:UPL1" and "no ICMP echo replies" in issues[0]["issue"]
    line = jobs_module._summary(sample)
    assert "loss=100%" in line and "latency=-" in line and "probes=0/" in line


def test_host_that_drops_ping_is_measured_with_tcp_connects(monkeypatch):
    # Lab flow 259: 131.175.187.72 drops ping but answers TCP 443/80. Without the
    # fallback the Agent saw both WANs at 100 % loss ("down").
    calls = _patch_probes(monkeypatch, icmp_answers=False, tcp_answers=True)

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="icmp")
        await manager.start_flow(_flow(flow_id="259", destination_ip="131.175.187.72"))
        await _wait_for(lambda: len(writer.samples) >= 3)
        issues = await manager.issues()
        await manager.stop_all()
        return writer.samples, issues

    samples, issues = asyncio.run(scenario())
    first = samples[0][2]
    assert first.metric_source == "tcp" and first.loss_percent == 0.0 and first.latency_ms == 12.0
    assert calls["tcp"][0][:3] == ("131.175.187.72", 443, "ens5")
    assert calls["tcp"][0][3]["source_ip"] == "203.0.113.10"
    assert issues == []  # the silent ICMP is expected, not an issue
    # ICMP ran once; later windows go straight to TCP until icmp_recheck_sec.
    assert len(calls["icmp"]) == 1 and len(calls["tcp"]) >= 3


def test_dead_path_fails_both_probes_and_reports_full_loss(monkeypatch):
    calls = _patch_probes(monkeypatch, icmp_answers=False, tcp_answers=False)

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="icmp")
        await manager.start_flow(_flow(destination_ip="8.8.8.8"))
        await _wait_for(lambda: len(writer.samples) >= 2)
        issues = await manager.issues()
        await manager.stop_all()
        return writer.samples, issues

    samples, issues = asyncio.run(scenario())
    assert all(s[2].loss_percent == 100.0 and s[2].metric_source == "icmp" for s in samples)
    assert "no ICMP echo replies" in issues[0]["issue"] and "no answer to TCP" in issues[0]["issue"]
    assert len(calls["icmp"]) >= 2  # no TCP-only shortcut while nothing answers


def test_tcp_probe_uses_the_traffic_class_port(monkeypatch):
    calls = _patch_probes(monkeypatch, icmp_answers=False)

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="icmp")
        await manager.start_flow(_flow(flow_filter={"protocol": "tcp", "dst_port": 8443}))
        await _wait_for(lambda: writer.samples)
        await manager.stop_all()

    asyncio.run(scenario())
    assert calls["tcp"][0][1] == 8443


def test_tcp_fallback_can_be_disabled(monkeypatch):
    calls = _patch_probes(monkeypatch, icmp_answers=False)

    async def scenario():
        manager, writer, _ = _manager(flow_active_probe="icmp", flow_tcp_fallback=False)
        await manager.start_flow(_flow())
        await _wait_for(lambda: writer.samples)
        await manager.stop_all()

    asyncio.run(scenario())
    assert calls["tcp"] == []
