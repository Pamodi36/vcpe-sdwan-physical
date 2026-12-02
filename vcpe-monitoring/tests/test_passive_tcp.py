"""Tests for the capture-independent TCP tracker and the passive manager."""
from __future__ import annotations

import pytest

from app.models import FlowFilter
from app.passive_tcp import TCP_ACK, TCP_RST, TCP_SYN, PassiveManager, TcpTracker

WAN_IP = "203.0.113.10"      # CPE WAN address after masquerade
SERVER = "198.51.100.20"     # Internet server
LAN_HOST = "10.0.1.15"       # LAN client (only visible before NAT)


def _seg(tracker, ts, src, dst, sport, dport, seq, ack, flags, payload, outgoing):
    return tracker.process(
        ts=ts, src=src, dst=dst, sport=sport, dport=dport, seq=seq, ack=ack,
        flags=flags, payload_len=payload, outgoing=outgoing,
    )


def test_upload_produces_wan_rtt_samples():
    tracker = TcpTracker()
    # Outbound data CPE->server at t=0, ACK from server at t=0.030 -> 30 ms WAN RTT.
    _seg(tracker, 100.000, WAN_IP, SERVER, 40000, 443, 1000, 1, TCP_ACK, 1400, True)
    event = _seg(tracker, 100.030, SERVER, WAN_IP, 443, 40000, 1, 2400, TCP_ACK, 0, False)
    assert event.rtt_ms == pytest.approx(30.0)


def test_download_does_not_report_lan_rtt():
    # Regression: inbound data + outbound ACK used to yield an RTT sample of ~1 ms,
    # which is the LAN client's RTT, not the WAN path.
    tracker = TcpTracker()
    _seg(tracker, 100.000, SERVER, WAN_IP, 443, 40000, 5000, 1, TCP_ACK, 1400, False)
    event = _seg(tracker, 100.001, WAN_IP, SERVER, 40000, 443, 1, 6400, TCP_ACK, 0, True)
    assert event.rtt_ms is None


def test_syn_synack_rtt_sample():
    tracker = TcpTracker()
    _seg(tracker, 50.0, WAN_IP, SERVER, 40001, 443, 7000, 0, TCP_SYN, 0, True)
    event = _seg(tracker, 50.025, SERVER, WAN_IP, 443, 40001, 9000, 7001, TCP_SYN | TCP_ACK, 0, False)
    assert event.rtt_ms == pytest.approx(25.0)


def test_karn_retransmitted_segment_gives_no_rtt_but_counts_retransmission():
    tracker = TcpTracker()
    _seg(tracker, 10.0, WAN_IP, SERVER, 40002, 443, 1000, 1, TCP_ACK, 1000, True)
    retrans = _seg(tracker, 10.5, WAN_IP, SERVER, 40002, 443, 1000, 1, TCP_ACK, 1000, True)
    ack = _seg(tracker, 10.52, SERVER, WAN_IP, 443, 40002, 1, 2000, TCP_ACK, 0, False)
    assert retrans.retransmission is True
    assert ack.rtt_ms is None


def test_cumulative_ack_uses_newest_segment_and_clears_older_ones():
    tracker = TcpTracker()
    _seg(tracker, 1.000, WAN_IP, SERVER, 40003, 443, 0, 1, TCP_ACK, 100, True)
    _seg(tracker, 1.010, WAN_IP, SERVER, 40003, 443, 100, 1, TCP_ACK, 100, True)
    event = _seg(tracker, 1.050, SERVER, WAN_IP, 443, 40003, 1, 200, TCP_ACK, 0, False)
    assert event.rtt_ms == pytest.approx(40.0)
    # Nothing left outstanding for this flow.
    again = _seg(tracker, 1.060, SERVER, WAN_IP, 443, 40003, 1, 200, TCP_ACK, 0, False)
    assert again.rtt_ms is None


def test_sequence_wraparound():
    tracker = TcpTracker()
    seq = 0xFFFFFF00
    _seg(tracker, 1.0, WAN_IP, SERVER, 40004, 443, seq, 1, TCP_ACK, 0x200, True)
    event = _seg(tracker, 1.02, SERVER, WAN_IP, 443, 40004, 1, (seq + 0x200) & 0xFFFFFFFF, TCP_ACK, 0, False)
    assert event.rtt_ms == pytest.approx(20.0)


def test_unknown_direction_never_produces_rtt():
    tracker = TcpTracker()
    _seg(tracker, 1.0, LAN_HOST, SERVER, 40005, 443, 0, 1, TCP_ACK, 100, None)
    event = _seg(tracker, 1.02, SERVER, LAN_HOST, 443, 40005, 1, 100, TCP_ACK, 0, None)
    assert event.rtt_ms is None


def test_rst_clears_outstanding_state():
    tracker = TcpTracker()
    _seg(tracker, 1.0, WAN_IP, SERVER, 40006, 443, 0, 1, TCP_ACK, 100, True)
    _seg(tracker, 1.01, SERVER, WAN_IP, 443, 40006, 1, 0, TCP_RST, 0, False)
    event = _seg(tracker, 1.02, SERVER, WAN_IP, 443, 40006, 1, 100, TCP_ACK, 0, False)
    assert event.rtt_ms is None


def test_lan_source_prefix_matches_masqueraded_traffic():
    # Regression: the Agent sends src_prefix=10.0.1.0/24, but on the WAN the source is
    # the masqueraded WAN address, so the old filter never matched anything.
    tracker = TcpTracker()
    for i in range(10):
        _seg(tracker, 100.0 + i * 0.1, WAN_IP, SERVER, 40010, 443, i * 100, 1, TCP_ACK, 100, True)
        _seg(tracker, 100.02 + i * 0.1, SERVER, WAN_IP, 443, 40010, 1, (i + 1) * 100, TCP_ACK, 0, False)
    flow_filter = FlowFilter(src_prefix="10.0.1.0/24", dst_prefix="198.51.100.0/24", protocol="tcp", dst_port=443)

    without_alias = tracker.snapshot(60, flow_filter, now=102.0)
    with_alias = tracker.snapshot(60, flow_filter, local_addrs={WAN_IP}, now=102.0)
    assert without_alias.tcp_packets == 0
    assert with_alias.tcp_packets == 20
    assert with_alias.tcp_data_segments == 10
    assert with_alias.rtt_samples == 10
    assert with_alias.passive_rtt_ms == pytest.approx(20.0, abs=0.01)


def test_filter_still_excludes_other_destinations():
    tracker = TcpTracker()
    _seg(tracker, 100.0, WAN_IP, "192.0.2.50", 40011, 80, 0, 1, TCP_ACK, 100, True)
    flow_filter = FlowFilter(src_prefix="10.0.1.0/24", dst_prefix="198.51.100.0/24", protocol="tcp")
    assert tracker.snapshot(60, flow_filter, local_addrs={WAN_IP}, now=101.0).tcp_packets == 0


def test_retransmission_percent():
    tracker = TcpTracker()
    for i in range(100):
        _seg(tracker, 10.0 + i * 0.01, WAN_IP, SERVER, 40012, 443, i * 10, 1, TCP_ACK, 10, True)
    for i in range(5):  # five retransmissions
        _seg(tracker, 12.0 + i * 0.01, WAN_IP, SERVER, 40012, 443, i * 10, 1, TCP_ACK, 10, True)
    snap = tracker.snapshot(60, None, now=13.0)
    assert snap.tcp_data_segments == 105
    assert snap.retransmissions == 5
    assert snap.retransmission_percent == pytest.approx(100 * 5 / 105, abs=1e-3)


def test_state_is_pruned():
    tracker = TcpTracker(state_timeout_sec=10.0)
    for i in range(50):
        _seg(tracker, 1.0 + i * 0.001, WAN_IP, SERVER, 41000 + i, 443, 0, 1, TCP_ACK, 10, True)
    _seg(tracker, 100.0, WAN_IP, SERVER, 50000, 443, 0, 1, TCP_ACK, 10, True)
    assert len(tracker._seen) == 1
    assert len(tracker._outstanding) == 1


class _FakeObserver:
    instances: list["_FakeObserver"] = []

    def __init__(self, interface: str, max_events: int) -> None:
        self.interface = interface
        self.started = False
        self.stopped = False
        self.alive = True
        _FakeObserver.instances.append(self)

    @property
    def running(self) -> bool:
        return self.started and self.alive and not self.stopped

    def start(self) -> None:
        if self.interface == "missing0":
            raise OSError("No such device")
        self.started = True

    def stop(self) -> None:
        self.stopped = True

    def snapshot(self, window_sec, flow_filter=None):
        from app.models import PassiveSnapshot

        return PassiveSnapshot(tcp_packets=1)


def test_manager_restarts_dead_observer_and_reports_errors():
    _FakeObserver.instances.clear()
    manager = PassiveManager(enabled=True, max_events=10, observer_factory=_FakeObserver)
    assert manager.snapshot("ens5", 10).tcp_packets == 1
    first = _FakeObserver.instances[0]
    first.alive = False  # capture thread died (interface recreated)
    assert manager.snapshot("ens5", 10).tcp_packets == 1
    assert len(_FakeObserver.instances) == 2 and first.stopped

    failed = manager.snapshot("missing0", 10)
    assert failed.tcp_packets == 0
    assert "No such device" in failed.error

    manager.release("ens5")
    assert _FakeObserver.instances[1].stopped
    assert manager.interfaces() == []
