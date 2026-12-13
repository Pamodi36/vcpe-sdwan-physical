"""End-to-end STAMP tests over the loopback interface.

A real StampReflector and run_stamp() exchange packets through a small UDP proxy that
drops or duplicates selected test packets, so the loss accounting is checked against
known ground truth. Requires root (SO_BINDTODEVICE); skipped otherwise.
"""
from __future__ import annotations

import asyncio
import os
import socket
import struct
import threading
import time

import pytest

from app.clock_sync import ClockSyncChecker
from app.settings import Settings
from app.stamp import StampReflector, run_stamp

pytestmark = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="SO_BINDTODEVICE requires root/CAP_NET_RAW",
)


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class LossyUdpProxy:
    """client <-> proxy:listen_port <-> reflector:upstream_port, per-client upstream socket."""

    def __init__(self, upstream_port: int, *, forward_drop=(), reverse_drop=(), reverse_duplicate=()):
        self.listen_port = _free_udp_port()
        self.upstream = ("127.0.0.1", upstream_port)
        self.forward_drop = set(forward_drop)
        self.reverse_drop = set(reverse_drop)
        self.reverse_duplicate = set(reverse_duplicate)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", self.listen_port))
        self._sock.settimeout(0.05)
        self._clients: dict[tuple, socket.socket] = {}
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=2)
        self._sock.close()
        for upstream in self._clients.values():
            upstream.close()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, client = self._sock.recvfrom(2048)
                upstream = self._clients.get(client)
                if upstream is None:
                    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    upstream.bind(("127.0.0.1", 0))
                    upstream.settimeout(0.0)
                    self._clients[client] = upstream
                seq = struct.unpack("!I", data[:4])[0]
                if seq not in self.forward_drop:
                    upstream.sendto(data, self.upstream)
            except socket.timeout:
                pass
            for client, upstream in list(self._clients.items()):
                while True:
                    try:
                        data, _ = upstream.recvfrom(2048)
                    except (BlockingIOError, socket.timeout):
                        break
                    sender_seq = struct.unpack("!I", data[24:28])[0]
                    if sender_seq in self.reverse_drop:
                        continue
                    self._sock.sendto(data, client)
                    if sender_seq in self.reverse_duplicate:
                        self._sock.sendto(data, client)


@pytest.fixture()
def reflector():
    port = _free_udp_port()
    settings = Settings(stamp_port=port, stamp_clock_sync_check=False)
    checker = ClockSyncChecker(settings)
    instance = StampReflector(settings, checker)
    asyncio.run(instance.start())
    assert instance.running, instance.last_error
    yield instance
    instance.stop()


def _sender_settings(port: int) -> tuple[Settings, ClockSyncChecker]:
    settings = Settings(stamp_port=port, stamp_clock_sync_check=False, stamp_reply_wait_ms=300)
    return settings, ClockSyncChecker(settings)


def test_loopback_without_loss(reflector):
    settings, checker = _sender_settings(reflector.settings.stamp_port)
    result = asyncio.run(
        run_stamp("127.0.0.1", "lo", settings=settings, clock_checker=checker, count=50, spacing_ms=1.0)
    )
    assert result.error is None
    assert result.received == 50
    assert result.loss_percent == 0.0
    assert result.forward_loss_percent == 0.0
    assert result.reverse_loss_percent == 0.0
    assert 0.0 <= result.rtt_min_ms <= result.rtt_ms <= result.rtt_max_ms < 100.0
    assert result.one_way_valid is False  # clock state unknown in the test


def test_sender_bound_to_source_address(reflector):
    # Flow probes are bound to the WAN address (Forwarder source-policy routing).
    settings, checker = _sender_settings(reflector.settings.stamp_port)
    ok = asyncio.run(run_stamp("127.0.0.1", "lo", settings=settings, clock_checker=checker,
                               count=10, spacing_ms=1.0, source_ip="127.0.0.1"))
    assert ok.error is None and ok.received == 10
    foreign = asyncio.run(run_stamp("127.0.0.1", "lo", settings=settings, clock_checker=checker,
                                    count=3, spacing_ms=1.0, source_ip="192.0.2.55"))
    assert foreign.sent == 0 and foreign.loss_percent is None
    assert "cannot bind STAMP socket to 192.0.2.55 on lo" in foreign.error


def test_loopback_loss_accounting_matches_ground_truth(reflector):
    forward_drop = {3, 10, 11, 40}
    reverse_drop = {5, 20}
    with LossyUdpProxy(
        reflector.settings.stamp_port,
        forward_drop=forward_drop,
        reverse_drop=reverse_drop,
        reverse_duplicate={7},
    ) as proxy:
        settings, checker = _sender_settings(proxy.listen_port)
        result = asyncio.run(
            run_stamp("127.0.0.1", "lo", settings=settings, clock_checker=checker, count=50, spacing_ms=1.0)
        )
    assert result.received == 44
    assert result.duplicates == 1
    assert result.loss_percent == pytest.approx(12.0)
    assert result.forward_loss_percent == pytest.approx(8.0)
    assert result.reverse_loss_percent == pytest.approx(4.0)
    assert result.unattributed_loss_count == 0


def test_loopback_trailing_outage(reflector):
    # Regression scenario from the analysis: the path fails during the train.
    with LossyUdpProxy(reflector.settings.stamp_port, forward_drop=set(range(30, 50))) as proxy:
        settings, checker = _sender_settings(proxy.listen_port)
        result = asyncio.run(
            run_stamp("127.0.0.1", "lo", settings=settings, clock_checker=checker, count=50, spacing_ms=1.0)
        )
    assert result.loss_percent == pytest.approx(40.0)
    assert result.unattributed_loss_count == 20


def test_reflector_sessions_are_pruned(reflector):
    settings, checker = _sender_settings(reflector.settings.stamp_port)
    for _ in range(3):
        asyncio.run(
            run_stamp("127.0.0.1", "lo", settings=settings, clock_checker=checker, count=3, spacing_ms=1.0)
        )
    assert reflector.session_count == 3  # one session per test train / UDP socket
    removed = reflector.prune_sessions(time.monotonic() + reflector.settings.stamp_session_idle_sec + 1)
    assert removed == 3
    assert reflector.session_count == 0


def test_reflector_reports_bind_failure():
    port = _free_udp_port()
    blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    blocker.bind(("0.0.0.0", port))
    try:
        settings = Settings(stamp_port=port, stamp_clock_sync_check=False)
        instance = StampReflector(settings, ClockSyncChecker(settings))
        asyncio.run(instance.start())
        time.sleep(0.1)
        assert instance.running is False
        assert "cannot bind" in (instance.last_error or "")
        instance.stop()
    finally:
        blocker.close()


def test_no_phantom_loss_at_default_spacings(reflector):
    # Regression: replies were read with asyncio.wait_for(sock_recvfrom, 0.1 s). When
    # the timeout fired while a datagram was being delivered, the datagram was
    # consumed and dropped: 4-8 % loss on a loss-free loopback at 100/200 ms spacing
    # (the LOW_TRAFFIC and STABLE defaults).
    settings, checker = _sender_settings(reflector.settings.stamp_port)
    received = sent = 0
    for spacing_ms in (100.0, 200.0):
        result = asyncio.run(
            run_stamp("127.0.0.1", "lo", settings=settings, clock_checker=checker, count=25, spacing_ms=spacing_ms)
        )
        sent += result.sent
        received += result.received
    assert received == sent == 50


def test_socket_errors_are_reported_with_the_loss():
    # "No route to host" on a broken tunnel must not look like a missing reflector.
    from app.stamp import _ReplyCollector

    collector = _ReplyCollector("10.200.12.2", 3, {})
    collector.error_received(OSError(113, "No route to host"))
    assert collector.socket_errors == ["[Errno 113] No route to host"]
