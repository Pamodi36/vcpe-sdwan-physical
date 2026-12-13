"""TCP connect probe over the loopback interface."""
from __future__ import annotations

import asyncio
import os
import socket

import pytest

from app.probes.tcp import run_tcp_connect

needs_root = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="SO_BINDTODEVICE requires root/CAP_NET_RAW",
)


def _listener() -> tuple[socket.socket, int]:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(64)  # the kernel completes handshakes without accept()
    return server, server.getsockname()[1]


def _closed_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


@needs_root
def test_open_port_answers_every_connect():
    server, port = _listener()
    try:
        result = asyncio.run(run_tcp_connect("127.0.0.1", port, "lo", source_ip="127.0.0.1", count=8, spacing_ms=10))
    finally:
        server.close()
    assert result.error is None and result.received == 8 and result.loss_percent == 0.0
    assert result.latency_ms is not None and result.latency_ms < 50


@needs_root
def test_refused_connect_is_an_answer_not_loss():
    port = _closed_port()
    result = asyncio.run(run_tcp_connect("127.0.0.1", port, "lo", count=5, spacing_ms=10))
    assert result.received == 5 and result.refused == 5 and result.loss_percent == 0.0


@needs_root
def test_silent_destination_is_full_loss():
    # TEST-NET-1 through lo: no SYN-ACK ever comes back.
    result = asyncio.run(run_tcp_connect("192.0.2.1", 443, "lo", count=3, spacing_ms=10, timeout_ms=300))
    assert result.received == 0 and result.loss_percent == 100.0
    assert "no answer to TCP connects on port 443" in result.error


def test_missing_interface_reports_why():
    result = asyncio.run(run_tcp_connect("127.0.0.1", 9, "does-not-exist0", count=2, spacing_ms=1, timeout_ms=200))
    assert result.received == 0 and "socket setup on does-not-exist0 failed" in result.error
