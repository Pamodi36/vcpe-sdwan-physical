"""ICMP echo probe: packet helpers and real pings over the loopback interface."""
from __future__ import annotations

import asyncio
import os
import struct

import pytest

from app.probes.icmp import (
    ICMP_ECHO_REPLY,
    build_echo_request,
    icmp_checksum,
    parse_echo_reply,
    run_icmp,
)

needs_root = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="raw ICMP sockets and SO_BINDTODEVICE require root/CAP_NET_RAW",
)


def _ipv4_wrap(icmp: bytes) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 0, 0, 64, 1, 0,
                         bytes([8, 8, 8, 8]), bytes([10, 0, 0, 1]))
    return header + icmp


def test_checksum_rfc1071_example():
    # Example from RFC 1071 section 3: 0x0001 f203 f4f5 f6f7 -> sum 0xddf2, checksum 0x220d
    assert icmp_checksum(bytes.fromhex("0001f203f4f5f6f7")) == 0x220D


def test_echo_request_has_valid_checksum():
    packet = build_echo_request(0x1234, 7, b"payload")
    assert icmp_checksum(packet) == 0
    assert packet[0] == 8 and struct.unpack("!HH", packet[4:8]) == (0x1234, 7)


def test_parse_reply_and_ignore_requests():
    request = build_echo_request(0xBEEF, 42, b"x" * 8)
    reply = bytes([ICMP_ECHO_REPLY]) + request[1:]
    assert parse_echo_reply(_ipv4_wrap(reply)) == (0xBEEF, 42)
    assert parse_echo_reply(_ipv4_wrap(request)) is None  # our own request seen on lo
    assert parse_echo_reply(b"\x45\x00") is None


@needs_root
def test_loopback_ping_without_loss():
    result = asyncio.run(run_icmp("127.0.0.1", "lo", count=20, spacing_ms=10, reply_wait_ms=300))
    assert result.error is None
    assert (result.sent, result.received, result.loss_percent) == (20, 20, 0.0)
    assert 0 <= result.rtt_min_ms <= result.rtt_ms <= result.rtt_max_ms < 50
    assert result.latency_ms == result.rtt_ms  # RTT basis


@needs_root
def test_concurrent_trains_do_not_steal_each_others_replies():
    # A raw socket sees every echo reply; matching on the identifier keeps two
    # simultaneous jobs (e.g. UPL1 and UPL2 towards 8.8.8.8) apart.
    async def scenario():
        return await asyncio.gather(*[
            run_icmp("127.0.0.1", "lo", count=30, spacing_ms=5, reply_wait_ms=300) for _ in range(3)
        ])

    for result in asyncio.run(scenario()):
        assert result.received == 30 and result.duplicates == 0


@needs_root
def test_no_phantom_loss_at_gentle_spacing():
    result = asyncio.run(run_icmp("127.0.0.1", "lo", count=15, spacing_ms=100, reply_wait_ms=300))
    assert result.loss_percent == 0.0


@needs_root
def test_unanswered_destination_is_full_loss():
    result = asyncio.run(run_icmp("192.0.2.1", "lo", count=3, spacing_ms=10, reply_wait_ms=100))
    assert result.loss_percent == 100.0
    assert result.latency_ms is None
    assert "no ICMP echo replies" in result.error


@needs_root
def test_bound_source_address_still_receives_replies():
    # Jobs bind flow probes to the WAN address (Forwarder source-policy routing).
    result = asyncio.run(run_icmp("127.0.0.1", "lo", source_ip="127.0.0.1", count=10, spacing_ms=10, reply_wait_ms=300))
    assert result.error is None and result.received == 10


@needs_root
def test_foreign_source_address_is_an_error_not_loss():
    # The DHCP lease can change between resolving the address and sending.
    result = asyncio.run(run_icmp("127.0.0.1", "lo", source_ip="192.0.2.55", count=3, spacing_ms=10))
    assert result.loss_percent is None and result.sent == 0
    assert "cannot use source address 192.0.2.55 on lo" in result.error


def test_missing_interface_is_an_error_not_loss():
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        pytest.skip("needs root")
    result = asyncio.run(run_icmp("127.0.0.1", "does-not-exist0", count=3, spacing_ms=10))
    assert result.loss_percent is None
    assert "SO_BINDTODEVICE" in result.error
