"""ICMP echo (ping) probe for destinations that do not run a STAMP reflector.

Underlay traffic classes usually target Internet hosts (for example 8.8.8.8). Those
hosts answer ICMP echo but never STAMP, so the Monitoring measures them with ping:
RTT, jitter and loss with the same meaning as the STAMP round-trip metrics.

Implementation notes
* Raw ICMP socket (needs CAP_NET_RAW, which vcpe-monitoring already has) bound to
  the WAN interface with SO_BINDTODEVICE and to the WAN source address. Binding
  the device alone is not enough on the vCPE: the main table only holds the
  management default route (ens5), and every other WAN is reached through the
  Forwarder's source rule "from <WAN IP> lookup <WAN table>". Without a source
  address that rule never matches, the kernel finds no route out of ens6, treats
  8.8.8.8 as on-link and ARPs for it on the WAN: 100 % false loss on UPL2.
* A raw socket sees every ICMP packet arriving on the interface. Replies are
  matched on source address, ICMP identifier (random per train) and sequence.
* Replies are read in an event-loop reader callback, never through a cancellable
  read (see the STAMP phantom-loss fix), and timed with the monotonic clock.
"""
from __future__ import annotations

import asyncio
import logging
import random
import socket
import struct
import time
from dataclasses import dataclass

from ..stamp import _percentile, _round, _safe_mean, _variation

LOG = logging.getLogger(__name__)

ICMP_ECHO_REPLY = 0
ICMP_ECHO_REQUEST = 8
_HEADER = "!BBHHH"


@dataclass(slots=True)
class IcmpResult:
    latency_ms: float | None = None
    jitter_ms: float | None = None
    loss_percent: float | None = None
    rtt_ms: float | None = None
    rtt_min_ms: float | None = None
    rtt_p95_ms: float | None = None
    rtt_max_ms: float | None = None
    sent: int = 0
    received: int = 0
    duplicates: int = 0
    error: str | None = None


def icmp_checksum(data: bytes) -> int:
    """RFC 1071 Internet checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def build_echo_request(identifier: int, sequence: int, payload: bytes) -> bytes:
    header = struct.pack(_HEADER, ICMP_ECHO_REQUEST, 0, 0, identifier & 0xFFFF, sequence & 0xFFFF)
    checksum = icmp_checksum(header + payload)
    return struct.pack(_HEADER, ICMP_ECHO_REQUEST, 0, checksum, identifier & 0xFFFF, sequence & 0xFFFF) + payload


def parse_echo_reply(packet: bytes) -> tuple[int, int] | None:
    """Return (identifier, sequence) of an IPv4 packet carrying an ICMP echo reply."""
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    header_len = (packet[0] & 0x0F) * 4
    icmp = packet[header_len:]
    if len(icmp) < 8:
        return None
    icmp_type, code, _, identifier, sequence = struct.unpack(_HEADER, icmp[:8])
    if icmp_type != ICMP_ECHO_REPLY or code != 0:
        return None
    return identifier, sequence


class _EchoCollector:
    def __init__(self, sock: socket.socket, destination_ip: str, identifier: int, send_times: dict[int, float]):
        self.sock = sock
        self.destination_ip = destination_ip
        self.identifier = identifier
        self.send_times = send_times
        self.rtts: dict[int, float] = {}
        self.duplicates = 0

    def on_readable(self) -> None:
        while True:
            try:
                data, addr = self.sock.recvfrom(65535)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            received_at = time.monotonic()
            if addr[0] != self.destination_ip:
                continue
            parsed = parse_echo_reply(data)
            if parsed is None:
                continue
            identifier, sequence = parsed
            sent_at = self.send_times.get(sequence)
            if identifier != self.identifier or sent_at is None:
                continue
            if sequence in self.rtts:
                self.duplicates += 1
                continue
            self.rtts[sequence] = max(0.0, (received_at - sent_at) * 1000.0)


async def run_icmp(
    destination_ip: str,
    interface: str,
    *,
    count: int,
    spacing_ms: float,
    source_ip: str | None = None,
    reply_wait_ms: int = 1000,
    payload_bytes: int = 56,
    latency_basis: str = "rtt",
) -> IcmpResult:
    """Send ``count`` echo requests out of ``interface`` and measure the replies.

    ``source_ip`` should be the interface's own IPv4 address: it selects the
    WAN's source-policy routing table (see the module notes).
    """
    if count <= 0:
        return IcmpResult(error="ICMP probe count must be > 0")
    count = min(count, 0xFFFF)

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError as exc:
        return IcmpResult(error=f"raw ICMP socket not permitted (needs CAP_NET_RAW): {exc}")
    except OSError as exc:
        return IcmpResult(error=f"cannot open ICMP socket: {exc}")

    try:
        sock.setblocking(False)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\x00")
    except OSError as exc:
        sock.close()
        return IcmpResult(error=f"SO_BINDTODEVICE({interface}) failed: {exc}")
    if source_ip:
        try:
            sock.bind((source_ip, 0))
        except OSError as exc:  # e.g. the DHCP address changed a moment ago
            sock.close()
            return IcmpResult(error=f"cannot use source address {source_ip} on {interface}: {exc}")

    loop = asyncio.get_running_loop()
    identifier = random.randint(1, 0xFFFF)
    send_times: dict[int, float] = {}
    collector = _EchoCollector(sock, destination_ip, identifier, send_times)
    payload = (b"vcpe-monitoring-icmp-probe-" * 8)[: max(0, payload_bytes)]
    send_errors: list[str] = []

    loop.add_reader(sock.fileno(), collector.on_readable)
    try:
        base = loop.time()
        for sequence in range(count):
            delay = base + sequence * spacing_ms / 1000.0 - loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
            packet = build_echo_request(identifier, sequence, payload)
            send_times[sequence] = time.monotonic()
            try:
                sock.sendto(packet, (destination_ip, 0))
            except OSError as exc:  # e.g. ENETUNREACH when the WAN has no route
                if len(send_errors) < 3:
                    send_errors.append(str(exc))
        await asyncio.sleep(reply_wait_ms / 1000.0)
    finally:
        loop.remove_reader(sock.fileno())
        collector.on_readable()  # drain anything already queued
        sock.close()

    return _calculate_icmp_result(count, collector, latency_basis, send_errors)


def _calculate_icmp_result(count: int, collector: _EchoCollector, latency_basis: str, send_errors: list[str]) -> IcmpResult:
    rtts = [collector.rtts[sequence] for sequence in sorted(collector.rtts)]
    received = len(rtts)
    scale = 0.5 if latency_basis == "half_rtt" else 1.0
    rtt_mean = _safe_mean(rtts)
    jitter = _variation(rtts)
    error = None
    if not received:
        error = "no ICMP echo replies received"
        if send_errors:
            error += f" (send failed: {send_errors[0]})"
    return IcmpResult(
        latency_ms=_round(rtt_mean * scale if rtt_mean is not None else None),
        jitter_ms=_round(jitter * scale if jitter is not None else None),
        loss_percent=_round(100.0 * (count - received) / count, 4),
        rtt_ms=_round(rtt_mean),
        rtt_min_ms=_round(min(rtts) if rtts else None),
        rtt_p95_ms=_round(_percentile(rtts, 95.0)),
        rtt_max_ms=_round(max(rtts) if rtts else None),
        sent=count,
        received=received,
        duplicates=collector.duplicates,
        error=error,
    )
