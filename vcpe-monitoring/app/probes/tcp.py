"""TCP connect probe: RTT and loss towards hosts that do not answer ICMP echo.

Some traffic-class destinations (e.g. a university web server) drop ping but accept
TCP on the service port. The time from SYN to the first answer (SYN-ACK, or RST for a
closed port) is one network round trip, so a short train of TCP connects measures
latency, jitter and loss on the real path without any agent on the far end.

Implementation notes
* Each attempt uses its own socket, bound to the WAN with SO_BINDTODEVICE and to the
  WAN source address (same routing reason as probes/icmp.py).
* SO_LINGER 0: the socket is closed with a RST right after the handshake, so the
  server keeps no TIME_WAIT/half-open state and the probe stays lightweight.
* An attempt with no answer within ``timeout_ms`` counts as lost. A RST
  ("connection refused") is an answer: the path works, the port is closed.
* Attempts start every ``spacing_ms`` and may overlap, so a dead path costs about
  count * spacing + timeout, not count * timeout.
"""
from __future__ import annotations

import asyncio
import errno
import socket
import struct
import time
from dataclasses import dataclass

from ..stamp import _percentile, _round, _safe_mean, _variation

_ANSWERED_ERRNOS = {errno.ECONNREFUSED, errno.ECONNRESET}


@dataclass(slots=True)
class TcpResult:
    latency_ms: float | None = None
    jitter_ms: float | None = None
    loss_percent: float | None = None
    rtt_ms: float | None = None
    rtt_min_ms: float | None = None
    rtt_p95_ms: float | None = None
    rtt_max_ms: float | None = None
    port: int | None = None
    sent: int = 0
    received: int = 0
    refused: int = 0
    error: str | None = None


async def _connect_once(destination_ip: str, port: int, interface: str, source_ip: str | None,
                        timeout_s: float) -> tuple[float | None, bool, str | None]:
    """Return (rtt_ms or None, refused, error)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\x00")
        if source_ip:
            sock.bind((source_ip, 0))
    except OSError as exc:
        sock.close()
        return None, False, f"socket setup on {interface} failed: {exc}"

    loop = asyncio.get_running_loop()
    started = time.monotonic()
    try:
        await asyncio.wait_for(loop.sock_connect(sock, (destination_ip, port)), timeout_s)
        return (time.monotonic() - started) * 1000.0, False, None
    except (asyncio.TimeoutError, TimeoutError):
        return None, False, None
    except OSError as exc:
        if exc.errno in _ANSWERED_ERRNOS:
            return (time.monotonic() - started) * 1000.0, True, None
        return None, False, str(exc)
    finally:
        sock.close()


async def run_tcp_connect(
    destination_ip: str,
    port: int,
    interface: str,
    *,
    count: int,
    spacing_ms: float,
    source_ip: str | None = None,
    timeout_ms: int = 1000,
    latency_basis: str = "rtt",
) -> TcpResult:
    if count <= 0:
        return TcpResult(port=port, error="TCP probe count must be > 0")

    async def attempt(delay_s: float):
        await asyncio.sleep(delay_s)
        return await _connect_once(destination_ip, port, interface, source_ip, timeout_ms / 1000.0)

    spacing_s = max(spacing_ms, 0.0) / 1000.0
    outcomes = await asyncio.gather(*(attempt(index * spacing_s) for index in range(count)))

    rtts = [rtt for rtt, _refused, _error in outcomes if rtt is not None]
    refused = sum(1 for rtt, was_refused, _error in outcomes if rtt is not None and was_refused)
    errors = [error for _rtt, _refused, error in outcomes if error]
    received = len(rtts)
    scale = 0.5 if latency_basis == "half_rtt" else 1.0
    mean = _safe_mean(rtts)
    jitter = _variation(rtts)

    error = None
    if not received:
        error = f"no answer to TCP connects on port {port}"
        if errors:
            error += f" ({errors[0]})"
    return TcpResult(
        latency_ms=_round(mean * scale if mean is not None else None),
        jitter_ms=_round(jitter * scale if jitter is not None else None),
        loss_percent=_round(100.0 * (count - received) / count, 4),
        rtt_ms=_round(mean),
        rtt_min_ms=_round(min(rtts) if rtts else None),
        rtt_p95_ms=_round(_percentile(rtts, 95.0)),
        rtt_max_ms=_round(max(rtts) if rtts else None),
        port=port,
        sent=count,
        received=received,
        refused=refused,
        error=error,
    )
