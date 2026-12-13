from __future__ import annotations

import asyncio
import logging
import math
import socket
import struct
import threading
import time
from dataclasses import dataclass
from statistics import mean

from .clock_sync import ClockStatus, ClockSyncChecker
from .settings import Settings

LOG = logging.getLogger(__name__)

NTP_UNIX_EPOCH_DELTA = 2_208_988_800
SENDER_PACKET_LEN = 44
REFLECTOR_PACKET_LEN = 44

# RFC 8762 unauthenticated base packet formats.
# Sender: seq(4), timestamp(8), error estimate(2), MBZ(30)
_SENDER_FMT = "!I8sH30s"
# Reflector: seq(4), tx ts(8), error(2), MBZ(2), rx ts(8), sender seq(4),
# sender ts(8), sender error(2), MBZ(2), sender TTL(1), MBZ(3)
_REFLECTOR_FMT = "!I8sH2s8sI8sH2sB3s"

# Error Estimate (RFC 4656 4.1.2): S(1) Z(1) Scale(6) Multiplier(8).
_ERROR_S_BIT = 0x8000


@dataclass(slots=True)
class StampResult:
    # Legacy fields consumed by the Agent. Their basis is Settings.latency_basis and
    # never changes with the clock synchronization state.
    latency_ms: float | None = None
    jitter_ms: float | None = None
    # Round-trip packet loss: exact, independent of clocks and of the reflector state.
    loss_percent: float | None = None

    # Round-trip delay statistics (reflector processing time removed).
    rtt_ms: float | None = None
    rtt_min_ms: float | None = None
    rtt_p95_ms: float | None = None
    rtt_max_ms: float | None = None

    # One-way delays: only when both clocks are synchronized and their combined
    # error bound is below Settings.stamp_max_one_way_clock_error_ms.
    forward_delay_ms: float | None = None
    reverse_delay_ms: float | None = None
    forward_jitter_ms: float | None = None
    reverse_jitter_ms: float | None = None
    one_way_valid: bool = False
    clock_error_ms: float | None = None

    round_trip_loss_percent: float | None = None
    # Directional loss ratios are lower bounds relative to the packets sent: losses
    # at the tail of a train cannot be assigned to a direction.
    forward_loss_percent: float | None = None
    reverse_loss_percent: float | None = None
    unattributed_loss_count: int | None = None

    sent: int = 0
    received: int = 0
    duplicates: int = 0
    clock_synchronized: bool = False
    error: str | None = None


@dataclass(slots=True)
class _Reply:
    sender_seq: int
    reflector_seq: int
    t1: float
    t2: float
    t3: float
    t4: float
    remote_clock_synchronized: bool
    remote_error_s: float | None = None


class StampReflector:
    """Stateful STAMP Session-Reflector for RFC 8762 base unauthenticated packets."""

    def __init__(self, settings: Settings, clock_checker: ClockSyncChecker) -> None:
        self.settings = settings
        self.clock_checker = clock_checker
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._bound = threading.Event()
        self._sock: socket.socket | None = None
        # session (ip, port) -> [next reflector sequence number, last seen monotonic]
        self._sessions: dict[tuple[str, int], list] = {}
        self._last_prune = 0.0
        self.last_error: str | None = None

    @property
    def running(self) -> bool:
        thread = self._thread
        return bool(thread is not None and thread.is_alive() and self._bound.is_set())

    @property
    def session_count(self) -> int:
        return len(self._sessions)

    async def start(self) -> None:
        if not self.settings.stamp_enabled or self._thread is not None:
            return
        self._stop.clear()
        self._bound.clear()
        self._thread = threading.Thread(target=self._run, name="stamp-reflector", daemon=True)
        self._thread.start()
        # Give the thread a moment to bind so /health reports the real state.
        for _ in range(20):
            if self._bound.is_set() or not self._thread.is_alive():
                break
            await asyncio.sleep(0.05)

    def stop(self) -> None:
        self._stop.set()
        sock = self._sock
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        thread = self._thread
        if thread is not None:
            thread.join(timeout=2.0)
        self._thread = None
        self._bound.clear()

    def _run(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock = sock
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_RECVTTL", 12), 1)
            except OSError:
                pass
            sock.bind(("0.0.0.0", self.settings.stamp_port))
        except OSError as exc:
            self.last_error = f"cannot bind UDP/{self.settings.stamp_port}: {exc}"
            LOG.error("STAMP reflector disabled: %s", self.last_error)
            sock.close()
            return
        sock.settimeout(0.5)
        self._bound.set()
        LOG.info("STAMP stateful reflector listening on UDP/%s", self.settings.stamp_port)

        while not self._stop.is_set():
            self._maybe_prune(time.monotonic())
            try:
                data, ancdata, _, addr = sock.recvmsg(65535, 1024)
            except socket.timeout:
                continue
            except OSError:
                break
            reply = self.handle_packet(data, ancdata, addr, time.time)
            if reply is None:
                continue
            try:
                sock.sendto(reply, addr)
            except OSError:
                continue

    def handle_packet(self, data: bytes, ancdata, addr, clock=time.time) -> bytes | None:
        """Build the reflected packet for one received test packet (no I/O)."""
        t2 = clock()
        if len(data) < SENDER_PACKET_LEN:
            return None
        try:
            sender_seq, sender_ts_raw, sender_err, _ = struct.unpack(_SENDER_FMT, data[:SENDER_PACKET_LEN])
        except struct.error:
            return None

        sender_ttl = _extract_ttl(ancdata)
        session_key = (addr[0], addr[1])
        session = self._sessions.get(session_key)
        if session is None:
            session = [0, 0.0]
            self._sessions[session_key] = session
        refl_seq = session[0]
        session[0] = (refl_seq + 1) & 0xFFFFFFFF
        session[1] = time.monotonic()

        status = self.clock_checker.cached_status
        t3 = clock()
        return struct.pack(
            _REFLECTOR_FMT,
            refl_seq,
            _unix_to_ntp_bytes(t3),
            encode_error_estimate(
                status.error_bound_s,
                status.synchronized,
                default_scale=self.settings.stamp_error_scale,
                default_multiplier=self.settings.stamp_error_multiplier,
            ),
            b"\x00\x00",
            _unix_to_ntp_bytes(t2),
            sender_seq,
            sender_ts_raw,
            sender_err,
            b"\x00\x00",
            sender_ttl,
            b"\x00\x00\x00",
        )

    def _maybe_prune(self, now: float) -> None:
        if now - self._last_prune < 10.0:
            return
        self._last_prune = now
        self.prune_sessions(now)

    def prune_sessions(self, now: float) -> int:
        idle = self.settings.stamp_session_idle_sec
        stale = [key for key, (_, last_seen) in self._sessions.items() if now - last_seen > idle]
        for key in stale:
            self._sessions.pop(key, None)
        return len(stale)


class _ReplyCollector(asyncio.DatagramProtocol):
    """Collects reflected packets as soon as the event loop sees them.

    Replies are handled in the transport callback, not by awaiting
    ``sock_recvfrom`` under ``asyncio.wait_for``: a timeout firing while a datagram
    was being delivered cancelled the read *after* the datagram had been consumed,
    so the reply was silently lost (4-8 % phantom loss at 100/200 ms spacing on a
    loss-free loopback). The callback also gives a tighter receive timestamp (t4).
    """

    def __init__(self, destination_ip: str, count: int, send_times: dict[int, float]) -> None:
        self.destination_ip = destination_ip
        self.count = count
        self.send_times = send_times
        self.replies: dict[int, _Reply] = {}
        self.duplicates = 0
        self.socket_errors: list[str] = []

    def datagram_received(self, data: bytes, addr) -> None:
        t4 = time.time()
        if addr[0] != self.destination_ip:
            return  # foreign packet
        reply = parse_reflected_packet(data, t4, self.send_times)
        if reply is None or reply.sender_seq >= self.count:
            return  # malformed or stale packet
        if reply.sender_seq in self.replies:
            self.duplicates += 1
            return
        self.replies[reply.sender_seq] = reply

    def error_received(self, exc: Exception) -> None:  # e.g. "No route to host"
        LOG.debug("STAMP socket error: %s", exc)
        if len(self.socket_errors) < 3:
            self.socket_errors.append(str(exc))


async def run_stamp(
    destination_ip: str,
    interface: str,
    *,
    settings: Settings,
    clock_checker: ClockSyncChecker,
    count: int,
    spacing_ms: float,
    source_ip: str | None = None,
) -> StampResult:
    """Run one STAMP train out of ``interface``.

    For a WAN, pass its IPv4 address as ``source_ip``: only the Forwarder's
    source rule routes a non-management WAN (see probes/icmp.py).
    """
    if count <= 0:
        return StampResult(error="STAMP probe count must be > 0")

    local_clock = clock_checker.cached_status
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode() + b"\x00")
    except OSError as exc:
        sock.close()
        return StampResult(sent=0, received=0, error=f"SO_BINDTODEVICE({interface}) failed: {exc}")
    try:
        sock.bind((source_ip or "0.0.0.0", 0))
    except OSError as exc:
        sock.close()
        return StampResult(sent=0, received=0, error=f"cannot bind STAMP socket to {source_ip or '0.0.0.0'} on {interface}: {exc}")

    loop = asyncio.get_running_loop()
    send_times: dict[int, float] = {}
    try:
        transport, collector = await loop.create_datagram_endpoint(
            lambda: _ReplyCollector(destination_ip, count, send_times), sock=sock
        )
    except OSError as exc:
        sock.close()
        return StampResult(sent=0, received=0, error=f"cannot open STAMP socket: {exc}")

    target = (destination_ip, settings.stamp_port)
    sender_error = encode_error_estimate(
        local_clock.error_bound_s,
        local_clock.synchronized,
        default_scale=settings.stamp_error_scale,
        default_multiplier=settings.stamp_error_multiplier,
    )
    try:
        base = loop.time()
        spacing = spacing_ms / 1000.0
        for seq in range(count):
            delay = base + seq * spacing - loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
            t1 = time.time()
            send_times[seq] = t1
            packet = struct.pack(_SENDER_FMT, seq, _unix_to_ntp_bytes(t1), sender_error, b"\x00" * 30)
            try:
                transport.sendto(packet, target)
            except OSError as exc:
                LOG.debug("STAMP send failed seq=%s: %s", seq, exc)
        await asyncio.sleep(settings.stamp_reply_wait_ms / 1000.0)
    finally:
        transport.close()

    result = _calculate_stamp_result(
        count,
        dict(collector.replies),
        local_clock,
        latency_basis=settings.latency_basis,
        max_one_way_error_ms=settings.stamp_max_one_way_clock_error_ms,
        duplicates=collector.duplicates,
    )
    if result.error and collector.socket_errors:
        # Tells "the path is broken" (no route, unreachable) apart from "no reflector".
        result.error += f" (socket error: {collector.socket_errors[0]})"
    return result


def parse_reflected_packet(data: bytes, t4: float, send_times: dict[int, float]) -> _Reply | None:
    if len(data) < REFLECTOR_PACKET_LEN:
        return None
    try:
        (
            refl_seq,
            refl_tx_raw,
            refl_err,
            _,
            refl_rx_raw,
            sender_seq,
            sender_ts_raw,
            _,
            _,
            _,
            _,
        ) = struct.unpack(_REFLECTOR_FMT, data[:REFLECTOR_PACKET_LEN])
    except struct.error:
        return None
    remote_synced, remote_error_s = decode_error_estimate(refl_err)
    return _Reply(
        sender_seq=sender_seq,
        reflector_seq=refl_seq,
        t1=send_times.get(sender_seq, _ntp_bytes_to_unix(sender_ts_raw)),
        t2=_ntp_bytes_to_unix(refl_rx_raw),
        t3=_ntp_bytes_to_unix(refl_tx_raw),
        t4=t4,
        remote_clock_synchronized=remote_synced,
        remote_error_s=remote_error_s,
    )


def _calculate_stamp_result(
    count: int,
    replies: dict[int, _Reply],
    local_clock: ClockStatus | bool,
    *,
    latency_basis: str = "rtt",
    max_one_way_error_ms: float = 1.0,
    duplicates: int = 0,
) -> StampResult:
    if isinstance(local_clock, bool):  # backward compatibility for direct callers
        local_clock = ClockStatus(local_clock, None)

    ordered = [replies[key] for key in sorted(replies)]
    received = len(ordered)
    rt_loss = 100.0 * (count - received) / count if count else None

    rtts: list[float] = []
    for item in ordered:
        remote_processing = max(0.0, item.t3 - item.t2)
        rtts.append(max(0.0, (item.t4 - item.t1) - remote_processing) * 1000.0)

    # One-way delays need trustworthy clocks on both ends: both S bits set and a
    # combined error bound that is small compared with the delays being measured.
    remote_synced = bool(ordered) and all(item.remote_clock_synchronized for item in ordered)
    remote_errors = [item.remote_error_s for item in ordered if item.remote_error_s is not None]
    clock_error_s: float | None = None
    if local_clock.error_bound_s is not None and remote_errors:
        clock_error_s = local_clock.error_bound_s + max(remote_errors)
    one_way_valid = bool(
        local_clock.synchronized
        and remote_synced
        and clock_error_s is not None
        and clock_error_s * 1000.0 <= max_one_way_error_ms
    )

    forward: list[float] = []
    reverse: list[float] = []
    if one_way_valid:
        forward = [(item.t2 - item.t1) * 1000.0 for item in ordered]
        reverse = [(item.t4 - item.t3) * 1000.0 for item in ordered]
        tolerance_ms = (clock_error_s or 0.0) * 1000.0
        if min(forward + reverse) < -tolerance_ms:
            # A negative delay larger than the advertised error contradicts the
            # synchronization claim: do not export one-way values for this window.
            one_way_valid = False
            forward, reverse = [], []
        else:
            forward = [max(0.0, value) for value in forward]
            reverse = [max(0.0, value) for value in reverse]

    forward_lost, reverse_lost = _estimate_directional_loss(count, ordered)
    unattributed: int | None = None
    fwd_loss: float | None = None
    rev_loss: float | None = None
    if forward_lost is not None and reverse_lost is not None:
        unattributed = max(0, (count - received) - forward_lost - reverse_lost)
        fwd_loss = 100.0 * forward_lost / count
        rev_loss = 100.0 * reverse_lost / count

    scale = 0.5 if latency_basis == "half_rtt" else 1.0
    rtt_mean = _safe_mean(rtts)
    rtt_jitter = _variation(rtts)

    return StampResult(
        latency_ms=_round(rtt_mean * scale if rtt_mean is not None else None),
        jitter_ms=_round(rtt_jitter * scale if rtt_jitter is not None else None),
        loss_percent=_round(rt_loss, 4),
        rtt_ms=_round(rtt_mean),
        rtt_min_ms=_round(min(rtts) if rtts else None),
        rtt_p95_ms=_round(_percentile(rtts, 95.0)),
        rtt_max_ms=_round(max(rtts) if rtts else None),
        forward_delay_ms=_round(_safe_mean(forward)),
        reverse_delay_ms=_round(_safe_mean(reverse)),
        forward_jitter_ms=_round(_variation(forward)),
        reverse_jitter_ms=_round(_variation(reverse)),
        one_way_valid=one_way_valid,
        clock_error_ms=_round(clock_error_s * 1000.0 if clock_error_s is not None else None, 6),
        round_trip_loss_percent=_round(rt_loss, 4),
        forward_loss_percent=_round(fwd_loss, 4),
        reverse_loss_percent=_round(rev_loss, 4),
        unattributed_loss_count=unattributed,
        sent=count,
        received=received,
        duplicates=duplicates,
        clock_synchronized=bool(local_clock.synchronized and remote_synced),
        error=None if received else "no STAMP replies received",
    )


def _estimate_directional_loss(count: int, replies: list[_Reply]) -> tuple[int | None, int | None]:
    """Split losses by direction using the stateful reflector sequence numbers.

    Every test train uses a new UDP socket, therefore a new reflector session whose
    sequence starts at 0. Up to the highest sequence numbers observed:

    * the reflector received ``max(reflector_seq) + 1`` packets;
    * the sender sent ``max(sender_seq) + 1`` packets;

    so ``forward_lost = sent_window - reflected`` and
    ``reverse_lost = reflected - received``. Losses after the last reply cannot be
    attributed to a direction (the reflector counter after them is not visible).
    If the reflector counted more packets than were sent, the reflector session was
    not fresh (port reuse or reflector restart) and no directional result is given.
    """
    if not replies:
        return None, None
    max_sender = max(item.sender_seq for item in replies)
    max_reflector = max(item.reflector_seq for item in replies)
    if max_sender >= count or max_reflector >= count:
        return None, None
    sent_window = max_sender + 1
    reflected = max_reflector + 1
    forward_lost = max(0, sent_window - reflected)
    reverse_lost = max(0, reflected - len(replies))
    return forward_lost, reverse_lost


def encode_error_estimate(
    error_s: float | None,
    synchronized: bool,
    *,
    default_scale: int = 10,
    default_multiplier: int = 4,
) -> int:
    """Encode an RFC 4656 Error Estimate (Z bit = 0: NTP timestamp format)."""
    if error_s is None or not math.isfinite(error_s) or error_s <= 0:
        scale = default_scale & 0x3F
        multiplier = max(1, default_multiplier & 0xFF)
    else:
        scale = 0
        multiplier = math.ceil(error_s / 2.0 ** (scale - 32))
        while multiplier > 0xFF and scale < 0x3F:
            scale += 1
            multiplier = math.ceil(error_s / 2.0 ** (scale - 32))
        multiplier = max(1, min(0xFF, multiplier))
    value = (scale << 8) | multiplier
    if synchronized:
        value |= _ERROR_S_BIT
    return value


def decode_error_estimate(value: int) -> tuple[bool, float]:
    """Return (synchronized, error in seconds) for an RFC 4656 Error Estimate."""
    synchronized = bool(value & _ERROR_S_BIT)
    scale = (value >> 8) & 0x3F
    multiplier = value & 0xFF
    return synchronized, multiplier * 2.0 ** (scale - 32)


def _unix_to_ntp_bytes(ts: float) -> bytes:
    sec = int(ts) + NTP_UNIX_EPOCH_DELTA
    frac = int((ts - int(ts)) * (1 << 32)) & 0xFFFFFFFF
    return struct.pack("!II", sec & 0xFFFFFFFF, frac)


def _ntp_bytes_to_unix(raw: bytes) -> float:
    sec, frac = struct.unpack("!II", raw)
    return (sec - NTP_UNIX_EPOCH_DELTA) + frac / float(1 << 32)


def _extract_ttl(ancdata) -> int:
    for level, ctype, data in ancdata or ():
        if level == socket.IPPROTO_IP and ctype == socket.IP_TTL and len(data) >= 4:
            try:
                return max(0, min(255, struct.unpack("i", data[:4])[0]))
            except struct.error:
                pass
    return 255


def _variation(values: list[float]) -> float | None:
    """Mean absolute delay difference between consecutive received probes (IPDV)."""
    if len(values) < 2:
        return 0.0 if len(values) == 1 else None
    return mean(abs(cur - prev) for prev, cur in zip(values, values[1:]))


def _percentile(values: list[float], pct: float) -> float | None:
    """Nearest-rank percentile."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(pct / 100.0 * len(ordered)))
    return ordered[rank - 1]


def _safe_mean(values: list[float]) -> float | None:
    return mean(values) if values else None


def _round(value: float | None, digits: int = 3) -> float | None:
    return round(float(value), digits) if value is not None else None
