from __future__ import annotations

import ipaddress
import logging
import threading
import time
from collections import deque
from dataclasses import dataclass
from statistics import median
from typing import Callable

from .interface_resolver import local_addresses, mac_address
from .models import FlowFilter, PassiveSnapshot

LOG = logging.getLogger(__name__)

TCP_SYN = 0x02
TCP_RST = 0x04
TCP_ACK = 0x10

_SEQ_MOD = 0x1_0000_0000


@dataclass(slots=True)
class TcpEvent:
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    payload_len: int
    retransmission: bool
    rtt_ms: float | None = None


@dataclass(slots=True)
class CompiledFilter:
    src_net: ipaddress.IPv4Network | ipaddress.IPv6Network | None
    dst_net: ipaddress.IPv4Network | ipaddress.IPv6Network | None
    src_port: int | None
    dst_port: int | None
    protocol: str

    @classmethod
    def from_filter(cls, flow_filter: FlowFilter | None) -> "CompiledFilter | None":
        if flow_filter is None:
            return None
        return cls(
            src_net=ipaddress.ip_network(flow_filter.src_prefix, strict=False) if flow_filter.src_prefix else None,
            dst_net=ipaddress.ip_network(flow_filter.dst_prefix, strict=False) if flow_filter.dst_prefix else None,
            src_port=flow_filter.src_port,
            dst_port=flow_filter.dst_port,
            protocol=flow_filter.protocol,
        )


class TcpTracker:
    """Interface-scoped TCP bookkeeping, independent of the capture library.

    * Retransmissions: a data segment (flow, seq, length) seen again within
      ``state_timeout_sec``. Diagnostic signal only, not formal packet loss.
    * RTT: time between a segment *transmitted* by this observation point
      (``outgoing=True``) and the first *received* ACK covering it. Samples from
      inbound data and outbound ACKs are ignored: on a WAN interface they measure
      the LAN side (CPE -> LAN client -> CPE), not the WAN path. SYN -> SYN/ACK
      also yields a sample, so download-only connections still contribute.
    * Karn's algorithm: retransmitted segments never produce RTT samples.
    """

    def __init__(self, max_events: int = 100_000, state_timeout_sec: float = 120.0, max_state: int = 200_000) -> None:
        self.events: deque[TcpEvent] = deque(maxlen=max_events)
        self.state_timeout_sec = state_timeout_sec
        self.max_state = max_state
        self._seen: dict[tuple, float] = {}
        # flow -> {end_seq: sent_ts or None (ambiguous, Karn)}
        self._outstanding: dict[tuple, dict[int, float | None]] = {}
        self._lock = threading.Lock()
        self._last_prune = 0.0

    def process(
        self,
        *,
        ts: float,
        src: str,
        dst: str,
        sport: int,
        dport: int,
        seq: int,
        ack: int,
        flags: int,
        payload_len: int,
        outgoing: bool | None,
    ) -> TcpEvent:
        flow = (src, sport, dst, dport)
        reverse = (dst, dport, src, sport)
        syn = bool(flags & TCP_SYN)
        retransmission = False
        rtt_ms: float | None = None

        with self._lock:
            self._maybe_prune(ts)

            consumed = payload_len + (1 if syn else 0)
            repeated = False
            if consumed > 0:
                seg_key = (flow, seq, consumed, syn)
                previous = self._seen.get(seg_key)
                repeated = previous is not None and ts - previous <= self.state_timeout_sec
                self._seen[seg_key] = ts
                retransmission = repeated and payload_len > 0

                if outgoing is True:
                    end_seq = (seq + consumed) % _SEQ_MOD
                    pending = self._outstanding.setdefault(flow, {})
                    pending[end_seq] = None if (repeated or end_seq in pending) else ts

            if flags & TCP_ACK and outgoing is False:
                pending = self._outstanding.get(reverse)
                if pending:
                    acked = [end for end in pending if _seq_leq(end, ack)]
                    if acked:
                        newest = min(acked, key=lambda end: (ack - end) % _SEQ_MOD)
                        sent_ts = pending[newest]
                        if sent_ts is not None:
                            rtt_ms = max(0.0, (ts - sent_ts) * 1000.0)
                        for end in acked:
                            pending.pop(end, None)
                        if not pending:
                            self._outstanding.pop(reverse, None)

            if flags & TCP_RST:
                # Connection reset: outstanding state of this connection is useless.
                self._outstanding.pop(flow, None)
                self._outstanding.pop(reverse, None)

            event = TcpEvent(ts, src, dst, sport, dport, payload_len, retransmission, rtt_ms)
            self.events.append(event)
        return event

    def _maybe_prune(self, now: float) -> None:
        if now - self._last_prune < 5.0 and len(self._seen) < self.max_state:
            return
        self._last_prune = now
        cutoff = now - self.state_timeout_sec
        self._seen = {key: seen for key, seen in self._seen.items() if seen >= cutoff}
        if len(self._seen) >= self.max_state:
            self._seen.clear()
        for flow in list(self._outstanding):
            pending = self._outstanding[flow]
            for end in [end for end, sent in pending.items() if sent is not None and sent < cutoff]:
                pending.pop(end, None)
            if not pending or len(pending) > 10_000:
                self._outstanding.pop(flow, None)

    def snapshot(
        self,
        window_sec: float,
        flow_filter: FlowFilter | None = None,
        *,
        local_addrs: set[str] | frozenset[str] = frozenset(),
        now: float | None = None,
    ) -> PassiveSnapshot:
        cutoff = (time.time() if now is None else now) - window_sec
        compiled = CompiledFilter.from_filter(flow_filter)
        with self._lock:
            recent = [event for event in self.events if event.ts >= cutoff]
        items = [event for event in recent if _matches(event, compiled, local_addrs)]

        packets = len(items)
        data_segments = sum(event.payload_len > 0 for event in items)
        retransmissions = sum(event.retransmission for event in items)
        retrans_pct = 100.0 * retransmissions / data_segments if data_segments > 0 else None
        rtts = [event.rtt_ms for event in items if event.rtt_ms is not None and event.rtt_ms < 60_000]
        return PassiveSnapshot(
            tcp_packets=packets,
            tcp_data_segments=data_segments,
            retransmissions=retransmissions,
            retransmission_percent=round(retrans_pct, 4) if retrans_pct is not None else None,
            passive_rtt_ms=round(float(median(rtts)), 3) if rtts else None,
            rtt_samples=len(rtts),
        )


class PassiveTcpObserver:
    """Scapy-based capture feeding a TcpTracker for one interface."""

    def __init__(self, interface: str, max_events: int = 100_000) -> None:
        self.interface = interface
        self.tracker = TcpTracker(max_events=max_events)
        self._sniffer = None
        self._mac = mac_address(interface)
        self._addresses: frozenset[str] = frozenset()
        self._addresses_refreshed = 0.0
        self._layers = None

    @property
    def running(self) -> bool:
        sniffer = self._sniffer
        if sniffer is None or not getattr(sniffer, "running", False):
            return False
        thread = getattr(sniffer, "thread", None)
        return thread is None or thread.is_alive()

    def start(self) -> None:
        # Imported lazily: scapy is heavy and not needed by unit tests.
        from scapy.all import IP, TCP, AsyncSniffer, Ether, IPv6  # type: ignore

        self._layers = (Ether, IP, IPv6, TCP)
        self.local_addresses(force=True)
        self._sniffer = AsyncSniffer(
            iface=self.interface,
            filter="tcp",
            store=False,
            promisc=False,
            prn=self._on_packet,
        )
        self._sniffer.start()
        LOG.info("Passive TCP observer started on %s (mac=%s)", self.interface, self._mac)

    def stop(self) -> None:
        try:
            if self._sniffer is not None and getattr(self._sniffer, "running", False):
                self._sniffer.stop()
        except Exception:
            LOG.debug("Passive sniffer stop failed on %s", self.interface, exc_info=True)

    def local_addresses(self, *, force: bool = False) -> frozenset[str]:
        now = time.monotonic()
        if force or now - self._addresses_refreshed > 10.0:
            self._addresses_refreshed = now
            self._addresses = frozenset(local_addresses(self.interface))
        return self._addresses

    def snapshot(self, window_sec: float, flow_filter: FlowFilter | None = None) -> PassiveSnapshot:
        return self.tracker.snapshot(window_sec, flow_filter, local_addrs=self.local_addresses())

    def _on_packet(self, packet) -> None:
        try:
            ether_cls, ip_cls, ipv6_cls, tcp_cls = self._layers
            if tcp_cls not in packet:
                return
            if ip_cls in packet:
                src, dst = packet[ip_cls].src, packet[ip_cls].dst
            elif ipv6_cls in packet:
                src, dst = packet[ipv6_cls].src, packet[ipv6_cls].dst
            else:
                return
            tcp = packet[tcp_cls]
            outgoing: bool | None
            if self._mac and ether_cls in packet:
                outgoing = str(packet[ether_cls].src).lower() == self._mac
            else:
                addresses = self.local_addresses()
                outgoing = True if src in addresses else False if dst in addresses else None
            self.tracker.process(
                ts=float(packet.time) if getattr(packet, "time", None) is not None else time.time(),
                src=src,
                dst=dst,
                sport=int(tcp.sport),
                dport=int(tcp.dport),
                seq=int(tcp.seq),
                ack=int(tcp.ack),
                flags=int(tcp.flags),
                payload_len=len(bytes(tcp.payload)),
                outgoing=outgoing,
            )
        except Exception:
            LOG.debug("Passive packet processing failed on %s", self.interface, exc_info=True)


class PassiveManager:
    def __init__(
        self,
        *,
        enabled: bool,
        max_events: int,
        observer_factory: Callable[[str, int], PassiveTcpObserver] | None = None,
    ) -> None:
        self.enabled = enabled
        self.max_events = max_events
        self._factory = observer_factory or PassiveTcpObserver
        self._observers: dict[str, PassiveTcpObserver] = {}
        self._lock = threading.Lock()

    def ensure(self, interface: str) -> None:
        """Start (or restart, if its capture thread died) the observer of an interface."""
        if not self.enabled:
            return
        with self._lock:
            observer = self._observers.get(interface)
            if observer is not None and observer.running:
                return
            if observer is not None:
                LOG.warning("Passive observer on %s is not running (interface recreated?); restarting", interface)
                observer.stop()
                self._observers.pop(interface, None)
            observer = self._factory(interface, self.max_events)
            observer.start()
            self._observers[interface] = observer

    def snapshot(self, interface: str, window_sec: int, flow_filter: FlowFilter | None = None) -> PassiveSnapshot:
        if not self.enabled:
            return PassiveSnapshot()
        try:
            self.ensure(interface)
            with self._lock:
                observer = self._observers[interface]
            return observer.snapshot(window_sec, flow_filter)
        except Exception as exc:
            LOG.warning("Passive snapshot failed on %s: %s", interface, exc)
            return PassiveSnapshot(error=f"{type(exc).__name__}: {exc}")

    def release(self, interface: str) -> None:
        with self._lock:
            observer = self._observers.pop(interface, None)
        if observer is not None:
            observer.stop()

    def interfaces(self) -> list[str]:
        with self._lock:
            return sorted(self._observers)

    def stop_all(self) -> None:
        with self._lock:
            observers = list(self._observers.values())
            self._observers.clear()
        for observer in observers:
            observer.stop()


def _matches(event: TcpEvent, compiled: CompiledFilter | None, local_addrs) -> bool:
    if compiled is None:
        return True
    if compiled.protocol not in ("tcp", "any"):
        return False
    # Treat both directions as the same application flow so ACKs contribute RTT
    # samples and reverse-direction TCP is not discarded.
    return _matches_direction(
        event.src, event.dst, event.sport, event.dport, compiled, local_addrs
    ) or _matches_direction(
        event.dst, event.src, event.dport, event.sport, compiled, local_addrs
    )


def _matches_direction(src: str, dst: str, sport: int, dport: int, compiled: CompiledFilter, local_addrs) -> bool:
    # On a WAN interface the LAN source prefix is no longer visible: masquerade
    # rewrote it to the interface address. The interface's own addresses are
    # therefore accepted as aliases of the source prefix.
    if compiled.src_net is not None and src not in local_addrs and not _in_network(src, compiled.src_net):
        return False
    if compiled.dst_net is not None and not _in_network(dst, compiled.dst_net):
        return False
    if compiled.src_port is not None and sport != compiled.src_port:
        return False
    if compiled.dst_port is not None and dport != compiled.dst_port:
        return False
    return True


def _in_network(address: str, network) -> bool:
    try:
        return ipaddress.ip_address(address) in network
    except ValueError:
        return False


def _seq_leq(a: int, b: int) -> bool:
    return ((b - a) & 0xFFFFFFFF) < 0x80000000
