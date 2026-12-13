from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field

LATENCY_BASES = ("rtt", "half_rtt")
FLOW_ACTIVE_PROBES = ("icmp", "stamp")
FLOW_BANDWIDTH_MODES = ("auto", "never")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    return int(raw) if raw not in (None, "") else default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    return float(raw) if raw not in (None, "") else default


def _env_choice(name: str, default: str, choices: tuple[str, ...]) -> str:
    raw = os.getenv(name)
    if raw in (None, ""):
        return default
    value = raw.strip().lower()
    if value not in choices:
        raise ValueError(f"{name} must be one of {', '.join(choices)} (got {raw!r})")
    return value


def _load_ip_map(name: str, raw: str | None) -> dict[str, str]:
    """JSON object {"<logical WAN>": "<IPv4/IPv6 address>"}; empty when unset."""
    if not raw or not raw.strip():
        return {}
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    result: dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise ValueError(f"{name} keys and values must be strings")
        result[key] = str(ipaddress.ip_address(item.strip()))
    return result


def _load_wan_map(raw: str | None) -> dict[str, str]:
    if not raw:
        return {}
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("WAN_LINK_MAP_JSON must be a JSON object")
    result: dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise ValueError("WAN_LINK_MAP_JSON keys and values must be strings")
        result[key] = item
    return result


@dataclass(slots=True)
class Settings:
    api_bind: str = "0.0.0.0"
    api_port: int = 9100

    influx_url: str = "http://127.0.0.1:8086"
    influx_org: str = "thesis"
    influx_bucket: str = "vcpe"
    influx_token: str = ""
    influx_enabled: bool = True

    wan_link_map: dict[str, str] = field(default_factory=dict)

    # Semantics of the legacy latency_ms/jitter_ms fields consumed by the Agent.
    # "rtt": round-trip delay (default, never depends on clock synchronization).
    # "half_rtt": round-trip delay / 2, an approximation of one-way delay.
    # True one-way delays are only exported in forward_/reverse_delay_ms.
    latency_basis: str = "rtt"

    # Active probe for underlay flow jobs. Underlay traffic classes target Internet
    # hosts (8.8.8.8, ...) that answer ICMP echo but never STAMP, so "icmp" measures
    # towards the real destination. "stamp" restores the previous behaviour.
    flow_active_probe: str = "icmp"
    # ICMP towards third-party hosts is paced gently: routers and public servers
    # rate-limit echo replies, which would show up as false loss.
    icmp_min_spacing_ms: float = 100.0
    icmp_max_probe_count: int = 100
    icmp_reply_wait_ms: int = 1000
    icmp_payload_bytes: int = 56

    # Hosts that drop ping but serve TCP (e.g. web servers): when a flow's ICMP window
    # gets no reply at all, the same window is measured with TCP connects to the
    # flow's destination port (or tcp_probe_default_port). If TCP answers, ICMP is
    # skipped for that job for icmp_recheck_sec. A dead path fails both: 100 % loss.
    flow_tcp_fallback: bool = True
    tcp_probe_default_port: int = 443
    tcp_probe_count: int = 10
    tcp_probe_spacing_ms: float = 200.0
    tcp_connect_timeout_ms: int = 1000
    icmp_recheck_sec: float = 600.0

    # Bandwidth of underlay flows: iperf3 through the flow's WAN towards a host that
    # runs an iperf3 server (normally the peer CPE WAN address), never towards the
    # traffic-class destination. "auto": only when the SLO has min_bandwidth_kbps.
    flow_bandwidth_probes: str = "auto"
    bandwidth_targets: dict[str, str] = field(default_factory=dict)
    # A bandwidth result is shared by all jobs on the same interface and target
    # for this many seconds (two flows on UPL1 do not run two iperf3 tests).
    bandwidth_share_sec: float = 30.0

    # STAMP / RFC 8762 base unauthenticated mode.
    stamp_enabled: bool = True
    stamp_port: int = 862
    stamp_reply_wait_ms: int = 1000
    stamp_clock_sync_check: bool = True
    stamp_assume_clock_synced: bool = False
    # Error estimate advertised when the error bound is not known from chrony
    # (RFC 4656 4.1.2: multiplier * 2^(scale - 32) seconds).
    stamp_error_scale: int = 10
    stamp_error_multiplier: int = 4
    # One-way delays are exported only when local + remote clock error <= this bound.
    stamp_max_one_way_clock_error_ms: float = 1.0
    # Reflector sessions idle for longer than this are forgotten.
    stamp_session_idle_sec: float = 120.0

    # Passive TCP observation.
    passive_enabled: bool = True
    passive_max_events: int = 100_000

    # iperf3 bandwidth measurement. The local server is optional but convenient in
    # a two-CPE lab because every peer automatically exposes a measurement endpoint.
    iperf_port: int = 5201
    iperf_duration_sec: int = 3
    iperf_process_timeout_sec: float = 12.0
    iperf_bind_device: bool = True
    iperf_parallel_streams: int = 1
    iperf_server_enabled: bool = True
    iperf_server_port: int = 5201
    iperf_server_bind: str = "0.0.0.0"

    run_probe_immediately: bool = True
    # Minimum pause between two runs of the same job when a run takes longer than
    # its interval (for example CRITICAL verification windows).
    run_min_gap_sec: float = 0.2

    # Persist monitoring jobs so that a container restart does not silently stop
    # all measurements until the Agent reconfigures them.
    state_dir: str = "/var/lib/vcpe-monitoring"
    job_persistence_enabled: bool = True

    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            api_bind=os.getenv("API_BIND", "0.0.0.0"),
            api_port=_env_int("API_PORT", 9100),
            influx_url=os.getenv("INFLUX_URL", "http://127.0.0.1:8086"),
            influx_org=os.getenv("INFLUX_ORG", "thesis"),
            influx_bucket=os.getenv("INFLUX_BUCKET", "vcpe"),
            influx_token=os.getenv("INFLUX_TOKEN", ""),
            influx_enabled=_env_bool("INFLUX_ENABLED", True),
            wan_link_map=_load_wan_map(os.getenv("WAN_LINK_MAP_JSON")),
            latency_basis=_env_choice("LATENCY_BASIS", "rtt", LATENCY_BASES),
            flow_active_probe=_env_choice("FLOW_ACTIVE_PROBE", "icmp", FLOW_ACTIVE_PROBES),
            icmp_min_spacing_ms=_env_float("ICMP_MIN_SPACING_MS", 100.0),
            icmp_max_probe_count=_env_int("ICMP_MAX_PROBE_COUNT", 100),
            icmp_reply_wait_ms=_env_int("ICMP_REPLY_WAIT_MS", 1000),
            icmp_payload_bytes=_env_int("ICMP_PAYLOAD_BYTES", 56),
            flow_tcp_fallback=_env_bool("FLOW_TCP_FALLBACK", True),
            tcp_probe_default_port=_env_int("TCP_PROBE_DEFAULT_PORT", 443),
            tcp_probe_count=_env_int("TCP_PROBE_COUNT", 10),
            tcp_probe_spacing_ms=_env_float("TCP_PROBE_SPACING_MS", 200.0),
            tcp_connect_timeout_ms=_env_int("TCP_CONNECT_TIMEOUT_MS", 1000),
            icmp_recheck_sec=_env_float("ICMP_RECHECK_SEC", 600.0),
            flow_bandwidth_probes=_env_choice("FLOW_BANDWIDTH_PROBES", "auto", FLOW_BANDWIDTH_MODES),
            bandwidth_targets=_load_ip_map("BANDWIDTH_TARGETS_JSON", os.getenv("BANDWIDTH_TARGETS_JSON")),
            bandwidth_share_sec=_env_float("BANDWIDTH_SHARE_SEC", 30.0),
            stamp_enabled=_env_bool("STAMP_ENABLED", True),
            stamp_port=_env_int("STAMP_PORT", 862),
            stamp_reply_wait_ms=_env_int("STAMP_REPLY_WAIT_MS", 1000),
            stamp_clock_sync_check=_env_bool("STAMP_CLOCK_SYNC_CHECK", True),
            stamp_assume_clock_synced=_env_bool("STAMP_ASSUME_CLOCK_SYNCED", False),
            stamp_error_scale=_env_int("STAMP_ERROR_SCALE", 10),
            stamp_error_multiplier=_env_int("STAMP_ERROR_MULTIPLIER", 4),
            stamp_max_one_way_clock_error_ms=_env_float("STAMP_MAX_ONE_WAY_CLOCK_ERROR_MS", 1.0),
            stamp_session_idle_sec=_env_float("STAMP_SESSION_IDLE_SEC", 120.0),
            passive_enabled=_env_bool("PASSIVE_ENABLED", True),
            passive_max_events=_env_int("PASSIVE_MAX_EVENTS", 100_000),
            iperf_port=_env_int("IPERF_PORT", 5201),
            iperf_duration_sec=_env_int("IPERF_DURATION_SEC", 3),
            iperf_process_timeout_sec=_env_float("IPERF_PROCESS_TIMEOUT_SEC", 12.0),
            iperf_bind_device=_env_bool("IPERF_BIND_DEVICE", True),
            iperf_parallel_streams=_env_int("IPERF_PARALLEL_STREAMS", 1),
            iperf_server_enabled=_env_bool("IPERF_SERVER_ENABLED", True),
            iperf_server_port=_env_int("IPERF_SERVER_PORT", 5201),
            iperf_server_bind=os.getenv("IPERF_SERVER_BIND", "0.0.0.0"),
            run_probe_immediately=_env_bool("RUN_PROBE_IMMEDIATELY", True),
            run_min_gap_sec=_env_float("RUN_MIN_GAP_SEC", 0.2),
            state_dir=os.getenv("MONITORING_STATE_DIR", "/var/lib/vcpe-monitoring"),
            job_persistence_enabled=_env_bool("JOB_PERSISTENCE_ENABLED", True),
            log_level=os.getenv("LOG_LEVEL", "INFO"),
        )
