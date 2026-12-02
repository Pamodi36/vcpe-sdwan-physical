from __future__ import annotations

import sys
import types
from datetime import datetime, timezone

from app.influx import InfluxWriter, build_point
from app.models import MetricSample, TunnelMonitoringRequest
from app.settings import Settings


class FakePoint:
    def __init__(self, measurement: str) -> None:
        self.measurement = measurement
        self.tags: dict[str, str] = {}
        self.fields: dict[str, object] = {}
        self.ts = None

    def tag(self, key, value):
        self.tags[key] = value
        return self

    def field(self, key, value):
        self.fields[key] = value
        return self

    def time(self, ts, precision=None):
        self.ts = ts
        return self


def _sample(**kwargs) -> MetricSample:
    base = dict(
        latency_ms=12.0,
        jitter_ms=0.4,
        loss_percent=0.0,
        measurement_state="CRITICAL",
        metric_source="stamp+iperf3",
        latency_basis="rtt",
        clock_synchronized=False,
        one_way_valid=False,
        bandwidth_test_overlap=True,
        active_probe_count=2000,
    )
    base.update(kwargs)
    return MetricSample(**base)


def test_only_object_identity_is_a_tag():
    # Regression: measurement_state/metric_source were tags, so every state change
    # created a new series and the Agent's last() mixed values across series.
    point = build_point(FakePoint, "sdwan_flow_metrics", {"flow_id": "257", "wan_link": "UPL1"}, _sample())
    assert point.tags == {"flow_id": "257", "wan_link": "UPL1"}
    assert point.fields["measurement_state"] == "CRITICAL"
    assert point.fields["metric_source"] == "stamp+iperf3"
    assert point.fields["latency_basis"] == "rtt"
    assert point.fields["latency_ms"] == 12.0
    assert point.fields["bandwidth_test_overlap"] is True
    assert point.fields["active_probe_count"] == 2000.0
    assert "available_bandwidth_kbps" not in point.fields  # None values are skipped


def test_writer_uses_sample_timestamp(monkeypatch):
    written = []

    class FakeWriteApi:
        def write(self, bucket, org, record):
            written.append((bucket, org, record))

    class FakeClient:
        def __init__(self, **kwargs):
            pass

        def write_api(self, write_options=None):
            return FakeWriteApi()

        def close(self):
            pass

    influx_mod = types.ModuleType("influxdb_client")
    influx_mod.InfluxDBClient = FakeClient
    influx_mod.Point = FakePoint
    influx_mod.WritePrecision = types.SimpleNamespace(NS="ns")
    client_mod = types.ModuleType("influxdb_client.client")
    write_api_mod = types.ModuleType("influxdb_client.client.write_api")
    write_api_mod.SYNCHRONOUS = object()
    monkeypatch.setitem(sys.modules, "influxdb_client", influx_mod)
    monkeypatch.setitem(sys.modules, "influxdb_client.client", client_mod)
    monkeypatch.setitem(sys.modules, "influxdb_client.client.write_api", write_api_mod)

    writer = InfluxWriter(Settings(influx_token="token"))
    stamp = datetime(2026, 11, 30, 1, 2, 3, tzinfo=timezone.utc)
    request = TunnelMonitoringRequest(tunnel_id="wg-upl1-upl1", destination_ip="10.200.0.2")
    assert writer.write_tunnel(request, _sample(timestamp=stamp)) is True
    bucket, org, point = written[0]
    assert (bucket, org) == ("vcpe", "thesis")
    assert point.tags == {"tunnel_id": "wg-upl1-upl1"}
    assert point.ts == stamp


def test_writer_disabled_without_token():
    writer = InfluxWriter(Settings(influx_token=""))
    assert writer.enabled is False
    request = TunnelMonitoringRequest(tunnel_id="wg0", destination_ip="10.200.0.2")
    assert writer.write_tunnel(request, _sample()) is False
