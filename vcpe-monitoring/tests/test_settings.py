from __future__ import annotations

import pytest

from app.settings import Settings


def test_defaults_measure_flows_with_icmp(monkeypatch):
    for name in ("FLOW_ACTIVE_PROBE", "BANDWIDTH_TARGETS_JSON", "FLOW_BANDWIDTH_PROBES"):
        monkeypatch.delenv(name, raising=False)
    settings = Settings.from_env()
    assert settings.flow_active_probe == "icmp"
    assert settings.flow_bandwidth_probes == "auto"
    assert settings.bandwidth_targets == {}


def test_bandwidth_targets_json(monkeypatch):
    monkeypatch.setenv("BANDWIDTH_TARGETS_JSON", '{"UPL1": " 192.0.2.20 ", "UPL2": "198.51.100.20"}')
    assert Settings.from_env().bandwidth_targets == {"UPL1": "192.0.2.20", "UPL2": "198.51.100.20"}


@pytest.mark.parametrize("raw", ['{"UPL1": "not-an-ip"}', '["192.0.2.20"]'])
def test_invalid_bandwidth_targets_fail_fast(monkeypatch, raw):
    monkeypatch.setenv("BANDWIDTH_TARGETS_JSON", raw)
    with pytest.raises(ValueError):
        Settings.from_env()


def test_invalid_flow_probe_fails_fast(monkeypatch):
    monkeypatch.setenv("FLOW_ACTIVE_PROBE", "twamp")
    with pytest.raises(ValueError):
        Settings.from_env()
