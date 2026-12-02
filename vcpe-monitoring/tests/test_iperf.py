from __future__ import annotations

import asyncio
import json

import pytest

import app.iperf_server as iperf_server_module
from app.iperf_server import Iperf3Server
from app.probes.iperf3 import parse_iperf3_json
from app.settings import Settings


def test_server_output_is_not_sent_to_unread_pipes(monkeypatch, tmp_path):
    # Regression: stdout/stderr were PIPEs that were never read; the per-test
    # reports filled the pipe buffer and the server blocked after some tests.
    captured = {}

    class FakeProcess:
        returncode = None

        def terminate(self):
            self.returncode = 0

        async def wait(self):
            return 0

    async def fake_exec(*args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(iperf_server_module.asyncio, "create_subprocess_exec", fake_exec)
    server = Iperf3Server(Settings(iperf_server_enabled=True), log_path=tmp_path / "iperf.log")

    async def scenario():
        await server.start()
        running = server.running
        await server.stop()
        return running

    assert asyncio.run(scenario()) is True
    assert captured["kwargs"]["stdout"] is asyncio.subprocess.DEVNULL
    assert captured["kwargs"]["stderr"] is asyncio.subprocess.DEVNULL
    assert "--logfile" in captured["args"]


def test_server_start_failure_reports_log(monkeypatch, tmp_path):
    log = tmp_path / "iperf.log"
    log.write_text("iperf3: error - unable to start listener for connections: Address already in use\n")

    class DeadProcess:
        returncode = 1

    async def fake_exec(*args, **kwargs):
        return DeadProcess()

    monkeypatch.setattr(iperf_server_module.asyncio, "create_subprocess_exec", fake_exec)
    server = Iperf3Server(Settings(iperf_server_enabled=True), log_path=log)
    with pytest.raises(RuntimeError, match="Address already in use"):
        asyncio.run(server.start())


def test_parse_iperf3_json_prefers_receiver_rate():
    payload = {"end": {"sum_sent": {"bits_per_second": 95e6}, "sum_received": {"bits_per_second": 90e6}}}
    assert parse_iperf3_json(json.dumps(payload)).available_bandwidth_kbps == 90_000.0


def test_parse_iperf3_json_error():
    result = parse_iperf3_json(json.dumps({"error": "the server is busy running a test. try again later"}))
    assert result.available_bandwidth_kbps is None
    assert "busy" in result.error
