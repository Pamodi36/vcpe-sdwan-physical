"""API handler tests.

The handlers are called directly (no HTTP client needed). When FastAPI is not
installed (for example on a development laptop), a minimal stand-in is used so the
handler logic can still be exercised; inside the container the real FastAPI is used.
"""
from __future__ import annotations

import asyncio
import importlib
import json
import sys
import time
import types

import pytest


def _install_fastapi_stub(monkeypatch) -> None:
    from starlette.responses import JSONResponse

    class FastAPI:
        def __init__(self, *args, **kwargs):
            self.state = types.SimpleNamespace()

        def _decorator(self, *args, **kwargs):
            return lambda func: func

        get = post = delete = put = exception_handler = _decorator

    class HTTPException(Exception):
        def __init__(self, status_code: int, detail: str | None = None):
            super().__init__(detail)
            self.status_code = status_code
            self.detail = detail

    fastapi_mod = types.ModuleType("fastapi")
    fastapi_mod.FastAPI = FastAPI
    fastapi_mod.HTTPException = HTTPException
    responses_mod = types.ModuleType("fastapi.responses")
    responses_mod.JSONResponse = JSONResponse
    monkeypatch.setitem(sys.modules, "fastapi", fastapi_mod)
    monkeypatch.setitem(sys.modules, "fastapi.responses", responses_mod)


@pytest.fixture()
def main_module(monkeypatch):
    try:
        import fastapi  # noqa: F401
    except ImportError:
        _install_fastapi_stub(monkeypatch)
    monkeypatch.delitem(sys.modules, "app.main", raising=False)
    return importlib.import_module("app.main")


class _Writer:
    enabled = True

    def __init__(self, reachable=True, delay=0.0):
        self.reachable = reachable
        self.delay = delay

    def ping(self):
        time.sleep(self.delay)  # blocking, like the real InfluxDB client
        return self.reachable


class _Reflector:
    def __init__(self, running=True):
        self.running = running
        self.last_error = None if running else "cannot bind UDP/862: [Errno 98] Address already in use"
        self.session_count = 0


class _Iperf:
    running = False


class _Passive:
    def interfaces(self):
        return ["ens5"]


class _Manager:
    def __init__(self, failing=0):
        self.failing = failing

    async def counts(self):
        return {"total": 2, "flows": 1, "tunnels": 1, "failing": self.failing, "with_issues": 0}

    async def issues(self):
        return []


def _wire(main, *, writer=None, reflector=None, failing=0):
    from app.clock_sync import ClockSyncChecker
    from app.settings import Settings

    main.app.state.manager = _Manager(failing)
    main.app.state.writer = writer or _Writer()
    main.app.state.clock_checker = ClockSyncChecker(Settings(stamp_clock_sync_check=False))
    main.app.state.iperf_server = _Iperf()
    main.app.state.stamp_reflector = reflector or _Reflector()
    main.app.state.passive = _Passive()


def test_health_reports_healthy(main_module):
    _wire(main_module)
    report = asyncio.run(main_module.health())
    assert report["status"] == "healthy"
    assert report["problems"] == []
    assert report["latency_basis"] == main_module.settings.latency_basis
    response = asyncio.run(main_module.ready())
    assert response.status_code == 200


def test_health_reports_degraded_dependencies(main_module):
    # Regression: /health always answered "healthy".
    _wire(main_module, writer=_Writer(reachable=False), reflector=_Reflector(running=False), failing=1)
    report = asyncio.run(main_module.health())
    assert report["status"] == "degraded"
    assert any("reflector" in problem for problem in report["problems"])
    assert "influxdb unreachable" in report["problems"]
    assert "1 monitoring job(s) failing" in report["problems"]
    response = asyncio.run(main_module.ready())
    assert response.status_code == 503
    assert json.loads(response.body)["status"] == "degraded"


def test_health_does_not_block_event_loop(main_module):
    # Regression: InfluxDB ping() ran on the event loop; with InfluxDB down every
    # STAMP train in flight was frozen until the HTTP client timed out.
    _wire(main_module, writer=_Writer(delay=0.5))

    async def scenario():
        ticks = 0

        async def ticker():
            nonlocal ticks
            while True:
                await asyncio.sleep(0.05)
                ticks += 1

        task = asyncio.create_task(ticker())
        await main_module.health()
        task.cancel()
        return ticks

    assert asyncio.run(scenario()) >= 5


@pytest.mark.skipif(not hasattr(__import__("os"), "geteuid") or __import__("os").geteuid() != 0,
                    reason="SO_BINDTODEVICE requires root/CAP_NET_RAW")
def test_lifespan_restores_job_and_measures_over_loopback(main_module, tmp_path, monkeypatch):
    """Full service start: reflector, job restore from disk, real STAMP over lo."""
    import socket

    from app.job_store import JobStore

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    settings = main_module.settings
    monkeypatch.setattr(settings, "stamp_port", port)
    monkeypatch.setattr(settings, "stamp_clock_sync_check", False)
    monkeypatch.setattr(settings, "stamp_reply_wait_ms", 200)
    monkeypatch.setattr(settings, "iperf_server_enabled", False)
    monkeypatch.setattr(settings, "influx_token", "")
    monkeypatch.setattr(settings, "state_dir", str(tmp_path))
    monkeypatch.setattr(settings, "job_persistence_enabled", True)
    JobStore(tmp_path).save(
        "tunnel:lo",
        "tunnel",
        {"tunnel_id": "lo", "destination_ip": "127.0.0.1", "probe_tools": ["stamp"], "interval_sec": 1},
    )

    async def scenario():
        async with main_module.lifespan(main_module.app):
            manager = main_module.app.state.manager
            deadline = asyncio.get_running_loop().time() + 10
            while True:
                jobs = await manager.list_jobs()
                if jobs and jobs[0].run_count >= 1:
                    break
                assert asyncio.get_running_loop().time() < deadline, "job did not run"
                await asyncio.sleep(0.05)
            report = await main_module.health()
            return jobs[0], report

    job, report = asyncio.run(scenario())
    assert job.job_key == "tunnel:lo"
    assert job.last_sample.loss_percent == 0.0
    assert job.last_sample.received_probe_count == job.last_sample.active_probe_count
    assert job.last_sample.latency_ms is not None
    assert report["stamp_reflector_port"] == port
    # Influx is not configured in this test, so the service reports itself degraded.
    assert report["status"] == "degraded"
