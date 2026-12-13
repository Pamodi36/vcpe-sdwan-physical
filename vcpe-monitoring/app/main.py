from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse

from .clock_sync import ClockSyncChecker
from .influx import InfluxWriter
from .interface_resolver import InterfaceResolutionError, InterfaceResolver
from .iperf_server import Iperf3Server
from .job_store import JobStore
from .jobs import JobManager
from .models import FlowMonitoringRequest, JobResponse, TunnelMonitoringRequest
from .passive_tcp import PassiveManager
from .settings import Settings
from .stamp import StampReflector

settings = Settings.from_env()
logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
LOG = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    writer = InfluxWriter(settings)
    resolver = InterfaceResolver(settings)
    clock_checker = ClockSyncChecker(settings)
    passive = PassiveManager(enabled=settings.passive_enabled, max_events=settings.passive_max_events)
    stamp_reflector = StampReflector(settings, clock_checker)
    iperf_server = Iperf3Server(settings)
    store = JobStore(settings.state_dir) if settings.job_persistence_enabled else None

    await clock_checker.start()
    await stamp_reflector.start()
    await iperf_server.start()

    manager = JobManager(settings, resolver, writer, passive, clock_checker, store)
    app.state.writer = writer
    app.state.manager = manager
    app.state.clock_checker = clock_checker
    app.state.iperf_server = iperf_server
    app.state.stamp_reflector = stamp_reflector
    app.state.passive = passive

    restored = await manager.restore()
    LOG.info(
        "vcpe-monitoring starting WAN map=%s Influx=%s STAMP=%s iperf3-server=%s passive=%s "
        "latency-basis=%s restored-jobs=%s",
        settings.wan_link_map,
        "enabled" if writer.enabled else "disabled",
        "running" if stamp_reflector.running else ("disabled" if not settings.stamp_enabled else "FAILED"),
        iperf_server.running,
        settings.passive_enabled,
        settings.latency_basis,
        restored,
    )
    try:
        yield
    finally:
        await manager.stop_all()
        passive.stop_all()
        stamp_reflector.stop()
        await iperf_server.stop()
        await clock_checker.stop()
        writer.close()


app = FastAPI(title="SD-WAN CPE Hybrid Monitoring API", version="1.3.0", lifespan=lifespan)


@app.exception_handler(InterfaceResolutionError)
async def interface_error_handler(_, exc: InterfaceResolutionError):
    return JSONResponse(status_code=422, content={"detail": str(exc)})


async def _health_report() -> dict:
    manager: JobManager = app.state.manager
    writer: InfluxWriter = app.state.writer
    clock_checker: ClockSyncChecker = app.state.clock_checker
    iperf_server: Iperf3Server = app.state.iperf_server
    reflector: StampReflector = app.state.stamp_reflector
    passive: PassiveManager = app.state.passive

    jobs = await manager.counts()
    # ping() is a blocking HTTP call (up to the client timeout when InfluxDB is down);
    # running it on the event loop would freeze every STAMP measurement meanwhile.
    influx_reachable = await asyncio.to_thread(writer.ping)
    clock = clock_checker.cached_status
    problems: list[str] = []
    if settings.stamp_enabled and not reflector.running:
        problems.append(f"stamp reflector not running: {reflector.last_error or 'unknown error'}")
    if writer.enabled and influx_reachable is False:
        problems.append("influxdb unreachable")
    if not writer.enabled and settings.influx_enabled:
        problems.append("influxdb writer not configured")
    if jobs.get("failing"):
        problems.append(f"{jobs['failing']} monitoring job(s) failing")

    return {
        # "healthy" = process alive and every dependency OK; "degraded" = alive but
        # measurements are not (fully) reaching the Agent. See "problems".
        "status": "degraded" if problems else "healthy",
        "problems": problems,
        "jobs": jobs,
        # Measurement results worth a look (e.g. a path without replies); they do
        # not make the service unhealthy.
        "jobs_with_issues": await manager.issues(),
        "influx_configured": writer.enabled,
        "influx_reachable": influx_reachable,
        "clock_synchronized": clock.synchronized,
        "clock_error_bound_ms": round(clock.error_bound_s * 1000.0, 6) if clock.error_bound_s is not None else None,
        "latency_basis": settings.latency_basis,
        "stamp_reflector_port": settings.stamp_port if reflector.running else None,
        "stamp_reflector_sessions": reflector.session_count,
        "iperf3_server_port": settings.iperf_server_port if iperf_server.running else None,
        "passive_interfaces": passive.interfaces(),
    }


@app.get("/health")
async def health():
    """Liveness: always HTTP 200 while the process runs; details in the body."""
    return await _health_report()


@app.get("/ready")
async def ready():
    """Readiness: HTTP 503 while measurements cannot reach the Agent."""
    report = await _health_report()
    return JSONResponse(status_code=200 if report["status"] == "healthy" else 503, content=report)


@app.get("/api/v1/monitoring/jobs")
async def list_jobs():
    manager: JobManager = app.state.manager
    return {"items": await manager.list_jobs()}


@app.post("/api/v1/monitoring/flows", response_model=JobResponse)
async def start_flow(request: FlowMonitoringRequest):
    manager: JobManager = app.state.manager
    handle, updated = await manager.start_flow(request)
    return JobResponse(
        status="running",
        job_type="flow",
        job_key=f"{request.flow_id}:{request.wan_link}",
        interface=handle.interface,
        updated=updated,
    )


@app.delete("/api/v1/monitoring/flows/{flow_id}/{wan_link}", response_model=JobResponse)
async def stop_flow(flow_id: str, wan_link: str):
    manager: JobManager = app.state.manager
    try:
        await manager.stop_flow(flow_id, wan_link)
    except KeyError:
        raise HTTPException(status_code=404, detail="flow monitoring job not found")
    return JobResponse(status="stopped", job_type="flow", job_key=f"{flow_id}:{wan_link}")


@app.post("/api/v1/monitoring/tunnels", response_model=JobResponse)
async def start_tunnel(request: TunnelMonitoringRequest):
    manager: JobManager = app.state.manager
    handle, updated = await manager.start_tunnel(request)
    return JobResponse(
        status="running",
        job_type="tunnel",
        job_key=request.tunnel_id,
        interface=handle.interface,
        updated=updated,
    )


@app.delete("/api/v1/monitoring/tunnels/{tunnel_id}", response_model=JobResponse)
async def stop_tunnel(tunnel_id: str):
    manager: JobManager = app.state.manager
    try:
        await manager.stop_tunnel(tunnel_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="tunnel monitoring job not found")
    return JobResponse(status="stopped", job_type="tunnel", job_key=tunnel_id)
