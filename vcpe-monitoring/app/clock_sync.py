from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass

from .settings import Settings

LOG = logging.getLogger(__name__)

_FLOAT = r"([-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)"


@dataclass(frozen=True, slots=True)
class ClockStatus:
    """Host clock synchronization state.

    ``error_bound_s`` is the maximum expected absolute clock error in seconds, or
    ``None`` when it is unknown. With chrony it is computed as documented by chrony:
    ``|system time offset| + root dispersion + root delay / 2``.
    """

    synchronized: bool
    error_bound_s: float | None = None


def configured_error_bound_s(settings: Settings) -> float:
    """Error bound represented by STAMP_ERROR_SCALE/STAMP_ERROR_MULTIPLIER (RFC 4656 4.1.2)."""
    multiplier = max(1, settings.stamp_error_multiplier & 0xFF)
    scale = settings.stamp_error_scale & 0x3F
    return multiplier * 2.0 ** (scale - 32)


def parse_chrony_tracking(text: str) -> ClockStatus:
    """Parse ``chronyc tracking`` output into a ClockStatus."""
    leap = re.search(r"^Leap status\s*:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
    synchronized = bool(leap and leap.group(1).strip().lower() == "normal")
    if not synchronized:
        return ClockStatus(False, None)

    def _seconds(label: str) -> float | None:
        match = re.search(rf"^{label}\s*:\s*{_FLOAT}\s+seconds", text, re.MULTILINE | re.IGNORECASE)
        return float(match.group(1)) if match else None

    offset = _seconds("System time")
    root_delay = _seconds("Root delay")
    root_dispersion = _seconds("Root dispersion")
    if offset is None or root_delay is None or root_dispersion is None:
        return ClockStatus(True, None)
    return ClockStatus(True, abs(offset) + root_dispersion + root_delay / 2.0)


class ClockSyncChecker:
    """Tracks whether the host clock is synchronized and how large its error can be.

    vcpe-monitoring runs with host networking, but not the host filesystem. Therefore
    chronyc queries the host chronyd command socket over loopback UDP instead of relying
    on /run/chrony/chronyd.sock inside the container.

    Probe code must use ``cached_status``: it is refreshed in the background and does
    not spawn a chronyc process for every measurement run.
    """

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        if settings.stamp_assume_clock_synced:
            self.cached_status = ClockStatus(True, configured_error_bound_s(settings))
        else:
            self.cached_status = ClockStatus(False, None)
        self._task: asyncio.Task | None = None

    @property
    def cached(self) -> bool:
        """Backward-compatible boolean view of the cached status."""
        return self.cached_status.synchronized

    async def start(self) -> None:
        await self.status()
        if self.settings.stamp_clock_sync_check and not self.settings.stamp_assume_clock_synced:
            self._task = asyncio.create_task(self._refresh_loop(), name="clock-sync-refresh")

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def status(self) -> ClockStatus:
        if self.settings.stamp_assume_clock_synced:
            self.cached_status = ClockStatus(True, configured_error_bound_s(self.settings))
            return self.cached_status
        if not self.settings.stamp_clock_sync_check:
            self.cached_status = ClockStatus(False, None)
            return self.cached_status

        try:
            proc = await asyncio.create_subprocess_exec(
                "chronyc", "-h", "127.0.0.1", "tracking",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=2.0)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.communicate()
                raise
            self.cached_status = parse_chrony_tracking(stdout.decode(errors="replace"))
        except Exception:
            LOG.debug("Unable to determine host chrony synchronization state", exc_info=True)
            self.cached_status = ClockStatus(False, None)
        return self.cached_status

    async def synchronized(self) -> bool:
        return (await self.status()).synchronized

    async def _refresh_loop(self) -> None:
        while True:
            await asyncio.sleep(30)
            await self.status()
