from __future__ import annotations

import asyncio
import logging
from pathlib import Path

from .settings import Settings

LOG = logging.getLogger(__name__)


class Iperf3Server:
    """Optional local iperf3 server used by the peer CPE/measurement node."""

    def __init__(self, settings: Settings, log_path: str | Path = "/tmp/vcpe-iperf3-server.log") -> None:
        self.settings = settings
        self.log_path = Path(log_path)
        self._process: asyncio.subprocess.Process | None = None

    def _log_tail(self, max_chars: int = 500) -> str:
        try:
            return self.log_path.read_text(errors="replace")[-max_chars:].strip() or "no output"
        except OSError:
            return "no output"

    @property
    def running(self) -> bool:
        return self._process is not None and self._process.returncode is None

    async def start(self) -> None:
        if not self.settings.iperf_server_enabled or self.running:
            return

        args = [
            "iperf3",
            "-s",
            "-p",
            str(self.settings.iperf_server_port),
            # iperf3 prints a report for every test. Its output must not go to a pipe
            # that nobody reads: once the pipe buffer is full the server blocks and
            # every later bandwidth test hangs until the client timeout.
            "--logfile",
            str(self.log_path),
        ]
        if self.settings.iperf_server_bind:
            args.extend(["-B", self.settings.iperf_server_bind])

        self._process = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.sleep(0.2)
        if self._process.returncode is not None:
            returncode = self._process.returncode
            self._process = None
            raise RuntimeError(f"iperf3 server failed to start (exit {returncode}): {self._log_tail()}")
        LOG.info("iperf3 server listening on TCP/%s", self.settings.iperf_server_port)

    async def stop(self) -> None:
        process = self._process
        self._process = None
        if process is None or process.returncode is not None:
            return
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), timeout=2.0)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
