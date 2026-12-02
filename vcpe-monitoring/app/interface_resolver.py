from __future__ import annotations

import asyncio
import json
import re
import subprocess
from pathlib import Path

from .settings import Settings

SYS_CLASS_NET = Path("/sys/class/net")
# Linux interface names: at most 15 bytes (IFNAMSIZ - 1), no '/' or whitespace.
_IFNAME_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,15}$")


class InterfaceResolutionError(ValueError):
    pass


def validate_interface_name(interface: str) -> str:
    if not _IFNAME_RE.fullmatch(interface or "") or interface in {".", ".."}:
        raise InterfaceResolutionError(f"invalid Linux interface name {interface!r}")
    return interface


class InterfaceResolver:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def resolve_wan(self, wan_link: str, *, require_present: bool = True) -> str:
        interface = validate_interface_name(self.settings.wan_link_map.get(wan_link, wan_link))
        if require_present:
            self.ensure_exists(interface)
        return interface

    def resolve_tunnel(self, tunnel_id: str, *, require_present: bool = True) -> str:
        interface = validate_interface_name(tunnel_id)
        if require_present:
            self.ensure_exists(interface)
        return interface

    def exists(self, interface: str) -> bool:
        return (SYS_CLASS_NET / interface).exists()

    def ensure_exists(self, interface: str) -> None:
        validate_interface_name(interface)
        if not self.exists(interface):
            raise InterfaceResolutionError(
                f"Linux interface {interface!r} is not visible. "
                "Check WAN_LINK_MAP_JSON and use host networking for vcpe-monitoring."
            )

    async def get_ipv4_address(self, interface: str) -> str:
        self.ensure_exists(interface)
        process = await asyncio.create_subprocess_exec(
            "ip", "-4", "-j", "address", "show", "dev", interface,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await process.communicate()
        if process.returncode != 0:
            raise InterfaceResolutionError(
                stderr.decode(errors="replace").strip()
                or f"failed to inspect IPv4 address for {interface}"
            )

        records = json.loads(stdout.decode() or "[]")
        for record in records:
            for address in record.get("addr_info", []):
                if address.get("family") == "inet" and address.get("scope") in {"global", "site"}:
                    local = address.get("local")
                    if local:
                        return str(local)
        for record in records:
            for address in record.get("addr_info", []):
                if address.get("family") == "inet" and address.get("local"):
                    return str(address["local"])
        raise InterfaceResolutionError(f"interface {interface} has no IPv4 address")


def local_addresses(interface: str) -> set[str]:
    """All IPv4/IPv6 addresses configured on an interface (blocking, short timeout)."""
    try:
        completed = subprocess.run(
            ["ip", "-j", "address", "show", "dev", validate_interface_name(interface)],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        records = json.loads(completed.stdout or "[]") if completed.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, ValueError):
        return set()
    return {
        str(address["local"])
        for record in records
        for address in record.get("addr_info", [])
        if address.get("local")
    }


def mac_address(interface: str) -> str | None:
    """Lower-case MAC address of an interface, or None for L3-only devices (WireGuard)."""
    try:
        value = (SYS_CLASS_NET / validate_interface_name(interface) / "address").read_text().strip().lower()
    except (OSError, InterfaceResolutionError):
        return None
    if not value or value == "00:00:00:00:00:00":
        return None
    return value
