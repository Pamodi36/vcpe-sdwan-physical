"""WAN pinning of WireGuard outer packets (YANG bind-wan-link -> Forwarder wan_link)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from forwarder.models import ForwarderState, Interface, WireGuardPeer, WireGuardTunnel  # noqa: E402
from forwarder.renderer import Renderer  # noqa: E402

KEY_REF = "test-key"


def _renderer(tmp_path: Path) -> Renderer:
    secrets = tmp_path / "var/lib/forwarder/secrets.json"
    secrets.parent.mkdir(parents=True)
    secrets.write_text(json.dumps({KEY_REF: "dummy-private-key"}), encoding="utf-8")
    return Renderer(tmp_path)


def _state(**tunnels: WireGuardTunnel) -> ForwarderState:
    state = ForwarderState()
    state.wan_link_map = {"UPL1": "ens5", "UPL2": "ens6"}
    for name in ("ens5", "ens6"):
        state.interfaces[name] = Interface(name=name, role="wan", admin_state="up", address_mode="dhcp")
    for tunnel_id, tunnel in tunnels.items():
        state.tunnels[tunnel_id] = tunnel
        state.peers[tunnel_id] = {
            "cpe-2": WireGuardPeer(public_key="peerkey=", endpoint="10.79.26.190:51820", allowed_ips=["10.0.2.0/24"])
        }
    return state


def _tunnel(port: int, wan_link: str | None) -> WireGuardTunnel:
    return WireGuardTunnel(
        private_key_ref=KEY_REF, listen_port=port, local_addresses=["10.200.11.1"], wan_link=wan_link
    )


def _tunnel_phase(renderer: Renderer, previous: ForwarderState, current: ForwarderState) -> list[str]:
    return renderer.render_transition(previous, current, "rev-0001").phases["tunnels"]


def test_model_accepts_wan_link_and_stays_backward_compatible():
    assert WireGuardTunnel.model_validate(
        {"listen_port": 51820, "local_addresses": ["10.200.11.1"], "wan_link": "UPL1"}
    ).wan_link == "UPL1"
    assert WireGuardTunnel.model_validate({"listen_port": 51820, "local_addresses": ["10.200.11.1"]}).wan_link is None


def test_tunnel_with_wan_link_is_pinned_to_the_wan_table(tmp_path):
    renderer = _renderer(tmp_path)
    commands = _tunnel_phase(renderer, ForwarderState(), _state(**{"wg-upl1-upl2": _tunnel(51821, "UPL1")}))
    text = "\n".join(commands)

    mark = 0x40000000 | 51821
    assert f"wg set wg-upl1-upl2 fwmark 0x{mark:x}" in text
    assert f"ip rule add fwmark 0x{mark:x}/0xffffffff lookup $((20000 + $(printf '%s' ens5 | cksum" in text
    assert f"ip rule add fwmark 0x{mark:x}/0xffffffff unreachable priority 401" in text
    # The pinning is applied after the WireGuard configuration.
    assert text.index("wg syncconf wg-upl1-upl2") < text.index(f"wg set wg-upl1-upl2 fwmark 0x{mark:x}")


def test_wan_table_expression_matches_udhcpc_script():
    """The shell expression must give the same table as forwarder-udhcpc-script."""
    expression = Renderer._wan_table_expression("ens5")
    rendered = subprocess.run(["bash", "-c", f"echo {expression}"], capture_output=True, text=True, check=True)
    cksum = subprocess.run(["bash", "-c", "printf '%s' ens5 | cksum | awk '{print $1}'"],
                           capture_output=True, text=True, check=True)
    assert int(rendered.stdout) == 20000 + int(cksum.stdout) % 10000


def test_tunnel_without_wan_link_keeps_previous_behaviour(tmp_path):
    renderer = _renderer(tmp_path)
    commands = _tunnel_phase(renderer, ForwarderState(), _state(**{"wg-upl1-upl1": _tunnel(51820, None)}))
    text = "\n".join(commands)
    assert "wg set wg-upl1-upl1 fwmark 0" in text
    assert "ip rule add" not in text


def test_unknown_wan_link_is_not_pinned(tmp_path):
    renderer = _renderer(tmp_path)
    commands = _tunnel_phase(renderer, ForwarderState(), _state(**{"wg-x": _tunnel(51830, "UPL9")}))
    text = "\n".join(commands)
    assert "not resolvable" in text
    assert "wg set wg-x fwmark 0" in text
    assert "ip rule add" not in text


def test_removing_wan_link_or_tunnel_removes_rules(tmp_path):
    renderer = _renderer(tmp_path)
    pinned = _state(**{"wg-upl2-upl2": _tunnel(51823, "UPL2")})
    unpinned = _state(**{"wg-upl2-upl2": _tunnel(51823, None)})
    mark = f"0x{0x40000000 | 51823:x}/0xffffffff"

    text = "\n".join(_tunnel_phase(renderer, pinned, unpinned))
    assert f"ip rule del fwmark {mark} priority 400" in text
    assert "wg set wg-upl2-upl2 fwmark 0" in text

    text = "\n".join(_tunnel_phase(renderer, pinned, ForwarderState()))
    assert f"ip rule del fwmark {mark} priority 400" in text
    assert f"ip rule del fwmark {mark} priority 401" in text


def test_reapply_is_idempotent(tmp_path):
    """Old rules are deleted before being added again, so repeated transactions do not pile up rules."""
    renderer = _renderer(tmp_path)
    state = _state(**{"wg-upl1-upl1": _tunnel(51820, "UPL1")})
    commands = _tunnel_phase(renderer, state, state)
    mark = f"0x{0x40000000 | 51820:x}/0xffffffff"
    delete = next(i for i, c in enumerate(commands) if f"ip rule del fwmark {mark} priority 400" in c)
    add = next(i for i, c in enumerate(commands) if f"ip rule add fwmark {mark}" in c)
    assert delete < add


@pytest.mark.parametrize("port", [51820, 51821, 51822, 51823])
def test_marks_do_not_collide_with_existing_mark_spaces(port):
    mark = Renderer(Path("/nonexistent"))._tunnel_pin_mark(port)
    assert mark & Renderer.RETURN_MARK_FLAG == 0          # return-path marks
    assert mark > 0xFFFF                                   # steering/path marks are 0x100 + n
