"""Three small helper fixes. Stdlib fakes only."""

from __future__ import annotations

import time

import pytest
from conftest import bind
from test_helper_race_and_canaries import AGENT, PageTransport, refresh_ok, write_record
from test_helper_refresh_outcomes import DownPage, interactive, refresh_only

from agent_login.mcp_bridge import BridgeError, McpBridge, _sse_frame
from agent_login.store import Store

# --- (1) an SSE frame answers only the id of the same type and value ---------


@pytest.mark.parametrize("frame_id", ["true", "1.0", '"1"'])
def test_an_sse_frame_with_a_look_alike_id_is_not_the_answer(frame_id):
    assert _sse_frame(['{"jsonrpc":"2.0","id":' + frame_id + ',"result":{}}'], 1) is None


def test_an_sse_frame_with_the_same_id_is_the_answer():
    assert _sse_frame(['{"jsonrpc":"2.0","id":1,"result":{}}'], 1) == {"jsonrpc": "2.0", "id": 1, "result": {}}


# --- (2) the refresh back-off runs on the monotonic clock --------------------


def test_a_wall_clock_jump_back_does_not_stretch_the_refresh_back_off(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    wall, mono = {"now": time.time()}, {"now": 500.0}
    page = DownPage()
    bind(root, url="https://mcp.test/mcp")
    bridge = McpBridge(
        service="tools",
        agent=AGENT,
        url="https://mcp.test/mcp",
        store=Store(root),
        transport=page,
        base_url="https://page.test",
        now=lambda: wall["now"],
        clock=lambda: mono["now"],
    )
    bridge._bearer()
    wall["now"] -= 200  # still inside the leeway, so a refresh stays due
    mono["now"] += 10
    bridge._bearer()
    assert page.calls == 1, "still inside the back-off"
    mono["now"] += 25
    bridge._bearer()
    assert page.calls == 2, "the back-off is 30 s of real time, whatever the wall clock did"


def test_a_wall_clock_jump_forward_does_not_skip_the_back_off(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    wall = {"now": time.time()}
    page = DownPage()
    bind(root, url="https://mcp.test/mcp")
    bridge = McpBridge(
        service="tools",
        agent=AGENT,
        url="https://mcp.test/mcp",
        store=Store(root),
        transport=page,
        base_url="https://page.test",
        now=lambda: wall["now"],
        clock=lambda: 500.0,
    )
    bridge._bearer()
    wall["now"] += 3600
    with pytest.raises(BridgeError):  # the token has expired, and no new attempt yet
        bridge._bearer()
    assert page.calls == 1


# --- (3) the message names the error's source -------------------------------


class ResetPage:
    """A raw OSError from the network, not wrapped in URLError."""

    def post_form(self, url, form):
        raise TimeoutError("timed out")


@pytest.mark.parametrize("has_record", [True, False], ids=["refresh-then-approve", "approve"])
def test_a_raw_network_error_is_not_called_a_file_failure(tmp_path, capsys, has_record):
    root = tmp_path / "keys"
    if has_record:
        write_record(root, stale=True)

    assert interactive(root, ResetPage()) == 1

    err = capsys.readouterr().err
    assert "file operation" not in err
    assert "unreachable" in err.splitlines()[-1]


@pytest.mark.parametrize("run", [refresh_only, interactive])
def test_a_save_failure_is_still_a_file_failure(tmp_path, capsys, monkeypatch, run):
    root = tmp_path / "keys"
    write_record(root, stale=True)

    def full_disk(self, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Store, "write", full_disk)

    assert run(root, PageTransport(refresh_ok())) == 1

    assert "a file operation failed (No space left on device)" in capsys.readouterr().err
