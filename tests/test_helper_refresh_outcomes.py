"""What a refresh answer means, and what the bridge does with it.

Only ``invalid_grant`` (other than ``agent_paused``) is a verdict on the token.
Stdlib fakes only; the token values are canaries.
"""

from __future__ import annotations

import io
import time

import pytest
from conftest import bind
from test_helper_race_and_canaries import (
    ACCESS2_CANARY,
    ACCESS_CANARY,
    AGENT,
    PageTransport,
    answers_of,
    make_script_server,
    refresh_ok,
    request_line,
    run_bridge_lines,
    write_record,
)

from agent_login.cli import main
from agent_login.device_flow import UrllibTransport
from agent_login.mcp_bridge import CODE_UPSTREAM, McpBridge
from agent_login.refresh import refusal_path_for
from agent_login.store import Store

PAUSED = (400, {"error": "invalid_grant", "error_description": "the agent is paused", "error_code": "agent_paused"})


def refresh_only(root, transport):
    return main(["tools", "--agent", AGENT, "--refresh-only", "--home", str(root)], transport=transport)


def interactive(root, transport):
    return main(["tools", "--agent", AGENT, "--home", str(root)], transport=transport)


def token_path_in(root):
    return Store(root).path_for(service="tools", agent=AGENT)


# --- (1) what is remembered ------------------------------------------------


@pytest.mark.parametrize("run", [refresh_only, interactive])
def test_pause_then_unpause_recovers_with_no_human(tmp_path, capsys, run):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    transport = PageTransport(PAUSED, refresh_ok())
    assert run(root, transport) == 1
    assert "paused" in capsys.readouterr().err
    assert not refusal_path_for(token_path_in(root)).exists()
    assert run(root, transport) == 0
    # Two refreshes and nothing else: no device authorization was started.
    assert [url.rsplit("/", 1)[1] for url, _form in transport.calls] == ["token", "token"]


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (429, {"error": "slow_down"}),
        (400, {"error": "slow_down"}),
        (400, {"error": "invalid_request"}),
        (401, {"error": "invalid_client"}),
    ],
)
def test_an_answer_that_is_not_invalid_grant_is_never_remembered(tmp_path, status, body):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    transport = PageTransport((status, body), (status, body))
    assert refresh_only(root, transport) == 1
    assert refresh_only(root, transport) == 1
    assert len(transport.calls) == 2
    assert not refusal_path_for(token_path_in(root)).exists()


def test_a_non_json_200_is_not_remembered(tmp_path, monkeypatch):
    root = tmp_path / "keys"
    write_record(root, stale=True)

    class Portal(io.BytesIO):
        status = 200

    monkeypatch.setattr(
        "urllib.request.OpenerDirector.open", lambda self, request, timeout: Portal(b"<html>hello</html>")
    )
    assert refresh_only(root, UrllibTransport()) == 1
    assert not refusal_path_for(token_path_in(root)).exists()


@pytest.mark.parametrize("error_code", [None, "code_invalid", "credential_already_revoked"])
def test_a_real_invalid_grant_is_still_remembered(tmp_path, error_code):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    body = {"error": "invalid_grant"} | ({"error_code": error_code} if error_code else {})
    transport = PageTransport((400, body))
    assert refresh_only(root, transport) == 1
    assert refresh_only(root, transport) == 1
    assert len(transport.calls) == 1
    assert refusal_path_for(token_path_in(root)).exists()


# --- (2) an unreachable page inside the leeway ------------------------------


class DownPage:
    def __init__(self):
        self.calls = 0

    def post_form(self, url, form):
        self.calls += 1
        raise OSError("connection refused")


def bridge_with_clock(root, url, transport):
    clock = {"now": time.time()}
    bind(root, url=url)
    bridge = McpBridge(
        service="tools",
        agent=AGENT,
        url=url,
        store=Store(root),
        transport=transport,
        base_url="https://page.test",
        now=lambda: clock["now"],
        clock=lambda: clock["now"],
    )
    return bridge, clock


def ping(msg_id):
    return {"jsonrpc": "2.0", "id": msg_id, "method": "ping"}


def test_an_unreachable_page_still_serves_the_unexpired_token_and_backs_off(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=True)  # 60 s left: inside the leeway, not expired
    server, state, url = make_script_server([])
    page = DownPage()
    bridge, clock = bridge_with_clock(root, url, page)
    start = clock["now"]
    try:
        for msg_id in (1, 2, 3):
            assert bridge.process(ping(msg_id))["result"] == {"ok": True}
        assert page.calls == 1, "one refresh attempt per back-off, not one per message"
        assert state["headers"][-1].get("Authorization") == "Bearer " + ACCESS_CANARY
        clock["now"] = start + 31
        assert bridge.process(ping(4))["result"] == {"ok": True}
        assert page.calls == 2
        clock["now"] = start + 120  # now the token has expired
        expired = [bridge.process(ping(msg_id)) for msg_id in (5, 6)]
    finally:
        server.shutdown()
    assert [answer["error"]["code"] for answer in expired] == [CODE_UPSTREAM, CODE_UPSTREAM]
    assert "unreachable" in expired[1]["error"]["message"]
    assert page.calls == 3, "the expired token is not a reason to hammer the page"
    assert len(state["calls"]) == 4, "an expired token is never sent"


def test_a_key_saved_by_someone_else_is_used_during_the_back_off(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    server, state, url = make_script_server([])
    bridge, _clock = bridge_with_clock(root, url, DownPage())
    try:
        bridge.process(ping(1))
        Store(root).path_for(service="tools", agent=AGENT).unlink()
        write_record(root, stale=False, access=ACCESS2_CANARY)
        bind(root, url=url)
        bridge.process(ping(2))
    finally:
        server.shutdown()
    assert state["headers"][-1].get("Authorization") == "Bearer " + ACCESS2_CANARY


def test_a_paused_agent_is_told_so_and_the_old_token_is_not_used(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    server, state, url = make_script_server([])
    page = PageTransport(PAUSED)
    bridge, _clock = bridge_with_clock(root, url, page)
    try:
        answers = [bridge.process(ping(msg_id)) for msg_id in (1, 2)]
    finally:
        server.shutdown()
    assert all("paused" in answer["error"]["message"] for answer in answers)
    assert state["calls"] == []
    assert len(page.calls) == 1


# --- (3) a plain JSON reply must answer THIS request ------------------------


@pytest.mark.parametrize(
    "payload",
    [
        b'{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"x"}}',
        b'{"jsonrpc":"2.0","id":99,"result":{}}',
        b'{"jsonrpc":"2.0","id":"1","result":{}}',
        b'{"jsonrpc":"2.0","id":1,"method":"sampling/createMessage"}',
    ],
)
def test_a_json_reply_with_another_id_is_not_passed_through(tmp_path, payload):
    root = tmp_path / "keys"
    write_record(root, stale=False)
    server, _state, url = make_script_server([(200, {}, "application/json", payload)])
    try:
        _code, out, _err = run_bridge_lines(url, [request_line(1)], root=root)
    finally:
        server.shutdown()
    [answer] = answers_of(out)
    assert answer["id"] == 1
    assert answer["error"]["code"] == CODE_UPSTREAM


# --- (4) a disk that refuses the save ---------------------------------------


@pytest.mark.parametrize("run", [refresh_only, interactive])
def test_a_failed_save_is_one_clean_line(tmp_path, capsys, monkeypatch, run):
    root = tmp_path / "keys"
    write_record(root, stale=True)

    def full_disk(self, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(Store, "write", full_disk)
    assert run(root, PageTransport(refresh_ok())) == 1
    err = capsys.readouterr().err
    assert err.startswith("agent-login: ")
    assert "No space left on device" in err
    assert err.count("\n") == 1
