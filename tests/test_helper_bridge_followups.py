"""Transient page failures, silent answers, hardening.

Shares the fakes of the race/canary file. No live calls, no real credentials.
"""

from __future__ import annotations

import ast
import http.client
import io
import os
import urllib.error

import pytest
from test_helper_race_and_canaries import (
    AGENT,
    REPO_ROOT,
    PageTransport,
    answers_of,
    make_script_server,
    request_line,
    run_bridge_lines,
    write_record,
)

from agent_login import store as store_mod
from agent_login.cli import main
from agent_login.device_flow import UrllibTransport
from agent_login.mcp_bridge import CODE_UPSTREAM
from agent_login.refresh import refusal_path_for
from agent_login.store import Store, StoreError, read_record_strict

REFRESH_ONLY = ["tools", "--agent", AGENT, "--refresh-only", "--home"]


def token_path_in(root):
    return Store(root).path_for(service="tools", agent=AGENT)


# --- only a real refusal is remembered -------------------------------------


@pytest.mark.parametrize(
    ("status", "body"),
    [(500, {}), (502, {}), (503, {"error": "temporarily_unavailable"}), (429, {"error": "slow_down"})],
)
def test_a_transient_page_status_is_not_remembered_as_a_refusal(tmp_path, capsys, status, body):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    transport = PageTransport((status, body), (status, body))
    for _ in range(2):
        assert main([*REFRESH_ONLY, str(root)], transport=transport) == 1
    assert len(transport.calls) == 2, "the next run must try the page again"
    assert not refusal_path_for(token_path_in(root)).exists()
    assert "unreachable" in capsys.readouterr().err


def test_a_non_json_502_from_the_gateway_is_not_a_refusal(tmp_path, capsys, monkeypatch):
    root = tmp_path / "keys"
    write_record(root, stale=True)

    def bad_gateway(self, request, timeout):
        raise urllib.error.HTTPError(request.full_url, 502, "Bad Gateway", {}, io.BytesIO(b"<html>502</html>"))

    monkeypatch.setattr("urllib.request.OpenerDirector.open", bad_gateway)
    assert main([*REFRESH_ONLY, str(root)], transport=UrllibTransport()) == 1
    assert not refusal_path_for(token_path_in(root)).exists()
    assert "unreachable" in capsys.readouterr().err


def test_a_cut_off_page_answer_is_bounded_not_a_traceback(tmp_path, capsys):
    root = tmp_path / "keys"
    write_record(root, stale=True)

    class CutOff:
        def post_form(self, url, form):
            raise http.client.IncompleteRead(b"")

    assert main([*REFRESH_ONLY, str(root)], transport=CutOff()) == 1
    assert "unreachable" in capsys.readouterr().err


# --- every request gets an answer ------------------------------------------


@pytest.mark.parametrize(
    ("ctype", "payload"),
    [
        ("text/event-stream", b'data: {"jsonrpc":"2.0","id":99,"result":{}}\n\n'),
        ("text/event-stream", b": keep-alive\n\n"),
        ("application/json", b""),
    ],
)
def test_a_request_without_a_matching_answer_gets_a_bounded_error(tmp_path, ctype, payload):
    root = tmp_path / "keys"
    write_record(root, stale=False)
    server, _state, url = make_script_server([(200, {}, ctype, payload)])
    try:
        _code, out, _err = run_bridge_lines(url, [request_line(1)], root=root)
    finally:
        server.shutdown()
    answers = answers_of(out)
    assert len(answers) == 1, "the client must not be left waiting"
    assert answers[0]["id"] == 1
    assert answers[0]["error"]["code"] == CODE_UPSTREAM


def test_a_client_response_accepted_with_202_is_not_answered(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=False)
    server, state, url = make_script_server([(202, {}, "application/json", b"")])
    try:
        _code, out, _err = run_bridge_lines(url, ['{"jsonrpc":"2.0","id":7,"result":{}}'], root=root)
    finally:
        server.shutdown()
    assert len(state["calls"]) == 1
    assert out == "", "a client's own response is not a request: nothing may be answered"


# --- the key file is checked on the descriptor that is read ------


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o660])
def test_a_key_file_open_to_others_is_refused(tmp_path, mode):
    root = tmp_path / "keys"
    write_record(root, stale=False)
    path = token_path_in(root)
    path.chmod(mode)
    with pytest.raises(StoreError, match="group or others"):
        read_record_strict(path, expect_agent=AGENT)


def test_the_strict_read_does_not_stat_the_path_first(tmp_path, monkeypatch):
    root = tmp_path / "keys"
    write_record(root, stale=False)

    def no_lstat(*args, **kwargs):
        raise AssertionError("lstat then open is a race: check the open descriptor")

    monkeypatch.setattr(store_mod.os, "lstat", no_lstat)
    assert read_record_strict(token_path_in(root), expect_agent=AGENT)["agent"] == AGENT


def test_a_fifo_or_symlink_in_place_of_the_key_is_refused_without_blocking(tmp_path):
    fifo = tmp_path / "tools-fifo.json"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(StoreError, match="not a regular file"):
        read_record_strict(fifo)
    link = tmp_path / "tools-link.json"
    link.symlink_to(fifo)
    with pytest.raises(StoreError, match="symlink"):
        read_record_strict(link)


# --- a restarted server, a bad url, python 3.9 -------------------


def test_a_404_on_a_known_session_retries_once_without_it(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=False)
    ok = b'{"jsonrpc":"2.0","id":1,"result":{}}'
    server, state, url = make_script_server(
        [
            (200, {"Mcp-Session-Id": "old-session"}, "application/json", ok),
            (404, {}, "application/json", b"{}"),
            ("echo",),
        ]
    )
    try:
        _code, out, _err = run_bridge_lines(url, [request_line(1), request_line(2)], root=root)
    finally:
        server.shutdown()
    assert [h.get("Mcp-Session-Id") for h in state["headers"]] == [None, "old-session", None]
    assert answers_of(out)[1]["result"] == {"ok": True}


def test_a_404_without_a_session_is_not_retried(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=False)
    server, state, url = make_script_server([(404, {}, "application/json", b"{}")])
    try:
        _code, out, _err = run_bridge_lines(url, [request_line(1)], root=root)
    finally:
        server.shutdown()
    assert len(state["calls"]) == 1
    assert answers_of(out)[0]["error"]["message"] == "the service answered HTTP 404"


@pytest.mark.parametrize(
    "argv",
    [
        ["mcp-bridge", "tools", "--mcp-url", "https://[half"],
        ["tools", "--refresh-only", "--base-url", "https://[half"],
        ["tools", "--refresh-only", "--base-url", "https://login.purplegirafa.com:abc"],
        ["mcp-bridge", "tools", "--mcp-url", "https://kb.mcp.purplegirafa.com:abc/mcp"],
    ],
)
def test_an_unparsable_url_is_one_clean_line(tmp_path, capsys, argv):
    assert main([*argv, "--agent", AGENT, "--home", str(tmp_path)], transport=PageTransport()) == 1
    err = capsys.readouterr().err
    assert err.startswith("agent-login: ")
    assert err.count("\n") == 1
    assert "half" not in err


HELPER_MODULES = sorted((REPO_ROOT / "src" / "agent_login").glob("*.py"))


@pytest.mark.parametrize("module", HELPER_MODULES, ids=lambda path: path.name)
def test_every_helper_module_parses_on_python_39(module):
    ast.parse(module.read_text(encoding="utf-8"), filename=str(module), feature_version=(3, 9))
