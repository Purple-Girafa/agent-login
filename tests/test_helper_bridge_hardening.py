"""Bounded reads in the bridge, remembered refusals and the durable spent-token
window.

Everything here runs against stdlib fakes on 127.0.0.1: a scripted endpoint and
a trickling SSE endpoint. No live calls, no real credentials: the token values
are canaries, and the tests grep for them.

The bridge reads at most a capped body (plus one byte, so an
oversize answer is refused, never buffered), every request has a total
deadline, and an SSE stream is read event by event, stopping at the frame
whose JSON-RPC id matches the request instead of reading to EOF.

Once the page refuses a refresh token, the helper remembers that
refusal keyed on the token file's (st_ino, st_mtime_ns, st_size) and answers
"sign-in needed" WITHOUT contacting the page again, until the file changes.

The spent-token window is durable (the key file is fsynced, on
darwin with F_FULLFSYNC, and the directory is fsynced after the rename), and a
page that never answers is a bounded "try again", not a traceback and not a
remembered refusal.
"""

from __future__ import annotations

import fcntl
import io
import json
import os
import pathlib
import socket
import stat
import sys
import threading
import time
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import bind

from agent_login import cli as cli_module
from agent_login import mcp_bridge
from agent_login.cli import main
from agent_login.device_flow import Token, TransportTimeout
from agent_login.mcp_bridge import CODE_SIGNIN_NEEDED, CODE_UPSTREAM, SIGNIN_MESSAGE, run_bridge
from agent_login.refresh import ensure_fresh
from agent_login.store import Store

AGENT = "atlas"
SIBLING = "atlas-sibling"
ACCESS_CANARY = "canary-access-VALUE-do-not-log"
ACCESS2_CANARY = "canary-access2-VALUE-do-not-log"
REFRESH_CANARY = "canary-refresh-VALUE-do-not-log"


# --- fakes ---------------------------------------------------------------


class NoPage:
    """The access page must not be contacted in these tests (fresh keys)."""

    def post_form(self, url, form):
        raise AssertionError("the access page was contacted unexpectedly")


def write_record(root: pathlib.Path) -> None:
    """Store a fresh tools/atlas record: the bridge never needs the page."""
    Store(root).save(
        service="tools",
        agent=AGENT,
        token=Token(ACCESS_CANARY, "Bearer", 3600, refresh_token=REFRESH_CANARY, scope="tools"),
        now=time.time(),
    )


def write_stale_record(root: pathlib.Path) -> None:
    """Store a stale tools/atlas record: the next pass must refresh."""
    Store(root).save(
        service="tools",
        agent=AGENT,
        token=Token(ACCESS_CANARY, "Bearer", 60, refresh_token=REFRESH_CANARY, scope="tools"),
        now=time.time(),
    )


class RefusingPage:
    """The page refuses every refresh: the family is dead, sign-in is due."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def post_form(self, url, form):
        self.calls.append((url, dict(form)))
        return 400, {"error": "invalid_grant", "error_description": "the refresh token is spent"}


def refusal_sidecar(root: pathlib.Path) -> pathlib.Path:
    """The sidecar file beside the tools/atlas token file."""
    token_path = Store(root).path_for(service="tools", agent=AGENT)
    return pathlib.Path(str(token_path) + ".refusal")


def make_script_server(script):
    """A 127.0.0.1 endpoint answering queued ``(status, headers, ctype, body)``.

    ``("echo",)`` answers with a JSON-RPC success echoing the request id. An
    exhausted script falls back to echo.
    """
    state = {"calls": [], "script": list(script)}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length)
            state["calls"].append(body)
            entry = state["script"].pop(0) if state["script"] else ("echo",)
            if entry == ("echo",):
                parsed = json.loads(body) if body else {}
                status, headers, ctype = 200, {}, "application/json"
                payload = json.dumps({"jsonrpc": "2.0", "id": parsed.get("id"), "result": {"ok": True}}).encode("utf-8")
            else:
                status, headers, ctype, payload = entry
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            if payload:
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if payload:
                self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, state, f"http://127.0.0.1:{server.server_address[1]}/mcp"


def make_stream_server(*, chunks=(), drip=b": drip\n\n", interval=0.05, drip_for=4.0):
    """A 127.0.0.1 endpoint that streams ``chunks``, then drips: the trickler.

    Each request is answered the same way: ``chunks`` (bytes, or callables of
    the request body) are written first, then a drip line every ``interval``
    seconds until ``drip_for`` seconds passed or the client left. The drip is
    what an unbounded read would sit and wait for.
    """
    state = {"calls": 0, "done": False}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            state["calls"] += 1
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                for chunk in chunks:
                    self.wfile.write(chunk(body) if callable(chunk) else chunk)
                    self.wfile.flush()
                until = time.monotonic() + drip_for
                while not state["done"] and time.monotonic() < until:
                    self.wfile.write(drip)
                    self.wfile.flush()
                    time.sleep(interval)
            except (OSError, ValueError):
                pass  # the client left: the drip ends with it

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, state, f"http://127.0.0.1:{server.server_address[1]}/mcp"


def run_bridge_lines(url, lines, *, root, transport=None, total_timeout=None, max_body_bytes=None):
    """Drive the bridge over in-memory stdio; return ``(code, out, err)``."""
    kwargs = {}
    if total_timeout is not None:
        kwargs["total_timeout"] = total_timeout
    if max_body_bytes is not None:
        kwargs["max_body_bytes"] = max_body_bytes
    stdin = io.StringIO("".join(line + "\n" for line in lines))
    stdout = io.StringIO()
    stderr = io.StringIO()
    bind(root, url=url)
    code = run_bridge(
        service="tools",
        agent=AGENT,
        url=url,
        store=Store(root),
        transport=transport if transport is not None else NoPage(),
        base_url="https://page.test",
        client_id="agent-login",
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
        **kwargs,
    )
    return code, stdout.getvalue(), stderr.getvalue()


def request_line(msg_id=1, method="tools/list"):
    return json.dumps({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": {}})


def answers_of(out: str) -> list[dict]:
    return [json.loads(line) for line in out.splitlines() if line.strip()]


# --- the constants ----------------------------------


def test_the_body_cap_and_total_deadline_are_the_reviewed_values():
    assert mcp_bridge.MAX_BODY_BYTES == 4 * 1024 * 1024
    assert mcp_bridge.TOTAL_TIMEOUT_SECONDS == 120.0


# --- bounded reads ---------------------------------------------------------


def test_an_oversize_body_is_refused_with_a_bounded_error_and_the_bridge_stays_alive(tmp_path):
    root = tmp_path / "keys"
    write_record(root)
    oversize = b"x" * 4096
    server, state, url = make_script_server(
        [
            (200, {}, "application/json", oversize),
            ("echo",),
        ]
    )
    try:
        code, out, err = run_bridge_lines(url, [request_line(1), request_line(2)], root=root, max_body_bytes=1024)
    finally:
        server.shutdown()
    assert code == 0
    answers = answers_of(out)
    assert len(answers) == 2, "both requests must be answered"
    first, second = answers
    assert first["id"] == 1
    assert first["error"]["code"] == CODE_UPSTREAM
    assert first["error"]["message"] == "the service answered with more than the bridge will read"
    assert second["id"] == 2
    assert second["result"] == {"ok": True}, "the bridge must stay alive after a refusal"
    for secret in (ACCESS_CANARY, ACCESS2_CANARY, REFRESH_CANARY):
        assert secret not in out + err


def test_a_trickling_server_hits_the_total_deadline(tmp_path):
    root = tmp_path / "keys"
    write_record(root)
    server, state, url = make_stream_server(drip_for=4.0, interval=0.05)
    try:
        started = time.monotonic()
        code, out, err = run_bridge_lines(url, [request_line(1), request_line(2)], root=root, total_timeout=0.5)
        elapsed = time.monotonic() - started
    finally:
        state["done"] = True
        server.shutdown()
    assert code == 0
    assert state["calls"] == 2
    answers = answers_of(out)
    assert len(answers) == 2, "both requests must be answered, bounded"
    for answer in answers:
        assert answer["error"]["code"] == CODE_UPSTREAM
        assert answer["error"]["message"] == "the service took too long to answer"
    assert elapsed < 3.0, "the total deadline, not the socket, must bound the request"
    for secret in (ACCESS_CANARY, ACCESS2_CANARY, REFRESH_CANARY):
        assert secret not in out + err


# --- SSE: stream, match the id, stop ---------------------------------------


def test_sse_stops_at_the_matching_id_and_ignores_foreign_ones(tmp_path):
    root = tmp_path / "keys"
    write_record(root)

    def foreign_then_match(body):
        msg_id = json.loads(body).get("id")
        events = [
            b'data: {"jsonrpc":"2.0","id":999,"result":{"foreign":true}}\n\n',
            b'data: {"jsonrpc":"2.0","method":"notifications/message","params":{}}\n\n',
            b": keep-alive\n\n",
            b"data: " + json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": {"ok": True}}).encode("utf-8") + b"\n\n",
        ]
        return b"".join(events)

    server, state, url = make_stream_server(chunks=[foreign_then_match], drip_for=4.0, interval=0.05)
    try:
        # total_timeout 3 s with a drip that never ends: only a bridge that
        # stops at the matching frame answers in time; one that reads to EOF
        # hits the deadline (or, before the fix, answers the foreign id).
        code, out, err = run_bridge_lines(url, [request_line(1)], root=root, total_timeout=3.0)
    finally:
        state["done"] = True
        server.shutdown()
    assert code == 0
    answers = answers_of(out)
    assert len(answers) == 1
    answer = answers[0]
    assert answer["id"] == 1, "the foreign id must be ignored"
    assert answer["result"] == {"ok": True}
    for secret in (ACCESS_CANARY, ACCESS2_CANARY, REFRESH_CANARY):
        assert secret not in out + err


# --- the flag ----------------------------------------------------------------


def test_total_timeout_flag_reaches_the_bridge_and_zero_is_refused(tmp_path, monkeypatch):
    captured = {}

    def fake_run_bridge(**kwargs):
        captured.update(kwargs)
        return 0

    monkeypatch.setattr(cli_module, "run_bridge", fake_run_bridge)
    root = tmp_path / "keys"
    write_record(root)
    code = main(["mcp-bridge", "tools", "--agent", AGENT, "--home", str(root), "--total-timeout", "7"])
    assert code == 0
    assert captured["total_timeout"] == 7.0
    with pytest.raises(SystemExit) as excinfo:
        main(["mcp-bridge", "tools", "--agent", AGENT, "--home", str(root), "--total-timeout", "0"])
    assert excinfo.value.code == 2


# --- a refusal is remembered until the file changes ------------


def test_refresh_only_remembers_a_refusal_and_contacts_the_page_once(tmp_path, capsys):
    root = tmp_path / "keys"
    write_stale_record(root)
    page = RefusingPage()
    argv = ["tools", "--agent", AGENT, "--refresh-only", "--home", str(root)]

    code = main(argv, transport=page)
    assert code == 1
    assert len(page.calls) == 1, "the first pass must contact the page"
    err = capsys.readouterr().err
    assert "sign-in needed" in err
    assert "Traceback" not in err

    sidecar = refusal_sidecar(root)
    assert sidecar.exists(), "the refusal must be remembered"
    assert sidecar.stat().st_mode & 0o777 == 0o600, "the sidecar must be private"

    token_path = pathlib.Path(Store(root).path_for(service="tools", agent=AGENT))
    before = token_path.read_bytes()

    code = main(argv, transport=page)
    assert code == 1
    assert len(page.calls) == 1, "a remembered refusal must not contact the page again"
    err = capsys.readouterr().err
    assert "sign-in needed" in err
    assert token_path.read_bytes() == before, "a remembered refusal must write nothing to the token file"


def test_the_bridge_remembers_a_refusal_and_contacts_the_page_once(tmp_path):
    root = tmp_path / "keys"
    write_stale_record(root)
    page = RefusingPage()
    server, state, url = make_script_server([])
    try:
        code, out, err = run_bridge_lines(url, [request_line(1), request_line(2)], root=root, transport=page)
    finally:
        server.shutdown()
    assert code == 0
    assert state["calls"] == [], "the MCP endpoint must never be called without a token"
    assert len(page.calls) == 1, "a remembered refusal must not contact the page twice"
    answers = answers_of(out)
    assert len(answers) == 2, "both requests must be answered"
    for answer in answers:
        assert answer["error"]["code"] == CODE_SIGNIN_NEEDED
        assert answer["error"]["message"] == SIGNIN_MESSAGE.format(service="tools", agent=AGENT)
    for secret in (ACCESS_CANARY, ACCESS2_CANARY, REFRESH_CANARY):
        assert secret not in out + err


def test_a_new_token_file_clears_the_remembered_refusal(tmp_path):
    root = tmp_path / "keys"
    write_stale_record(root)
    page = RefusingPage()
    argv = ["tools", "--agent", AGENT, "--refresh-only", "--home", str(root)]

    assert main(argv, transport=page) == 1
    assert len(page.calls) == 1

    # A new sign-in replaces the file (a new inode): the old refusal says
    # nothing about the new key, so the page must be tried again.
    write_stale_record(root)
    assert main(argv, transport=page) == 1
    assert len(page.calls) == 2, "a changed token file must be tried again"


def test_a_corrupt_refusal_sidecar_is_treated_as_no_refusal(tmp_path):
    root = tmp_path / "keys"
    write_stale_record(root)
    page = RefusingPage()
    argv = ["tools", "--agent", AGENT, "--refresh-only", "--home", str(root)]

    assert main(argv, transport=page) == 1
    assert len(page.calls) == 1

    refusal_sidecar(root).write_bytes(b"not the sidecar we wrote")
    assert main(argv, transport=page) == 1
    assert len(page.calls) == 2, "a corrupt sidecar must not block the retry forever"


def test_a_symlinked_refusal_sidecar_is_not_followed(tmp_path):
    root = tmp_path / "keys"
    write_stale_record(root)
    page = RefusingPage()
    argv = ["tools", "--agent", AGENT, "--refresh-only", "--home", str(root)]

    assert main(argv, transport=page) == 1
    assert len(page.calls) == 1

    sidecar = refusal_sidecar(root)
    target = tmp_path / "target"
    target.write_bytes(b"keep me")
    sidecar.unlink()
    sidecar.symlink_to(target)

    assert main(argv, transport=page) == 1
    assert len(page.calls) == 2, "a symlinked sidecar must not be honoured"
    assert target.read_bytes() == b"keep me", "the new sidecar must replace the link, not the target"
    assert not sidecar.is_symlink() and sidecar.is_file(), "the sidecar path must be a regular file again"


# --- the spent-token window is durable, failures are bounded ----


class BrokenTransport:
    """The page never answers: post_form raises whatever the network threw."""

    def __init__(self, exc):
        self._exc = exc
        self.calls = 0

    def post_form(self, url, form):
        self.calls += 1
        raise self._exc


def spy_on_durability(monkeypatch):
    """Record file and directory durability calls; returns the call list."""
    calls: list[str] = []
    real_fsync = os.fsync
    real_fcntl = fcntl.fcntl
    fullfsync = getattr(fcntl, "F_FULLFSYNC", None)

    def spy_fsync(fd):
        mode = os.fstat(fd).st_mode
        calls.append("dir" if stat.S_ISDIR(mode) else "file")
        return real_fsync(fd)

    def spy_fcntl(fd, cmd, *rest):
        if cmd == fullfsync:
            calls.append("fullfsync")
        return real_fcntl(fd, cmd, *rest)

    monkeypatch.setattr(os, "fsync", spy_fsync)
    monkeypatch.setattr(fcntl, "fcntl", spy_fcntl)
    return calls


def test_saving_fsyncs_the_key_file_and_the_directory_after_the_rename(tmp_path, monkeypatch):
    root = tmp_path / "keys"
    calls = spy_on_durability(monkeypatch)
    Store(root).save(
        service="tools",
        agent=AGENT,
        token=Token(ACCESS_CANARY, "Bearer", 3600, refresh_token=REFRESH_CANARY, scope="tools"),
        now=time.time(),
    )
    if sys.platform == "darwin":
        assert "fullfsync" in calls, "darwin must fsync the key file all the way to the platter"
    else:
        assert "file" in calls, "the key file must be fsynced before the rename"
    assert "dir" in calls, "the rename must be fsynced through the directory"


def test_save_reassigned_fsyncs_the_directory_after_the_rename(tmp_path, monkeypatch):
    root = tmp_path / "keys"
    store = Store(root)
    store.save(
        service="tools",
        agent=AGENT,
        token=Token(ACCESS_CANARY, "Bearer", 3600, refresh_token=REFRESH_CANARY, scope="tools"),
        now=time.time(),
    )
    calls = spy_on_durability(monkeypatch)
    store.save_reassigned(
        service="tools",
        asked=AGENT,
        settled=SIBLING,
        token=Token(ACCESS_CANARY, "Bearer", 3600, refresh_token=REFRESH_CANARY, scope="tools"),
        now=time.time(),
    )
    assert "dir" in calls, "the asked-to-settled rename must be fsynced through the directory"


@pytest.mark.parametrize(
    "exc",
    [
        TransportTimeout("the token request timed out"),
        urllib.error.URLError("connection refused"),
        # Kept on purpose: on 3.9 socket.timeout is NOT
        # TimeoutError, and refresh.py must catch it; on 3.10+ it is the alias.
        socket.timeout("timed out"),  # noqa: UP041
        TimeoutError("the read operation timed out"),
    ],
    ids=["transport-timeout", "url-error", "socket-timeout", "timeout-error"],
)
def test_an_unreachable_page_is_unreachable_not_a_refusal(tmp_path, exc):
    root = tmp_path / "keys"
    write_stale_record(root)
    bind(root)
    transport = BrokenTransport(exc)
    result = ensure_fresh(
        store=Store(root),
        service="tools",
        agent=AGENT,
        transport=transport,
        base_url="https://page.test",
        client_id="agent-login",
    )
    assert result.state == "unreachable"
    assert result.reason == "the page is unreachable, try again"
    assert transport.calls == 1
    assert not refusal_sidecar(root).exists(), "an unreachable page is not a refusal: nothing may be remembered"


def test_refresh_only_answers_an_unreachable_page_with_one_bounded_line(tmp_path, capsys):
    root = tmp_path / "keys"
    write_stale_record(root)
    transport = BrokenTransport(TransportTimeout("the token request timed out"))
    code = main(["tools", "--agent", AGENT, "--refresh-only", "--home", str(root)], transport=transport)
    assert code != 0
    err = capsys.readouterr().err
    assert "Traceback" not in err
    lines = [line for line in err.splitlines() if line.strip()]
    assert len(lines) == 1, "exactly one line, nothing else"
    assert "unreachable" in lines[0]
    assert not refusal_sidecar(root).exists(), "an unreachable page must not be remembered as a refusal"


def test_the_bridge_answers_an_unreachable_page_with_a_bounded_error_and_stays_alive(tmp_path):
    root = tmp_path / "keys"
    write_stale_record(root)
    path = Store(root).path_for(service="tools", agent=AGENT)
    record = json.loads(path.read_text())
    path.write_text(json.dumps(record | {"expires_at": time.time() - 1}))
    transport = BrokenTransport(TransportTimeout("the token request timed out"))
    server, state, url = make_script_server([])
    try:
        code, out, err = run_bridge_lines(url, [request_line(1), request_line(2)], root=root, transport=transport)
    finally:
        server.shutdown()
    assert code == 0
    assert state["calls"] == [], "the MCP endpoint must never be called without a token"
    assert transport.calls == 1, "one refresh attempt per back-off period"
    answers = answers_of(out)
    assert len(answers) == 2, "both requests must be answered"
    for answer in answers:
        assert answer["error"]["code"] == CODE_UPSTREAM
        assert answer["error"]["message"] == "the page is unreachable, try again"
    for secret in (ACCESS_CANARY, ACCESS2_CANARY, REFRESH_CANARY):
        assert secret not in out + err
