"""The mcp-bridge, the refresh-only mode, and the cross-process lock.

Everything here runs against stdlib fakes: a scripted page transport and local
``http.server`` MCP endpoints on 127.0.0.1. No live calls, no real credentials:
the token values are canaries, and the tests grep for them.
"""

from __future__ import annotations

import ast
import io
import json
import os
import pathlib
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import OWN_TOOLS, bind

from agent_login.device_flow import Token
from agent_login.endpoints import origin
from agent_login.lock import lock_path_for
from agent_login.mcp_bridge import (
    CODE_AUTH_REJECTED,
    CODE_SIGNIN_NEEDED,
    SERVICE_URLS,
    BridgeError,
    resolve_mcp_url,
    run_bridge,
)
from agent_login.store import Store

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
AGENT = "atlas"
SIGNIN_TOOLS = f"sign-in needed: run agent-login tools --agent {AGENT}"

ACCESS_CANARY = "canary-access-VALUE-do-not-log"
ACCESS2_CANARY = "canary-access2-VALUE-do-not-log"
REFRESH_CANARY = "canary-refresh-VALUE-do-not-log"
WWW_CANARY = "CANARY-WWW-AUTH-HEADER-VALUE"


# --- fakes ---------------------------------------------------------------


class PageTransport:
    """A scripted access page: one queued ``(status, body)`` per form POST."""

    def __init__(self, *responses: tuple[int, dict]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, dict[str, str]]] = []

    def post_form(self, url: str, form):
        self.calls.append((url, dict(form)))
        if not self.responses:
            raise AssertionError(f"unexpected request to {url}")
        status, payload = self.responses.pop(0)
        return status, payload

    @property
    def paths(self) -> list[str]:
        return [urllib.parse.urlparse(url).path for url, _ in self.calls]


def refresh_ok(access_token: str = ACCESS2_CANARY, *, expires_in: int = 900) -> tuple[int, dict]:
    return 200, {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "refresh_token": "rt-2",
        "scope": "tools",
    }


def jsonrpc(msg_id, result: dict) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}).encode("utf-8")


def make_mcp_server(script=()):
    """A fake streamable-HTTP MCP endpoint on 127.0.0.1.

    ``script`` is a queue of answers, each a ``(status, headers, content_type,
    body)`` tuple, a callable ``body -> that tuple``, or ``("echo",)`` for a
    JSON-RPC success that echoes the request id. An exhausted script falls
    back to echo. Every request is recorded in ``state["calls"]``.
    """
    state = {"calls": [], "script": list(script)}

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length)
            headers = {k.lower(): v for k, v in self.headers.items()}
            state["calls"].append({"headers": headers, "body": body, "path": self.path})
            entry = state["script"].pop(0) if state["script"] else ("echo",)
            if entry == ("echo",):
                parsed = json.loads(body) if body else {}
                status, resp_headers = 200, {}
                ctype = "application/json"
                payload = jsonrpc(parsed.get("id"), {"ok": True})
            elif callable(entry):
                status, resp_headers, ctype, payload = entry(body)
            else:
                status, resp_headers, ctype, payload = entry
            self.send_response(status)
            for key, value in resp_headers.items():
                self.send_header(key, value)
            if payload:
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if payload:
                self.wfile.write(payload)

        def do_POST(self):
            self._answer()

        def do_GET(self):
            state["calls"].append({"headers": {}, "body": b"", "path": self.path})
            self.send_response(405)
            self.end_headers()

        def do_DELETE(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/mcp"
    return server, state, url


def make_page_server(*, refresh_delay: float = 0.75):
    """A fake access page that answers the refresh grant and counts it."""
    state = {"refresh_count": 0, "gate": threading.Lock()}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length)
            form = urllib.parse.parse_qs(body.decode("utf-8"))
            if form.get("grant_type", [""])[0] == "refresh_token":
                with state["gate"]:
                    state["refresh_count"] += 1
                # Hold the answer so a second process arrives while the first
                # refresh is in flight, which is the race the lock exists for.
                time.sleep(refresh_delay)
            payload = json.dumps(
                {
                    "access_token": ACCESS2_CANARY,
                    "token_type": "Bearer",
                    "expires_in": 900,
                    "refresh_token": "rt-2",
                    "scope": "tools",
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, state, f"http://127.0.0.1:{server.server_address[1]}"


def write_record(root: pathlib.Path, *, stale: bool = True, access: str = ACCESS_CANARY) -> None:
    """Store a tools/atlas record: stale inside the leeway when ``stale``."""
    expires_in = 60 if stale else 3600
    Store(root).save(
        service="tools",
        agent=AGENT,
        token=Token(access, "Bearer", expires_in, refresh_token=REFRESH_CANARY, scope="tools"),
        now=time.time(),
    )


def run_bridge_lines(url: str, lines, *, root: pathlib.Path, transport=None, timeout: float = 5.0):
    """Drive the bridge over in-memory stdio; return ``(code, out, err)``."""
    stdin = io.StringIO("".join(line + "\n" for line in lines))
    stdout = io.StringIO()
    stderr = io.StringIO()
    bind(root, url=url)
    code = run_bridge(
        service="tools",
        agent=AGENT,
        url=url,
        store=Store(root),
        transport=transport if transport is not None else PageTransport(),
        base_url="https://page.test",
        client_id="agent-login",
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
        timeout=timeout,
    )
    return code, stdout.getvalue(), stderr.getvalue()


def request_line(msg_id=0, method="tools/list"):
    return json.dumps({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": {}})


def last_response(out: str) -> dict:
    lines = [line for line in out.splitlines() if line.strip()]
    assert lines, f"no JSON-RPC line on stdout: {out!r}"
    return json.loads(lines[-1])


# --- (i) the python floor, extended to the new modules -------------------


def test_the_new_helper_modules_exist_and_parse_as_python39():
    helper = REPO_ROOT / "src" / "agent_login"
    expected = {"lock.py", "refresh.py", "mcp_bridge.py"}
    found = {path.name for path in helper.glob("*.py")}
    missing = expected - found
    assert not missing, f"missing helper modules: {sorted(missing)}"
    for name in sorted(expected):
        module = helper / name
        try:
            ast.parse(module.read_text(encoding="utf-8"), filename=str(module), feature_version=(3, 9))
        except SyntaxError as exc:  # pragma: no cover - the failure message is the point
            raise AssertionError(f"{name} needs a newer python than 3.9: {exc}") from exc


# --- (a) the fixed URLs and the override rule ----------------------------


def test_the_service_urls_are_the_pinned_https_ones():
    assert SERVICE_URLS["tools"] == "https://tools.mcp.purplegirafa.com/mcp"
    assert SERVICE_URLS["knowledge"] == "https://kb.mcp.purplegirafa.com/mcp"
    assert resolve_mcp_url("tools") == SERVICE_URLS["tools"]
    assert resolve_mcp_url("knowledge") == SERVICE_URLS["knowledge"]


def test_an_override_must_be_https():
    with pytest.raises(BridgeError):
        resolve_mcp_url("tools", "http://tools.mcp.purplegirafa.com/mcp")
    with pytest.raises(BridgeError):
        resolve_mcp_url("tools", "ftp://tools.mcp.purplegirafa.com/mcp")


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/mcp",
        "https://tools.mcp.purplegirafa.com.evil.test/mcp",
        "https://kb.mcp.purplegirafa.com@example.com/mcp",
        "https://evil.test#@kb.mcp.purplegirafa.com/mcp",
    ],
)
def test_an_override_host_must_be_allow_listed(url):
    with pytest.raises(BridgeError):
        resolve_mcp_url("tools", url)


def test_a_valid_override_is_accepted():
    assert resolve_mcp_url("knowledge", "https://kb.mcp.purplegirafa.com/mcp") == "https://kb.mcp.purplegirafa.com/mcp"


# --- (b) the bridge forwards JSON-RPC, JSON and SSE, with the session -----


def test_a_json_reply_is_forwarded_with_the_bearer_token(tmp_path):
    write_record(tmp_path, stale=False)
    server, state, url = make_mcp_server()
    try:
        code, out, _err = run_bridge_lines(url, [request_line(7)], root=tmp_path)
        assert code == 0
        answer = last_response(out)
        assert answer["id"] == 7
        assert answer["result"] == {"ok": True}
        assert state["calls"][0]["headers"]["authorization"] == f"Bearer {ACCESS_CANARY}"
    finally:
        server.shutdown()


def test_an_sse_reply_is_parsed_into_a_json_rpc_response(tmp_path):
    write_record(tmp_path, stale=False)
    sse = (
        b"event: message\r\n"
        b'data: {"jsonrpc":"2.0","method":"notifications/claude","params":{}}\r\n'
        b"\r\n"
        b'data: {"jsonrpc":"2.0","id":3,"result":{"ok":true}}\r\n'
        b"\r\n"
    )
    server, state, url = make_mcp_server([(200, {}, "text/event-stream", sse)])
    try:
        code, out, _err = run_bridge_lines(url, [request_line(3)], root=tmp_path)
        assert code == 0
        answer = last_response(out)
        assert answer["id"] == 3
        assert answer["result"] == {"ok": True}
    finally:
        server.shutdown()


def test_the_session_id_round_trips(tmp_path):
    write_record(tmp_path, stale=False)
    server, state, url = make_mcp_server(
        [
            (200, {"Mcp-Session-Id": "sess-123"}, "application/json", jsonrpc(1, {"ok": True})),
            ("echo",),
        ]
    )
    try:
        code, out, _err = run_bridge_lines(url, [request_line(1), request_line(2)], root=tmp_path)
        assert code == 0
        assert last_response(out)["id"] == 2
        assert "mcp-session-id" not in state["calls"][0]["headers"]
        assert state["calls"][1]["headers"].get("mcp-session-id") == "sess-123"
    finally:
        server.shutdown()


def test_a_notification_gets_no_reply_line(tmp_path):
    write_record(tmp_path, stale=False)
    server, state, url = make_mcp_server([(202, {}, "", b"")])
    try:
        code, out, _err = run_bridge_lines(
            url, [json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})], root=tmp_path
        )
        assert code == 0
        assert out.strip() == ""
        assert len(state["calls"]) == 1
    finally:
        server.shutdown()


# --- (c) the 401 path: re-read once, retry, then a bounded error ----------


def test_a_401_re_reads_the_file_once_and_retries(tmp_path):
    write_record(tmp_path, stale=False)
    urls: list[str] = []

    def swap_then_refuse(body):
        # Another process refreshed the file between the bridge's read and the
        # service's answer: the retry must use the NEW token.
        Store(tmp_path).write(
            service="tools",
            agent=AGENT,
            record={
                "access_token": ACCESS2_CANARY,
                "token_type": "Bearer",
                "issuer": "https://page.test",
                "resource": origin(urls[0]),
                "expires_at": time.time() + 900,
                "refresh_token": "rt-3",
            },
        )
        return (
            401,
            {"WWW-Authenticate": f'Bearer realm="mcp", error_description="{WWW_CANARY}"'},
            "application/json",
            b'{"error":"invalid_token"}',
        )

    server, state, url = make_mcp_server([swap_then_refuse, ("echo",)])
    urls.append(url)
    try:
        code, out, _err = run_bridge_lines(url, [request_line(5)], root=tmp_path)
        assert code == 0
        assert last_response(out)["id"] == 5
        assert state["calls"][0]["headers"]["authorization"] == f"Bearer {ACCESS_CANARY}"
        assert state["calls"][1]["headers"]["authorization"] == f"Bearer {ACCESS2_CANARY}"
        # The re-read happened after the 401: the file was swapped by the answer.
        assert len(state["calls"]) == 2
    finally:
        server.shutdown()


def test_a_second_401_fails_with_a_bounded_error_and_no_www_authenticate(tmp_path):
    write_record(tmp_path, stale=False)
    refuse = (
        401,
        {"WWW-Authenticate": f'Bearer realm="mcp", error_description="{WWW_CANARY}"'},
        "application/json",
        b'{"error":"invalid_token"}',
    )
    server, state, url = make_mcp_server([refuse, refuse])
    try:
        code, out, err = run_bridge_lines(url, [request_line(9)], root=tmp_path)
        assert code == 0
        answer = last_response(out)
        assert answer["id"] == 9
        assert answer["error"]["code"] == CODE_AUTH_REJECTED
        assert WWW_CANARY not in out
        assert WWW_CANARY not in err
        assert "WWW-Authenticate" not in out
        assert len(state["calls"]) == 2  # the original and exactly one retry
    finally:
        server.shutdown()


# --- (d) no usable token: the sign-in error, and the bridge stays alive ---


def test_signin_needed_when_there_is_no_token_file(tmp_path):
    server, state, url = make_mcp_server()
    try:
        code, out, _err = run_bridge_lines(url, [request_line(1)], root=tmp_path)
        assert code == 0
        answer = last_response(out)
        assert answer["id"] == 1
        assert answer["error"]["code"] == CODE_SIGNIN_NEEDED
        assert answer["error"]["message"] == SIGNIN_TOOLS
        assert state["calls"] == []  # the bridge never asked the service anything
    finally:
        server.shutdown()


def test_the_bridge_stays_alive_after_a_signin_error(tmp_path):
    server, state, url = make_mcp_server([("echo",), ("echo",)])
    try:
        lines = [request_line(1), request_line(2)]
        stdin = io.StringIO("".join(line + "\n" for line in lines))
        stdout = io.StringIO()
        stderr = io.StringIO()
        # A key appears between the two requests: the second one must go through.
        bind(tmp_path, url=url)
        code = run_bridge(
            service="tools",
            agent=AGENT,
            url=url,
            store=Store(tmp_path),
            transport=PageTransport(),
            base_url="https://page.test",
            client_id="agent-login",
            stdin=_TwoLinesWithSwap(stdin, tmp_path, url),
            stdout=stdout,
            stderr=stderr,
            timeout=5.0,
        )
        assert code == 0
        answers = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
        assert answers[0]["error"]["code"] == CODE_SIGNIN_NEEDED
        assert answers[1]["result"] == {"ok": True}
        assert state["calls"][0]["headers"]["authorization"] == f"Bearer {ACCESS_CANARY}"
    finally:
        server.shutdown()


class _TwoLinesWithSwap:
    """Yields one stdin line, then writes a key file, then yields the next."""

    def __init__(self, inner: io.StringIO, root: pathlib.Path, url: str) -> None:
        self._inner = inner
        self._root = root
        self._url = url
        self._phase = 0

    def __iter__(self):
        return self

    def __next__(self):
        if self._phase == 0:
            self._phase = 1
        elif self._phase == 1:
            self._phase = 2
            write_record(self._root, stale=False)
            bind(self._root, url=self._url)
        line = self._inner.readline()
        if not line:
            raise StopIteration
        return line


def test_signin_needed_when_the_record_has_no_access_token(tmp_path):
    Store(tmp_path).write(
        service="tools",
        agent=AGENT,
        record={"agent": AGENT, "access_token": None, "refresh_token": REFRESH_CANARY, "expires_at": None},
    )
    server, state, url = make_mcp_server()
    try:
        code, out, _err = run_bridge_lines(url, [request_line(1)], root=tmp_path)
        assert code == 0
        answer = last_response(out)
        assert answer["error"]["code"] == CODE_SIGNIN_NEEDED
        assert answer["error"]["message"] == SIGNIN_TOOLS
        assert state["calls"] == []
    finally:
        server.shutdown()


# --- (e) redirects are refused --------------------------------------------


def test_redirects_are_refused_and_the_target_is_never_hit(tmp_path):
    write_record(tmp_path, stale=False)
    target_server, target_state, target_url = make_mcp_server()
    refuse = (302, {"Location": target_url}, "text/html", b"")
    server, state, url = make_mcp_server([refuse])
    try:
        code, out, _err = run_bridge_lines(url, [request_line(1)], root=tmp_path)
        assert code == 0
        answer = last_response(out)
        assert answer["id"] == 1
        assert "error" in answer
        assert target_state["calls"] == []  # the redirect target was never touched
        assert target_url not in out
    finally:
        server.shutdown()
        target_server.shutdown()


# --- (f) the token file must be the agent's own, and no symlink -----------


def test_a_symlinked_token_file_is_refused(tmp_path):
    real_dir = tmp_path / "elsewhere"
    real_dir.mkdir()
    target = real_dir / "stolen.json"
    target.write_text(
        json.dumps(
            {
                "agent": AGENT,
                "access_token": ACCESS_CANARY,
                "token_type": "Bearer",
                "expires_at": time.time() + 3600,
                "refresh_token": REFRESH_CANARY,
            }
        )
    )
    link = Store(tmp_path).path_for(service="tools", agent=AGENT)
    link.symlink_to(target)
    server, state, url = make_mcp_server()
    try:
        code, out, _err = run_bridge_lines(url, [request_line(1)], root=tmp_path)
        assert code == 0
        answer = last_response(out)
        assert "error" in answer
        assert "symlink" in answer["error"]["message"]
        assert state["calls"] == []  # the token was never sent anywhere
        assert ACCESS_CANARY not in out + _err
    finally:
        server.shutdown()


def test_a_token_file_owned_by_another_uid_is_refused(tmp_path, monkeypatch):
    write_record(tmp_path, stale=False)
    import agent_login.store as store_module

    real_uid = os.getuid()
    monkeypatch.setattr(store_module, "current_uid", lambda: real_uid + 1)
    server, state, url = make_mcp_server()
    try:
        code, out, _err = run_bridge_lines(url, [request_line(1)], root=tmp_path)
        assert code == 0
        answer = last_response(out)
        assert "error" in answer
        assert "another user" in answer["error"]["message"]
        assert state["calls"] == []
        assert ACCESS_CANARY not in out + _err
    finally:
        server.shutdown()


# --- (g) no token in stdout, stderr or exception text ---------------------


def test_no_token_reaches_stdout_stderr_or_exception_text(tmp_path):
    write_record(tmp_path, stale=False)
    refuse = (
        401,
        {"WWW-Authenticate": f'Bearer realm="mcp", error_description="{WWW_CANARY}"'},
        "application/json",
        b'{"error":"invalid_token"}',
    )
    server, state, url = make_mcp_server([refuse, ("echo",)])
    page = PageTransport(refresh_ok())
    try:
        code, out, err = run_bridge_lines(url, [request_line(1)], root=tmp_path, transport=page)
        assert code == 0
        everything = out + err
        for secret in (ACCESS_CANARY, ACCESS2_CANARY, REFRESH_CANARY, WWW_CANARY):
            assert secret not in everything, f"a secret leaked into the bridge output: {secret}"
        # The token did travel to the service (the test exercised the path):
        assert state["calls"][0]["headers"]["authorization"] == f"Bearer {ACCESS_CANARY}"
        # And the refresh path (unused here because the record is fresh) would
        # not leak either: ensure_fresh on a stale record keeps the same promise.
    finally:
        server.shutdown()


def test_a_stale_record_refreshes_and_still_leaks_nothing(tmp_path):
    write_record(tmp_path, stale=True)
    server, state, url = make_mcp_server()
    page = PageTransport(refresh_ok())
    try:
        code, out, err = run_bridge_lines(url, [request_line(1)], root=tmp_path, transport=page)
        assert code == 0
        everything = out + err
        for secret in (ACCESS_CANARY, ACCESS2_CANARY, REFRESH_CANARY):
            assert secret not in everything
        assert last_response(out)["result"] == {"ok": True}
        # The refresh happened, under the lock, and the new token went to the service.
        assert page.paths == ["/oauth/token"]
        assert state["calls"][0]["headers"]["authorization"] == f"Bearer {ACCESS2_CANARY}"
    finally:
        server.shutdown()


# --- (h) the cross-process lock: two processes, one refresh ---------------


def test_two_processes_refreshing_at_once_spend_exactly_one_refresh(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    token_path = Store(root).path_for(service="tools", agent=AGENT)
    server, state, page_url = make_page_server(refresh_delay=0.75)
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    # Interactive mode with the test-only loopback switch: the unattended pin
    # only allows the pinned host, and the fake page is loopback.
    env["ACCESS_PAGE_HELPER_TEST_ALLOW_LOOPBACK"] = "1"
    env.update(OWN_TOOLS)
    bind(root, page_url, OWN_TOOLS["AGENT_LOGIN_TOOLS_URL"])
    argv = [
        sys.executable,
        "-m",
        "agent_login",
        "tools",
        "--agent",
        AGENT,
        "--home",
        str(root),
        "--base-url",
        page_url,
    ]
    assert REFRESH_CANARY not in " ".join(argv)  # no token in argv
    popen_kwargs = dict(env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    procs = [subprocess.Popen(argv, **popen_kwargs) for _ in range(2)]
    try:
        results = [proc.communicate(timeout=60) for proc in procs]
    finally:
        server.shutdown()
    # No strict=: it needs 3.10 and the project supports 3.9. Lengths are equal by construction.
    for proc, (out, err) in zip(procs, results):
        assert proc.returncode == 0, f"interactive refresh failed: {err}"
        assert ACCESS_CANARY not in out + err
        assert ACCESS2_CANARY not in out + err
        assert REFRESH_CANARY not in out + err
    assert state["refresh_count"] == 1, "the family would die: two refreshes spent"
    record = json.loads(token_path.read_text())
    assert record["access_token"] == ACCESS2_CANARY
    assert record["refresh_token"] == "rt-2"
    assert lock_path_for(token_path).exists()
