"""One TOTAL deadline per upstream call, and a body cap.

A socket timeout is per read, so a server that sends one byte just before each
timeout holds a request - and, on a refresh, the key lock - for as long as it
likes. Every server here is a raw socket on 127.0.0.1 that trickles one byte
every 0.1 s; every deadline is injected and short.
"""

from __future__ import annotations

import ast
import json
import pathlib
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest
from conftest import bind
from test_helper_bridge_hardening import AGENT, request_line, run_bridge_lines, write_record, write_stale_record

from agent_login import device_flow, mcp_bridge
from agent_login.device_flow import DeviceFlowError, TransportTimeout, UrllibTransport
from agent_login.lock import LOCK_TIMEOUT_SECONDS, refresh_lock
from agent_login.refresh import REFRESHED, UNREACHABLE, ensure_fresh
from agent_login.store import Store

TICK = 0.1
#: How long a server keeps trickling: far past every deadline below.
TRICKLE_SECONDS = 6.0
DEADLINE = 0.6
#: A call must be back well before the server gives up on its own.
BOUND = 3.0

OK_HEAD = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"


class Trickler:
    """Answer every connection with ``fast`` at once, then ``slow`` byte by byte."""

    def __init__(self, fast: bytes, slow: bytes = b"") -> None:
        self.fast = fast
        self.slow = slow
        self.connections = 0
        self.stop = threading.Event()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self.listener.getsockname()[1]}"
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        with conn:
            try:
                conn.recv(65536)
                conn.sendall(self.fast)
                for i in range(min(len(self.slow), int(TRICKLE_SECONDS / TICK))):
                    if self.stop.wait(TICK):
                        return
                    conn.sendall(self.slow[i : i + 1])
            except OSError:
                return

    def close(self) -> None:
        self.stop.set()
        self.listener.close()


@pytest.fixture()
def trickler():
    servers: list[Trickler] = []

    def make(fast: bytes, slow: bytes = b"") -> Trickler:
        servers.append(Trickler(fast, slow))
        return servers[-1]

    yield make
    for server in servers:
        server.close()


TRICKLES = {
    "status-line": (b"", OK_HEAD + b"Content-Length: 2\r\n\r\n{}"),
    "headers": (OK_HEAD, b"X-Slow: " + b"a" * 100),
    "body-with-length": (OK_HEAD + b"Content-Length: 500\r\n\r\n", b" " * 500),
    "body-to-close": (OK_HEAD + b"Connection: close\r\n\r\n", b" " * 500),
    "chunked-body": (OK_HEAD + b"Transfer-Encoding: chunked\r\n\r\n", b"1\r\n \r\n" * 100),
    "error-body": (b"HTTP/1.1 400 Bad Request\r\nContent-Length: 500\r\n\r\n", b" " * 500),
}


def bounded(call):
    """Run ``call``, and insist it came back inside the bound."""
    start = time.monotonic()
    try:
        return call()
    finally:
        took = time.monotonic() - start
        assert took < BOUND, f"the call took {took:.1f}s against a {DEADLINE}s deadline"


@pytest.mark.parametrize("shape", sorted(TRICKLES))
def test_the_token_call_has_a_total_deadline(trickler, shape) -> None:
    server = trickler(*TRICKLES[shape])
    transport = UrllibTransport(total_timeout=DEADLINE)
    with pytest.raises(TransportTimeout):
        bounded(lambda: transport.post_form(server.url + "/oauth/token", {"a": "b"}))


def test_a_trickled_tls_handshake_is_inside_the_deadline(trickler) -> None:
    # A TLS record that announces 16 KiB and then arrives a byte at a time.
    server = trickler(b"\x16\x03\x03\x40\x00", b"\x00" * 500)
    url = server.url.replace("http://", "https://")
    with pytest.raises(TransportTimeout):
        bounded(lambda: UrllibTransport(total_timeout=DEADLINE).post_form(url + "/oauth/token", {"a": "b"}))


def test_a_slow_name_lookup_is_inside_the_deadline(monkeypatch) -> None:
    release = threading.Event()
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: release.wait(TRICKLE_SECONDS) and [])
    try:
        with pytest.raises(TransportTimeout):
            bounded(lambda: UrllibTransport(total_timeout=DEADLINE).post_form("http://slow.invalid/x", {}))
    finally:
        release.set()


def test_a_complete_answer_still_arrives(trickler) -> None:
    body = json.dumps({"access_token": "a"}).encode()
    server = trickler(OK_HEAD + b"Content-Length: %d\r\n\r\n" % len(body) + body)
    transport = UrllibTransport(total_timeout=DEADLINE)
    assert transport.post_form(server.url + "/t", {}) == (200, {"access_token": "a"})


def test_the_token_body_is_capped(trickler) -> None:
    body = json.dumps({"pad": "a" * 4000}).encode()
    server = trickler(OK_HEAD + b"Content-Length: %d\r\n\r\n" % len(body) + body)
    transport = UrllibTransport(total_timeout=DEADLINE, max_body_bytes=1024)
    with pytest.raises(DeviceFlowError, match="more than"):
        transport.post_form(server.url + "/t", {})


def test_the_default_bounds() -> None:
    transport = UrllibTransport()
    assert transport.max_body_bytes == mcp_bridge.MAX_BODY_BYTES
    # A waiter on the key lock must outlast the holder's one call.
    assert transport.total_timeout == device_flow.TOTAL_TIMEOUT_SECONDS < LOCK_TIMEOUT_SECONDS


def test_a_trickling_page_releases_the_lock_and_spends_nothing(trickler, tmp_path) -> None:
    server = trickler(*TRICKLES["headers"])
    write_stale_record(tmp_path)
    bind(tmp_path, server.url)
    store = Store(tmp_path)
    path = store.path_for(service="tools", agent=AGENT)
    before = path.read_bytes()

    result = bounded(
        lambda: ensure_fresh(
            store=store,
            service="tools",
            agent=AGENT,
            transport=UrllibTransport(total_timeout=DEADLINE),
            base_url=server.url,
            client_id="agent-login",
        )
    )

    assert result.state == UNREACHABLE
    with refresh_lock(path, timeout=0.2):
        pass
    assert path.read_bytes() == before, "the stored refresh token changed"
    assert list(path.parent.glob("*.refusal")) == []
    assert server.connections == 1


@pytest.mark.parametrize("shape", sorted(TRICKLES))
def test_the_bridge_call_has_a_total_deadline_and_the_bridge_lives_on(trickler, tmp_path, shape) -> None:
    server = trickler(*TRICKLES[shape])
    write_record(tmp_path)
    start = time.monotonic()
    code, out, _err = run_bridge_lines(
        server.url + "/mcp", [request_line(1), request_line(2)], root=tmp_path, total_timeout=DEADLINE
    )
    took = time.monotonic() - start
    assert code == 0
    assert took < 2 * BOUND, f"two requests took {took:.1f}s against a {DEADLINE}s deadline"
    answers = [json.loads(line) for line in out.splitlines()]
    assert [a["id"] for a in answers] == [1, 2]
    assert [a["error"]["message"] for a in answers] == [mcp_bridge.TIMEOUT_MESSAGE] * 2


# --- round 2: Python 3.9, and an answer that races the timer ------------------


class OldSocketTimeout(OSError):
    """``socket.timeout`` as it is before 3.10: not a ``TimeoutError``."""


@pytest.mark.parametrize("wrapped", [False, True], ids=["read", "connect"])
def test_a_39_socket_timeout_is_a_TransportTimeout(monkeypatch, wrapped) -> None:
    monkeypatch.setattr(socket, "timeout", OldSocketTimeout)

    def open_(self, request, timeout):
        error = OldSocketTimeout("timed out")
        raise urllib.error.URLError(error) if wrapped else error

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", open_)
    with pytest.raises(TransportTimeout):
        UrllibTransport().post_form("http://127.0.0.1:9/oauth/token", {})


@pytest.mark.parametrize("kwargs", [{}, {"total_timeout": 40.0}, {"timeout": 5.0}], ids=repr)
def test_the_per_read_timeout_is_above_the_total(monkeypatch, kwargs) -> None:
    seen: list[float] = []

    def open_(self, request, timeout):
        seen.append(timeout)
        raise OSError("stop here")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", open_)
    transport = UrllibTransport(**kwargs)
    with pytest.raises(OSError):
        transport.post_form("http://127.0.0.1:9/oauth/token", {})
    assert seen[0] > transport.total_timeout


def refresh_against(server: Trickler, root, *, total_timeout: float = DEADLINE):
    return ensure_fresh(
        store=Store(root),
        service="tools",
        agent=AGENT,
        transport=UrllibTransport(total_timeout=total_timeout),
        base_url=server.url,
        client_id="agent-login",
    )


def test_an_answer_that_beats_the_timer_by_a_hair_is_saved(trickler, tmp_path, monkeypatch) -> None:
    body = json.dumps(
        {"access_token": "new-access", "token_type": "Bearer", "expires_in": 3600, "refresh_token": "rotated"}
    ).encode()
    server = trickler(OK_HEAD + b"Content-Length: %d\r\n\r\n" % len(body) + body)
    write_stale_record(tmp_path)
    bind(tmp_path, server.url)
    exchange = UrllibTransport._exchange
    fired: list[bool] = []

    def then_the_timer_fires(self, request, deadline):
        answer = exchange(self, request, deadline)
        deadline._expire()
        fired.append(deadline.expired)
        return answer

    monkeypatch.setattr(UrllibTransport, "_exchange", then_the_timer_fires)
    result = refresh_against(server, tmp_path)

    assert fired == [True]
    assert result.state == REFRESHED
    saved = json.loads(Store(tmp_path).path_for(service="tools", agent=AGENT).read_text())
    assert saved["refresh_token"] == "rotated"


def test_a_refusal_cut_by_the_deadline_is_not_remembered(trickler, tmp_path) -> None:
    body = json.dumps({"error": "invalid_grant"}).encode()
    head = b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body)
    server = trickler(head + body[:5], body[5:])
    write_stale_record(tmp_path)
    bind(tmp_path, server.url)
    path = Store(tmp_path).path_for(service="tools", agent=AGENT)
    before = path.read_bytes()

    result = bounded(lambda: refresh_against(server, tmp_path))

    assert result.state == UNREACHABLE
    assert path.read_bytes() == before
    assert list(path.parent.glob("*.refusal")) == []
    # And the transport itself calls it a timeout, not a 400.
    with pytest.raises(TransportTimeout):
        bounded(lambda: UrllibTransport(total_timeout=DEADLINE).post_form(server.url + "/oauth/token", {}))


def test_the_helper_files_parse_as_python_39() -> None:
    # The tool supports python 3.9. Best effort: this checks syntax only, not
    # library calls.
    files = sorted(pathlib.Path(device_flow.__file__).parent.glob("*.py"))
    assert len(files) > 5
    for path in files:
        ast.parse(path.read_text(), filename=str(path), feature_version=(3, 9))
