"""One bridge request is ended by its total budget, not by the wait for a single
read. A real server on 127.0.0.1 that answers slowly.
"""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent_login.mcp_bridge import TIMEOUT_MESSAGE, BridgeError, McpHttp

#: The wait for one read, shorter than the gaps the server leaves.
PER_READ = 0.2
GAP = 0.5


@pytest.fixture()
def trickle(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[str, dict[str, str]]]:
    """A server that sends one piece, waits GAP, and never finishes."""
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    mode = {"type": "application/json"}
    stop = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["content-length"]))
            self.send_response(200)
            self.send_header("content-type", mode["type"])
            self.end_headers()
            piece = b": keep-alive\n" if "event-stream" in mode["type"] else b" "
            try:
                while not stop.wait(GAP):
                    self.wfile.write(piece)
                    self.wfile.flush()
            except OSError:
                pass  # the bridge hung up

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", mode
    stop.set()
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("ctype", ["application/json", "text/event-stream"])
def test_the_total_deadline_ends_a_trickled_answer(trickle: tuple[str, dict[str, str]], ctype: str) -> None:
    url, mode = trickle
    mode["type"] = ctype
    bridge = McpHttp(url, timeout=PER_READ, total_timeout=1.5)
    started = time.monotonic()
    with pytest.raises(BridgeError, match=TIMEOUT_MESSAGE):
        bridge.post(token="t", payload={"id": 1}, session_id=None, match_id=1)
    assert 1.5 <= time.monotonic() - started < 4.0


# --- a server that goes silent: the total ends the call, at the total -------

#: One read may wait this long; the call may take TOTAL. Per read is shorter,
#: so a socket timeout cut to it ends the call early, and one far above TOTAL
#: with no watchdog ends it late.
SILENT_PER_READ = 1.0
TOTAL = 2.0
SLACK = 0.5


@pytest.fixture()
def silent(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[str, dict[str, object]]]:
    """Accepts on 127.0.0.1 and never answers, or sends only headers, late."""
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    mode: dict[str, object] = {"headers_after": None, "type": "application/json"}
    stop = threading.Event()
    listener = socket.create_server(("127.0.0.1", 0))
    accepted: list[socket.socket] = []

    def answer(conn: socket.socket) -> None:
        after = mode["headers_after"]
        if after is None:
            return
        try:
            conn.recv(65536)
            if not stop.wait(float(after)):
                conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: {mode['type']}\r\n\r\n".encode())
        except OSError:
            pass  # the bridge hung up

    def serve() -> None:
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            accepted.append(conn)
            threading.Thread(target=answer, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    yield f"http://127.0.0.1:{listener.getsockname()[1]}", mode
    stop.set()
    listener.close()
    for conn in accepted:
        conn.close()


def _timed_out_after(url: str) -> float:
    bridge = McpHttp(url, timeout=SILENT_PER_READ, total_timeout=TOTAL)
    started = time.monotonic()
    with pytest.raises(BridgeError, match=TIMEOUT_MESSAGE):
        bridge.post(token="t", payload={"id": 1}, session_id=None, match_id=1)
    return time.monotonic() - started


def test_a_server_that_never_answers_is_cut_at_the_total(silent: tuple[str, dict[str, object]]) -> None:
    url, _mode = silent

    assert abs(_timed_out_after(url) - TOTAL) < SLACK


@pytest.mark.parametrize("ctype", ["application/json", "text/event-stream"])
def test_silence_after_late_headers_is_cut_at_the_total(silent: tuple[str, dict[str, object]], ctype: str) -> None:
    url, mode = silent
    mode["headers_after"] = 0.9 * TOTAL
    mode["type"] = ctype

    assert abs(_timed_out_after(url) - TOTAL) < SLACK


def test_a_stalled_name_lookup_is_cut_at_the_total(monkeypatch: pytest.MonkeyPatch) -> None:
    """The budget starts before the connect, not at the first read."""
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    release = threading.Event()

    def stalled(*_args: object, **_kwargs: object) -> list[object]:
        release.wait(30)
        raise OSError("released")

    monkeypatch.setattr(socket, "getaddrinfo", stalled)
    try:
        assert abs(_timed_out_after("http://127.0.0.1:9") - TOTAL) < SLACK
    finally:
        release.set()


@pytest.mark.parametrize(
    ("per_read", "total", "socket_timeout"),
    [(30.0, 120.0, 125.0), (30.0, 1.0, 30.0), (200.0, 120.0, 200.0)],
)
def test_the_socket_wait_is_never_below_the_total_budget(per_read: float, total: float, socket_timeout: float) -> None:
    assert McpHttp("http://127.0.0.1:1", timeout=per_read, total_timeout=total).timeout == socket_timeout
