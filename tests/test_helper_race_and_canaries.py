"""Tests that really prove the guarantees.

The re-read test puts the re-read under the lock under pressure: the first
(unlocked) read sees a stale record and another writer replaces it while the
lock is held - remove the re-read from ensure_fresh and this test goes red.
The two-process race cannot be won by startup timing: both processes wait on
a file barrier after their unlocked read and before the lock - remove the lock
and this test goes red. The 5xx canaries: a broken service answer carries a
canary in its body and headers, and the canary never appears in stdout,
stderr or the JSON-RPC answer. The argv/env canaries: the real CLI runs as a
subprocess and the token is in neither its argv (read while it runs: /proc, or ps on macOS)
nor the child's os.environ.

Everything runs against stdlib fakes on 127.0.0.1. No live calls, no real
credentials: the token values are canaries, and the tests grep for them.
"""

from __future__ import annotations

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

from conftest import OWN_TOOLS, bind

from agent_login import refresh as refresh_mod
from agent_login.cli import main
from agent_login.device_flow import Token
from agent_login.lock import lock_path_for, refresh_lock
from agent_login.mcp_bridge import CODE_UPSTREAM, run_bridge
from agent_login.refresh import FRESH, ensure_fresh
from agent_login.store import Store

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
AGENT = "atlas"

ACCESS_CANARY = "canary-access-VALUE-do-not-log"
ACCESS2_CANARY = "canary-access2-VALUE-do-not-log"
REFRESH_CANARY = "canary-refresh-VALUE-do-not-log"
CANARIES = (ACCESS_CANARY, ACCESS2_CANARY, REFRESH_CANARY)

#: The test-only loopback switch: the unattended pin only allows
#: the pinned host, and the fake pages in these tests are loopback.
LOOPBACK_ENV = "ACCESS_PAGE_HELPER_TEST_ALLOW_LOOPBACK"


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


def refresh_ok(access_token: str = ACCESS2_CANARY, *, expires_in: int = 900) -> tuple[int, dict]:
    return 200, {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "refresh_token": "rt-2",
        "scope": "tools",
    }


def write_record(root: pathlib.Path, *, stale: bool = True, access: str = ACCESS_CANARY) -> None:
    """Store a tools/atlas record: stale inside the leeway when ``stale``."""
    expires_in = 60 if stale else 3600
    Store(root).save(
        service="tools",
        agent=AGENT,
        token=Token(access, "Bearer", expires_in, refresh_token=REFRESH_CANARY, scope="tools"),
        now=time.time(),
    )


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


def make_script_server(script):
    """A 127.0.0.1 endpoint answering queued ``(status, headers, ctype, body)``.

    ``("echo",)`` answers with a JSON-RPC success echoing the request id. An
    exhausted script falls back to echo.
    """
    state = {"calls": [], "headers": [], "script": list(script)}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(length)
            state["calls"].append(body)
            state["headers"].append(self.headers)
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


def run_bridge_lines(url, lines, *, root, transport=None):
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
    )
    return code, stdout.getvalue(), stderr.getvalue()


def request_line(msg_id=1, method="tools/list"):
    return json.dumps({"jsonrpc": "2.0", "id": msg_id, "method": method, "params": {}})


def answers_of(out: str) -> list[dict]:
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def child_env(root: pathlib.Path, page_url: str, *, extra: dict | None = None) -> dict:
    """The environment the CLI subprocesses in this file run with."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    env[LOOPBACK_ENV] = "1"
    env.update(OWN_TOOLS)
    bind(root, page_url, OWN_TOOLS["AGENT_LOGIN_TOOLS_URL"])
    env["AGENT_LOGIN_TEST_AGENT"] = AGENT
    env["AGENT_LOGIN_TEST_HOME"] = str(root)
    env["AGENT_LOGIN_TEST_PAGE"] = page_url
    if extra:
        env.update(extra)
    return env


# --- the re-read under the lock: proven, not assumed ------------------------


def test_ensure_fresh_re_reads_under_the_lock_and_uses_a_newer_record(tmp_path, monkeypatch):
    """The first (unlocked) read sees stale; the writer updates under the lock.

    Only the re-read after the lock can see the newer record here: without it
    the waiting reader would spend the refresh token on the stale record it
    read before the lock, and this test goes red (mutation: remove the re-read
    in ensure_fresh).
    """
    root = tmp_path / "keys"
    write_record(root, stale=True)
    bind(root)
    token_path = Store(root).path_for(service="tools", agent=AGENT)
    transport = PageTransport(refresh_ok())

    first_read = threading.Event()
    real_read = refresh_mod.read_record_strict

    def counted_read(path, **kwargs):
        record = real_read(path, **kwargs)
        first_read.set()
        return record

    monkeypatch.setattr(refresh_mod, "read_record_strict", counted_read)

    writer_started = threading.Event()

    def other_writer():
        # The other process holds the lock while this reader waits for it, and
        # replaces the record with a fresh one - exactly what a completed
        # refresh from another process would leave behind.
        with refresh_lock(token_path, timeout=30):
            writer_started.set()
            assert first_read.wait(timeout=10), "the waiting reader never read the record"
            Store(root).save(
                service="tools",
                agent=AGENT,
                token=Token(ACCESS_CANARY, "Bearer", 3600, refresh_token=REFRESH_CANARY, scope="tools"),
                now=time.time(),
                issuer="https://page.test",
            )

    writer = threading.Thread(target=other_writer)
    writer.start()
    assert writer_started.wait(timeout=10), "the other writer never took the lock"
    # The waiting reader: its unlocked read already saw the stale record (the
    # writer cannot save until first_read fired), and it blocks on the lock.
    result = ensure_fresh(
        store=Store(root),
        service="tools",
        agent=AGENT,
        transport=transport,
        base_url="https://page.test",
        client_id="agent-login",
        now=time.time,
    )
    writer.join(timeout=30)
    assert not writer.is_alive(), "the other writer must finish"
    assert result.state == FRESH, "the re-read under the lock must find the newer record"
    assert result.record["access_token"] == ACCESS_CANARY
    assert transport.calls == [], "the re-read must find a fresh record: no refresh may be spent"


# --- the two-process race: a barrier, not startup luck ----------------------

#: The child wrapper for the race test. It runs the real CLI, but every
#: unlocked read passes a file barrier first: both processes must have read
#: the stale record before either may take the lock, so the test cannot pass
#: on a slow runner just because one process started late.
_RACE_WRAPPER = """
import glob
import os
import time

from agent_login import refresh as refresh_mod
from agent_login.cli import main

_barrier_dir = os.environ["AGENT_LOGIN_TEST_BARRIER_DIR"]
_seen = {"barriered": False}
_real_read = refresh_mod.read_record_strict


def _read_through_barrier(path, **kwargs):
    record = _real_read(path, **kwargs)
    if not _seen["barriered"]:
        _seen["barriered"] = True
        marker = os.path.join(_barrier_dir, "proc-%d" % os.getpid())
        with open(marker, "w") as handle:
            handle.write("here")
        deadline = time.time() + 30.0
        while len(glob.glob(os.path.join(_barrier_dir, "proc-*"))) < 2 and time.time() < deadline:
            time.sleep(0.02)
    return record


refresh_mod.read_record_strict = _read_through_barrier
argv = [
    "tools",
    "--agent",
    os.environ["AGENT_LOGIN_TEST_AGENT"],
    "--home",
    os.environ["AGENT_LOGIN_TEST_HOME"],
    "--base-url",
    os.environ["AGENT_LOGIN_TEST_PAGE"],
]
raise SystemExit(main(argv))
"""


def test_two_processes_refreshing_at_once_spend_exactly_one_refresh(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    token_path = Store(root).path_for(service="tools", agent=AGENT)
    server, state, page_url = make_page_server(refresh_delay=0.75)
    barrier_dir = tmp_path / "barrier"
    barrier_dir.mkdir()
    env = child_env(root, page_url, extra={"AGENT_LOGIN_TEST_BARRIER_DIR": str(barrier_dir)})
    argv = [sys.executable, "-c", _RACE_WRAPPER]
    assert REFRESH_CANARY not in " ".join(argv)  # no token in argv
    popen_kwargs = dict(env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    procs = [subprocess.Popen(argv, **popen_kwargs) for _ in range(2)]
    try:
        results = [proc.communicate(timeout=60) for proc in procs]
    finally:
        server.shutdown()
    assert len(procs) == len(results)
    # No strict=: it needs 3.10 and the project supports 3.9. Lengths are equal by construction.
    for proc, (out, err) in zip(procs, results):
        assert proc.returncode == 0, f"interactive refresh failed: {err}"
        for secret in CANARIES:
            assert secret not in out + err
    assert state["refresh_count"] == 1, "the family would die: two refreshes spent"
    record = json.loads(token_path.read_text())
    assert record["access_token"] == ACCESS2_CANARY
    assert record["refresh_token"] == "rt-2"
    assert lock_path_for(token_path).exists()


# --- the 5xx canaries: a broken answer carries nothing out ------------------


def test_a_5xx_answer_leaks_neither_body_nor_headers(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=False)  # fresh: the bridge never needs the page
    server, state, url = make_script_server(
        [
            (
                500,
                {"X-Debug-Trace": ACCESS_CANARY},
                "application/json",
                json.dumps({"error": REFRESH_CANARY, "detail": ACCESS2_CANARY}).encode("utf-8"),
            ),
            ("echo",),
        ]
    )
    try:
        code, out, err = run_bridge_lines(url, [request_line(1), request_line(2)], root=root)
    finally:
        server.shutdown()
    assert code == 0
    answers = answers_of(out)
    assert len(answers) == 2, "both requests must be answered"
    first, second = answers
    assert first["error"]["code"] == CODE_UPSTREAM
    assert first["error"]["message"] == "the service answered HTTP 500"
    assert second["result"] == {"ok": True}, "the bridge must stay alive after a 5xx"
    for secret in CANARIES:
        assert secret not in out + err
        assert secret not in json.dumps(answers)


def test_a_page_5xx_never_reaches_stdout_or_stderr(tmp_path, capsys):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    transport = PageTransport((500, {"error": REFRESH_CANARY, "error_description": ACCESS_CANARY}))
    code = main(["tools", "--agent", AGENT, "--refresh-only", "--home", str(root)], transport=transport)
    assert code == 1
    captured = capsys.readouterr()
    assert "unreachable" in captured.err
    for secret in CANARIES:
        assert secret not in captured.out + captured.err


def test_the_bridge_never_echoes_a_page_5xx_into_its_answer(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    path = Store(root).path_for(service="tools", agent=AGENT)
    record = json.loads(path.read_text())
    path.write_text(json.dumps(record | {"expires_at": time.time() - 1}))
    server, state, url = make_script_server([])
    transport = PageTransport((500, {"error": REFRESH_CANARY, "error_description": ACCESS_CANARY}))
    try:
        code, out, err = run_bridge_lines(url, [request_line(1)], root=root, transport=transport)
    finally:
        server.shutdown()
    assert code == 0
    assert state["calls"] == [], "the MCP endpoint must never be called without a token"
    answers = answers_of(out)
    assert len(answers) == 1
    assert answers[0]["error"]["code"] == CODE_UPSTREAM
    for secret in CANARIES:
        assert secret not in out + err


# --- the argv/env canaries: the real CLI, watched from outside and inside ---


def process_argv(pid: int, *, proc_root: pathlib.Path = pathlib.Path("/proc")) -> str:
    """A running process's argv as one line, or "" when the process is gone.

    Linux: ``/proc/<pid>/cmdline``, NUL-separated (the slim CI image has no
    ``ps``). Without ``/proc`` (macOS): ``ps``.
    """
    if not proc_root.is_dir():
        command = ["ps", "-ww", "-o", "args=", "-p", str(pid)]
        return subprocess.run(command, capture_output=True, text=True).stdout.strip()
    try:
        raw = (proc_root / str(pid) / "cmdline").read_bytes()
    except (FileNotFoundError, ProcessLookupError):
        return ""
    return " ".join(part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part)


def test_the_running_cli_keeps_no_token_in_its_argv(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    server, state, page_url = make_page_server(refresh_delay=1.0)
    env = child_env(root, page_url)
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
    assert REFRESH_CANARY not in " ".join(argv)  # no token in the argv we pass
    proc = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    snapshots = []
    try:
        # The page holds the refresh for a second: while the real CLI runs,
        # look at its argv from outside.
        deadline = time.time() + 5.0
        while proc.poll() is None and time.time() < deadline and len(snapshots) < 3:
            snap = process_argv(proc.pid)
            if snap:
                snapshots.append(snap)
            time.sleep(0.1)
        out, err = proc.communicate(timeout=60)
    finally:
        server.shutdown()
    assert proc.returncode == 0, f"interactive refresh failed: {err}"
    assert snapshots, "the CLI must still be running for the argv check"
    assert any("agent_login" in snap for snap in snapshots), "the CLI's own argv was never read"
    for snap in snapshots:
        for secret in CANARIES:
            assert secret not in snap
    for secret in CANARIES:
        assert secret not in out + err


#: The child wrapper for the environment check: it runs the real CLI in
#: process, then scans its own sys.argv and os.environ for the canaries. If
#: the helper ever puts a token into the environment (or argv), this prints
#: LEAK and exits nonzero.
_ENV_WRAPPER = """
import os
import sys

from agent_login.cli import main

argv = [
    "tools",
    "--agent",
    os.environ["AGENT_LOGIN_TEST_AGENT"],
    "--home",
    os.environ["AGENT_LOGIN_TEST_HOME"],
    "--base-url",
    os.environ["AGENT_LOGIN_TEST_PAGE"],
]
sys.argv = ["agent-login"] + argv
code = main(argv)
# Reversed in the source so the wrapper's own argv holds no canary.
canaries = [value[::-1] for value in __REVERSED__]
leaks = ["argv:" + arg for arg in sys.argv if any(c in arg for c in canaries)]
leaks += [
    "environ:" + key
    for key, value in os.environ.items()
    if any(c in key or c in value for c in canaries)
]
print("LEAK" if leaks else "CLEAN")
raise SystemExit(1 if leaks else code)
"""


def test_the_child_environment_never_gains_the_token(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    server, state, page_url = make_page_server(refresh_delay=0.0)
    wrapper = _ENV_WRAPPER.replace("__REVERSED__", repr([c[::-1] for c in CANARIES]))
    argv = [sys.executable, "-c", wrapper]
    assert REFRESH_CANARY not in " ".join(argv)
    env = child_env(root, page_url)
    try:
        proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60)
    finally:
        server.shutdown()
    assert proc.returncode == 0, f"the child saw a leak: {proc.stdout} {proc.stderr}"
    assert "CLEAN" in proc.stdout
    assert "LEAK" not in proc.stdout + proc.stderr
    assert state["refresh_count"] == 1, "the child must have run the real refresh"
    for secret in CANARIES:
        assert secret not in proc.stderr


# --- the argv reader itself: /proc where there is one, ps where there is not ---


def test_process_argv_reads_proc_cmdline_without_calling_ps(tmp_path, monkeypatch):
    (tmp_path / "4242").mkdir()
    (tmp_path / "4242" / "cmdline").write_bytes(b"python\x00-m\x00agent_login\x00--agent\x00atlas\x00")

    def no_ps(*args, **kwargs):
        raise AssertionError("ps must not run when /proc exists")

    monkeypatch.setattr(subprocess, "run", no_ps)
    assert process_argv(4242, proc_root=tmp_path) == "python -m agent_login --agent atlas"
    assert process_argv(4243, proc_root=tmp_path) == "", "a process that is gone has no argv"


def test_process_argv_falls_back_to_ps_without_proc(tmp_path, monkeypatch):
    calls = []

    def fake_ps(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="python -m agent_login\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_ps)
    assert process_argv(4242, proc_root=tmp_path / "absent") == "python -m agent_login"
    assert calls == [["ps", "-ww", "-o", "args=", "-p", "4242"]]


def test_process_argv_sees_a_canary_in_a_real_process():
    # The canary check is only worth something if this reader can find one.
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", REFRESH_CANARY])
    try:
        # Right after Popen returns, the argv can still read empty, or as the
        # parent's: wait for the value, not for any value.
        deadline = time.monotonic() + 10.0
        seen = process_argv(proc.pid)
        while REFRESH_CANARY not in seen and time.monotonic() < deadline:
            time.sleep(0.01)
            seen = process_argv(proc.pid)
    finally:
        proc.kill()
        proc.wait()
    assert REFRESH_CANARY in seen
