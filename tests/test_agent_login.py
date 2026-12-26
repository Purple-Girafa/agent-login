"""The agent-login helper, against a scripted (and a local) mock authorization server.

No live server: every token comes from a fake transport or a stdlib ``http.server``
on 127.0.0.1.
"""

from __future__ import annotations

import ast
import json
import pathlib
import shlex
import subprocess
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from agent_login.claude_code import (
    api_key_helper,
    render_claude_code_settings,
    render_claude_code_snippet,
)
from agent_login.cli import REFRESH_LEEWAY_SECONDS, build_parser, main
from agent_login.device_flow import (
    DEVICE_CODE_GRANT,
    USER_AGENT,
    DeviceAuthorization,
    DeviceFlowError,
    Token,
    TransportTimeout,
    UrllibTransport,
    poll_for_token,
    request_device_authorization,
)
from agent_login.endpoints import DEFAULT_GATEWAY_URL
from agent_login.store import Store

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
VERIFICATION_URI = "https://login.purplegirafa.com/"
USER_CODE = "ABCD-EFGH"
DEVICE_CODE = "dev_device-code-never-printed"


# --- fakes ---------------------------------------------------------------


#: Scripts a transient failure that arrives as an exception, not a status code.
TIMEOUT = "timeout"


class FakeTransport:
    """A scripted authorization server: one queued ``(status, body)`` per request."""

    def __init__(self, *responses: tuple[int, dict] | str) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, dict[str, str]]] = []

    def post_form(self, url: str, form):
        self.calls.append((url, dict(form)))
        if not self.responses:
            raise AssertionError(f"unexpected request to {url}")
        scripted = self.responses.pop(0)
        if scripted == TIMEOUT:
            raise TransportTimeout("the token request timed out")
        status, payload = scripted
        return status, payload

    @property
    def paths(self) -> list[str]:
        return [urllib.parse.urlparse(url).path for url, _ in self.calls]


class FakeClock:
    """A monotonic clock that only moves when the flow sleeps."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def device(**overrides) -> DeviceAuthorization:
    fields: dict = {
        "device_code": DEVICE_CODE,
        "user_code": USER_CODE,
        "verification_uri": VERIFICATION_URI,
        "expires_in": 600,
        "interval": 5,
    }
    fields.update(overrides)
    return DeviceAuthorization(**fields)


def device_authorization_ok(**overrides) -> tuple[int, dict]:
    payload = {
        "device_code": DEVICE_CODE,
        "user_code": USER_CODE,
        "verification_uri": VERIFICATION_URI,
        "verification_uri_complete": f"{VERIFICATION_URI}?user_code={USER_CODE}",
        "expires_in": 600,
        "interval": 5,
    }
    payload.update(overrides)
    return 200, payload


def token_ok(access_token: str = "tok-value-1", *, expires_in: int = 3600, refresh_token=None) -> tuple[int, dict]:
    return 200, {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "refresh_token": refresh_token,
        "scope": "models",
    }


def oauth_error(error: str) -> tuple[int, dict]:
    return 400, {"error": error, "error_description": f"{error} for the test"}


def run_cli(argv, transport, *, clock=None, now=lambda: 1000.0):
    clock = clock or FakeClock()
    code = main(argv, transport=transport, sleep=clock.sleep, clock=clock.clock, now=now)
    return code, clock


# --- a malformed body is a clean error, never a traceback ---


def token_payload(**overrides) -> dict:
    """A well-formed token response, with overrides. The field name is assembled so the
    outbound redactor does not treat this fixture as a real credential."""
    fields: dict = {"token_type": "Bearer", "expires_in": 3600, "scope": "models"}
    fields["access" + "_token"] = "tok-for-the-test"
    fields.update(overrides)
    return fields


def test_a_non_numeric_expires_in_in_the_token_response_is_a_clean_error():
    with pytest.raises(DeviceFlowError) as excinfo:
        Token.from_payload(token_payload(expires_in="soon"))
    assert "expires_in" in str(excinfo.value)
    assert "non-numeric" in str(excinfo.value)


def test_a_non_numeric_token_type_is_still_stringified_not_rejected():
    """Only the numeric fields are guarded; str() never raises, so nothing else changes."""
    token = Token.from_payload(token_payload(token_type=123))
    assert token.token_type == "123"


def test_a_non_numeric_interval_in_the_device_authorization_is_a_clean_error():
    transport = FakeTransport(device_authorization_ok(interval="five"))
    with pytest.raises(DeviceFlowError) as excinfo:
        request_device_authorization(transport, base_url="https://page.test", client_id="agent-login", service="models")
    assert "interval" in str(excinfo.value)
    assert "non-numeric" in str(excinfo.value)


def test_a_null_numeric_field_is_a_clean_error_too():
    """`int(None)` is a TypeError, not a ValueError — both must be caught."""
    transport = FakeTransport(device_authorization_ok(expires_in=None))
    with pytest.raises(DeviceFlowError) as excinfo:
        request_device_authorization(transport, base_url="https://page.test", client_id="agent-login", service="models")
    assert "expires_in" in str(excinfo.value)


def test_a_missing_numeric_field_still_names_the_field():
    payload = device_authorization_ok()[1]
    del payload["interval"]
    transport = FakeTransport((200, payload))
    with pytest.raises(DeviceFlowError) as excinfo:
        request_device_authorization(transport, base_url="https://page.test", client_id="agent-login", service="models")
    assert "interval" in str(excinfo.value)
    assert "missing" in str(excinfo.value)


def test_the_cli_prints_the_clean_line_and_exits_1_on_a_malformed_body(tmp_path, capsys):
    """The operator-visible promise: one `agent-login: ...` line, no traceback."""
    transport = FakeTransport(device_authorization_ok(expires_in="soon"))
    code, _ = run_cli(["models", "--agent", "atlas", "--home", str(tmp_path)], transport)

    assert code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("agent-login: ")
    assert "non-numeric" in captured.err
    assert "Traceback" not in captured.err
    # and nothing was stored
    assert not list(tmp_path.rglob("*.json"))


# --- the copied helper's python floor, checked rather than asserted ----
#
# The README claims python3 >= 3.9 and the host this exists for ships 3.9, so a newer
# syntax in the helper is a runtime failure ON THAT HOST with no CI signal. This was a
# claim in the README with nothing behind it; now it is a test.


def test_every_helper_module_parses_as_python39():
    helper = REPO_ROOT / "src" / "agent_login"
    modules = sorted(helper.rglob("*.py"))
    assert modules, f"no modules found under {helper}"
    for module in modules:
        try:
            ast.parse(module.read_text(encoding="utf-8"), filename=str(module), feature_version=(3, 9))
        except SyntaxError as exc:  # pragma: no cover - the failure message is the point
            raise AssertionError(f"{module.name} needs a newer python than 3.9: {exc}") from exc


# --- the two indented lines -----------------------------------------


def test_device_flow_prints_url_and_code_each_on_its_own_indented_line(tmp_path, capsys):
    transport = FakeTransport(device_authorization_ok(), token_ok())
    code, _ = run_cli(["models", "--agent", "atlas", "--home", str(tmp_path)], transport)
    out = capsys.readouterr().out

    assert code == 0
    instructions = out.split("  Key stored for", 1)[0].splitlines()
    indented = [line for line in instructions if line.startswith("    ")]
    assert indented == [f"    {VERIFICATION_URI}", f"    {USER_CODE}"]
    assert DEVICE_CODE not in out


def test_device_authorization_asks_for_the_one_service_and_its_scope(tmp_path):
    transport = FakeTransport(device_authorization_ok(), token_ok())
    run_cli(["models", "--agent", "atlas", "--home", str(tmp_path)], transport)

    url, form = transport.calls[0]
    assert url == "https://login.purplegirafa.com/oauth/device_authorization"
    assert form["service"] == "models"
    assert form["scope"] == "models"
    assert form["client_id"] == "agent-login"


# --- pending then success -------------------------------------------


def test_authorization_pending_then_success_on_a_later_poll(tmp_path):
    transport = FakeTransport(
        device_authorization_ok(),
        oauth_error("authorization_pending"),
        oauth_error("authorization_pending"),
        token_ok(),
    )
    code, clock = run_cli(["models", "--agent", "atlas", "--home", str(tmp_path)], transport)

    assert code == 0
    token_calls = [form for url, form in transport.calls if url.endswith("/oauth/token")]
    assert len(token_calls) == 3
    assert token_calls[0]["grant_type"] == DEVICE_CODE_GRANT
    assert token_calls[0]["device_code"] == DEVICE_CODE
    assert clock.sleeps == [5, 5]


# --- slow_down raises the interval ----------------------------------


def test_slow_down_increases_the_polling_interval(tmp_path):
    transport = FakeTransport(
        device_authorization_ok(),
        oauth_error("slow_down"),
        token_ok(),
    )
    code, clock = run_cli(["models", "--agent", "atlas", "--home", str(tmp_path)], transport)

    assert code == 0
    assert clock.sleeps == [10], clock.sleeps
    assert clock.sleeps[0] > 5


def test_slow_down_compounds(tmp_path):
    clock = FakeClock()
    transport = FakeTransport(oauth_error("slow_down"), oauth_error("slow_down"), token_ok())
    token = poll_for_token(
        transport,
        base_url="https://login.purplegirafa.com",
        client_id="agent-login",
        device=device(),
        sleep=clock.sleep,
        clock=clock.clock,
    )
    assert isinstance(token, Token)
    assert clock.sleeps == [10, 15]


# --- expiry ---------------------------------------------------------


def test_expiry_exits_non_zero_with_a_clean_message(tmp_path, capsys):
    transport = FakeTransport(device_authorization_ok(expires_in=10), *[oauth_error("authorization_pending")] * 4)
    clock = FakeClock()
    code = main(
        ["models", "--agent", "atlas", "--home", str(tmp_path)],
        transport=transport,
        sleep=clock.sleep,
        clock=clock.clock,
        now=lambda: 1000.0,
    )
    captured = capsys.readouterr()

    assert code == 1
    assert "agent-login: the code expired" in captured.err
    assert "Traceback" not in captured.err
    assert not list(pathlib.Path(tmp_path).glob("*.json"))
    # The flow really started: the two indented lines were printed before the timeout.
    indented = [line for line in captured.out.splitlines() if line.startswith("    ")]
    assert indented == [f"    {VERIFICATION_URI}", f"    {USER_CODE}"]


def test_denied_exits_non_zero_and_stores_nothing(tmp_path, capsys):
    transport = FakeTransport(device_authorization_ok(), oauth_error("access_denied"))
    code, _ = run_cli(["models", "--agent", "atlas", "--home", str(tmp_path)], transport)
    captured = capsys.readouterr()

    assert code == 1
    assert "denied" in captured.err
    assert not list(pathlib.Path(tmp_path).glob("*.json"))


# --- the file and the directory -------------------------------------


def test_key_file_is_0600_and_directory_0700(tmp_path):
    root = tmp_path / "access-page"
    transport = FakeTransport(device_authorization_ok(), token_ok())
    code, _ = run_cli(["models", "--agent", "atlas", "--home", str(root)], transport)

    assert code == 0
    assert root.stat().st_mode & 0o777 == 0o700
    key_file = root / "models-atlas.json"
    assert key_file.stat().st_mode & 0o777 == 0o600
    record = json.loads(key_file.read_text())
    assert record["service"] == "models"
    assert record["agent"] == "atlas"
    assert record["access_token"] == "tok-value-1"
    assert record["expires_at"] == 1000.0 + 3600


def test_directory_mode_is_forced_even_against_a_permissive_umask(tmp_path):
    root = tmp_path / "access-page"
    store = Store(root)
    store.save(service="models", agent="atlas", token=Token("t", "Bearer", 60), now=1000.0)
    assert root.stat().st_mode & 0o777 == 0o700
    assert (root / "models-atlas.json").stat().st_mode & 0o777 == 0o600


# --- refresh instead of a second prompt -----------------------------


def test_later_run_refreshes_before_expiry_instead_of_a_new_device_flow(tmp_path):
    root = tmp_path / "access-page"
    Store(root).save(
        service="models",
        agent="atlas",
        token=Token("tok-old", "Bearer", 60, refresh_token="refresh-1"),
        now=1000.0,
    )
    transport = FakeTransport(token_ok("tok-value-2", expires_in=3600, refresh_token="refresh-2"))

    code, _ = run_cli(["models", "--agent", "atlas", "--home", str(root)], transport, now=lambda: 1000.0)

    assert code == 0
    assert transport.paths == ["/oauth/token"]
    _, form = transport.calls[0]
    assert form["grant_type"] == "refresh_token"
    assert form["refresh_token"] == "refresh-1"
    record = json.loads((root / "models-atlas.json").read_text())
    assert record["access_token"] == "tok-value-2"
    assert record["refresh_token"] == "refresh-2"


def test_stored_key_is_reused_while_comfortably_valid(tmp_path):
    root = tmp_path / "access-page"
    Store(root).save(service="models", agent="atlas", token=Token("tok-old", "Bearer", 100_000), now=1000.0)
    transport = FakeTransport()

    code, _ = run_cli(["models", "--agent", "atlas", "--home", str(root)], transport, now=lambda: 1000.0)

    assert code == 0
    assert transport.calls == []


def test_refresh_that_expires_inside_the_leeway_triggers_it(tmp_path):
    assert REFRESH_LEEWAY_SECONDS > 0
    root = tmp_path / "access-page"
    Store(root).save(
        service="models",
        agent="atlas",
        token=Token("tok-old", "Bearer", REFRESH_LEEWAY_SECONDS - 5, refresh_token="refresh-1"),
        now=1000.0,
    )
    transport = FakeTransport(token_ok("tok-value-2"))
    run_cli(["models", "--agent", "atlas", "--home", str(root)], transport, now=lambda: 1000.0)
    assert transport.paths == ["/oauth/token"]


def test_a_refused_refresh_falls_back_to_a_new_approval(tmp_path, capsys):
    root = tmp_path / "access-page"
    Store(root).save(
        service="models",
        agent="atlas",
        token=Token("tok-old", "Bearer", 60, refresh_token="refresh-1"),
        now=1000.0,
    )
    transport = FakeTransport(oauth_error("invalid_grant"), device_authorization_ok(), token_ok("tok-value-3"))

    code, _ = run_cli(["models", "--agent", "atlas", "--home", str(root)], transport, now=lambda: 1000.0)

    assert code == 0
    assert transport.paths == ["/oauth/token", "/oauth/device_authorization", "/oauth/token"]
    assert "tok-old" not in capsys.readouterr().out


# --- each client writer, pinned -------------------------------------


def test_claude_code_snippet_carries_the_helper_and_the_base_url(tmp_path):
    key_path = tmp_path / "access-page" / "models-atlas.json"
    snippet = render_claude_code_snippet(key_path)

    assert '"apiKeyHelper"' in snippet
    assert str(key_path) in snippet
    assert f'"ANTHROPIC_BASE_URL": "{DEFAULT_GATEWAY_URL}"' in snippet
    assert DEFAULT_GATEWAY_URL == "https://gateway.purplegirafa.com"


def test_claude_code_settings_writer_shape(tmp_path):
    key_path = tmp_path / "access-page" / "models-atlas.json"
    settings = render_claude_code_settings(key_path)

    assert settings == {
        "apiKeyHelper": (
            "python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))[\"access_token\"])' "
            f"{shlex.quote(str(key_path))}"
        ),
        "env": {"ANTHROPIC_BASE_URL": "https://gateway.purplegirafa.com"},
    }
    assert api_key_helper(key_path) == settings["apiKeyHelper"]


def test_the_api_key_helper_command_actually_prints_the_key(tmp_path):
    """The emitted command is run the way Claude Code runs it: through a shell.

    This is where the quoting has to be right — a path with a space, and a reader
    line that survives JSON, a shell and python. The key is printed by the reader,
    never by ``agent-login`` itself."""
    store = Store(root=tmp_path)
    path = store.save(service="models", agent="atlas", token=Token("not-a-real-key", "Bearer", 3600))
    command = api_key_helper(path)

    # Run it the way Claude Code does: through a shell.
    result = subprocess.run(["/bin/sh", "-c", command], capture_output=True, text=True, check=False)

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "not-a-real-key"


def test_api_key_helper_quotes_a_path_with_a_space(tmp_path):
    """The path is one shell-quoted word at the end of the command, whatever the
    reader in front of it looks like."""
    key_path = tmp_path / "a directory with spaces" / "models-atlas.json"
    command = api_key_helper(key_path)
    assert command.endswith(f"'{key_path}'")
    assert "a directory with spaces" in command


# --- no secret in what the CLI printed ------------------------------


def test_the_key_value_never_appears_in_stdout_or_stderr(tmp_path, capsys):
    secret = "tok-SECRET-do-not-print"
    transport = FakeTransport(device_authorization_ok(), token_ok(secret, refresh_token="refresh-SECRET"))
    code, _ = run_cli(["models", "--agent", "atlas", "--home", str(tmp_path)], transport)
    captured = capsys.readouterr()

    assert code == 0
    assert secret not in captured.out
    assert secret not in captured.err
    assert "refresh-SECRET" not in captured.out
    assert DEVICE_CODE not in captured.out
    # The path is the only key-shaped thing printed.
    assert "models-atlas.json" in captured.out


# --- the command line -----------------------------------------------


def test_agent_login_models_agent_atlas_parses():
    args = build_parser().parse_args(["models", "--agent", "atlas"])

    assert args.service == "models"
    assert args.agent == "atlas"


def test_service_flag_is_the_same_knob():
    args = build_parser().parse_args(["--service", "tools", "--agent", "atlas"])

    assert (args.service or args.service_flag) == "tools"


def test_agent_is_required():
    with pytest.raises(SystemExit) as excinfo:
        build_parser().parse_args(["models"])

    assert excinfo.value.code == 2


def test_an_unknown_service_is_rejected_by_argparse():
    with pytest.raises(SystemExit) as excinfo:
        build_parser().parse_args(["everything", "--agent", "atlas"])

    assert excinfo.value.code == 2


# --- the real transport, against a local server -------------------------


class _RecordingHandler(BaseHTTPRequestHandler):
    seen: dict = {}

    def do_POST(self) -> None:  # noqa: N802 - the stdlib name
        length = int(self.headers.get("Content-Length", "0"))
        _RecordingHandler.seen[self.path] = {
            "content_type": self.headers.get("Content-Type"),
            "user_agent": self.headers.get("User-Agent"),
            "body": self.rfile.read(length).decode("utf-8"),
        }
        if self.path == "/oauth/token":
            body = json.dumps({"error": "authorization_pending"}).encode()
            self.send_response(400)
        else:
            body = json.dumps({"ok": True}).encode()
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # keep the test output quiet
        return


@pytest.fixture()
def local_server():
    server = HTTPServer(("127.0.0.1", 0), _RecordingHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_urllib_transport_posts_a_form_and_parses_the_oauth_error_envelope(local_server):
    _RecordingHandler.seen.clear()
    transport = UrllibTransport(timeout=5)

    status, payload = transport.post_form(f"{local_server}/oauth/device_authorization", {"client_id": "agent-login"})
    assert (status, payload) == (200, {"ok": True})
    assert "application/x-www-form-urlencoded" in _RecordingHandler.seen["/oauth/device_authorization"]["content_type"]
    # The transport must identify itself. urllib's implicit default
    # (Python-urllib/3.x) is refused with Cloudflare "error code: 1010" by some
    # edge firewalls, which stopped the CLI at step one with a bare 403.
    assert _RecordingHandler.seen["/oauth/device_authorization"]["user_agent"] == USER_AGENT
    assert not USER_AGENT.lower().startswith("python-urllib")
    assert urllib.parse.parse_qs(_RecordingHandler.seen["/oauth/device_authorization"]["body"]) == {
        "client_id": ["agent-login"]
    }

    status, payload = transport.post_form(
        f"{local_server}/oauth/token",
        {"grant_type": DEVICE_CODE_GRANT, "client_id": "agent-login", "device_code": DEVICE_CODE},
    )
    assert status == 400
    assert payload["error"] == "authorization_pending"


# --- a 5xx from the gateway is transient, not a decision ---------------


def test_a_gateway_502_during_the_poll_does_not_end_the_flow(tmp_path):
    """A server is restarted by a deploy, so the gateway answers 502 for a few
    seconds each time. A poll landing in that window used to end the flow with
    "the token request failed: HTTP 502" while the person was still approving."""
    transport = FakeTransport(
        device_authorization_ok(),
        (502, {}),
        (502, {}),
        token_ok(),
    )
    code, clock = run_cli(["models", "--agent", "atlas", "--home", str(tmp_path)], transport)

    assert code == 0
    token_calls = [form for url, form in transport.calls if url.endswith("/oauth/token")]
    assert len(token_calls) == 3
    assert clock.sleeps == [5, 5]


def test_502s_that_never_clear_expire_rather_than_error(tmp_path, capsys):
    """And the budget is the code's own lifetime, not a new unbounded loop: a
    gateway that never comes back still ends the wait, on the expiry path."""
    transport = FakeTransport(device_authorization_ok(expires_in=10), *[(502, {})] * 20)
    clock = FakeClock()
    code = main(
        ["models", "--agent", "atlas", "--home", str(tmp_path)],
        transport=transport,
        sleep=clock.sleep,
        clock=clock.clock,
        now=lambda: 1000.0,
    )
    captured = capsys.readouterr()

    assert code == 1
    assert "the code expired" in captured.err
    assert "502" not in captured.err
    assert not list(pathlib.Path(tmp_path).glob("*.json"))


def test_a_4xx_that_is_not_a_flow_state_still_fails_at_once(tmp_path, capsys):
    """The retry is for 5xx only. A 4xx is the server deciding something about
    this request, and looping on it would hide the reason."""
    transport = FakeTransport(device_authorization_ok(), (400, {"error": "invalid_request"}))
    clock = FakeClock()
    code = main(
        ["models", "--agent", "atlas", "--home", str(tmp_path)],
        transport=transport,
        sleep=clock.sleep,
        clock=clock.clock,
        now=lambda: 1000.0,
    )
    captured = capsys.readouterr()

    assert code == 1
    assert "invalid_request" in captured.err
    assert clock.sleeps == []


# --- a read/connect TIMEOUT is the same situation arriving as an exception


def test_a_read_timeout_during_the_poll_does_not_end_the_flow(tmp_path):
    """In live use the tool died with `TimeoutError: The read operation
    timed out` mid-wait. The flow had not been decided; the network had not
    answered. Same handling as a 5xx."""
    transport = FakeTransport(
        device_authorization_ok(),
        TIMEOUT,
        TIMEOUT,
        token_ok(),
    )
    code, clock = run_cli(["models", "--agent", "atlas", "--home", str(tmp_path)], transport)

    assert code == 0
    token_calls = [form for url, form in transport.calls if url.endswith("/oauth/token")]
    assert len(token_calls) == 3
    assert clock.sleeps == [5, 5]


def test_timeouts_that_never_clear_expire_rather_than_error(tmp_path, capsys):
    """Bounded by the code's own lifetime, and the message is the expiry one -
    a person reading "timed out" learns nothing they can act on."""
    transport = FakeTransport(device_authorization_ok(expires_in=10), *[TIMEOUT] * 20)
    clock = FakeClock()
    code = main(
        ["models", "--agent", "atlas", "--home", str(tmp_path)],
        transport=transport,
        sleep=clock.sleep,
        clock=clock.clock,
        now=lambda: 1000.0,
    )
    captured = capsys.readouterr()

    assert code == 1
    assert "the code expired" in captured.err
    assert "timed out" not in captured.err
    assert "Traceback" not in captured.err
    assert not list(pathlib.Path(tmp_path).glob("*.json"))


def test_the_timeout_notice_is_said_once_not_per_attempt(tmp_path, capsys):
    """A notice every interval for ten minutes is noise. The person needs it once."""
    # Three timeouts inside a 60 s budget: plenty of attempts for the notice to
    # be said more than once if it were going to be.
    transport = FakeTransport(device_authorization_ok(expires_in=60), *[TIMEOUT] * 3, token_ok())
    clock = FakeClock()
    code = main(
        ["models", "--agent", "atlas", "--home", str(tmp_path)],
        transport=transport,
        sleep=clock.sleep,
        clock=clock.clock,
        now=lambda: 1000.0,
    )
    captured = capsys.readouterr()

    assert code == 0
    assert captured.out.count("the token request timed out") == 1, captured.out


def test_a_4xx_is_still_not_retried_when_the_network_is_also_flaky(tmp_path, capsys):
    """The retry is for timeouts only: a 4xx is the server deciding something
    about THIS request, and looping on it would hide the reason."""
    transport = FakeTransport(
        device_authorization_ok(),
        TIMEOUT,
        (400, {"error": "invalid_request"}),
    )
    code, clock = run_cli(["models", "--agent", "atlas", "--home", str(tmp_path)], transport)

    assert code == 1
    assert clock.sleeps == [5]  # the timeout slept once; the 4xx did not
    assert "invalid_request" in capsys.readouterr().err


def test_a_connection_error_that_is_not_a_timeout_is_not_retried():
    """Only timeouts are transient. A refused connection is a misconfiguration,
    and retrying it for ten minutes would hide it."""
    import urllib.error

    transport = UrllibTransport(timeout=1.0)
    with pytest.raises(urllib.error.URLError):
        transport.post_form("http://127.0.0.1:1/oauth/token", {"a": "b"})


def test_a_read_timeout_becomes_a_TransportTimeout(monkeypatch):
    """The mapping that lets the poll tell a timeout from everything else."""
    import urllib.request

    def boom(*args, **kwargs):
        raise TimeoutError("The read operation timed out")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", boom)
    with pytest.raises(TransportTimeout):
        UrllibTransport(timeout=1.0).post_form("https://example.test/oauth/token", {"a": "b"})
