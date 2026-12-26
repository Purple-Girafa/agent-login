"""Defaults, self-hosted overrides, and which hosts may be handed a token.

The rule under test: a token or refresh token goes only to a built-in host for
that role, or to a host the user listed by exact name in
``AGENT_LOGIN_ALLOWED_HOSTS``, and always over https.
"""

from __future__ import annotations

import io
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from conftest import bind

from agent_login import endpoints
from agent_login.cli import BaseUrlError, main, resolve_refresh_url
from agent_login.device_flow import Token, UrllibTransport
from agent_login.mcp_bridge import BridgeError, resolve_mcp_url
from agent_login.store import Store

ALLOW = "AGENT_LOGIN_ALLOWED_HOSTS"
OVERRIDES = ("AGENT_LOGIN_TOOLS_URL", "AGENT_LOGIN_KNOWLEDGE_URL", "AGENT_LOGIN_GATEWAY_URL", "ACCESS_PAGE_URL")


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in (ALLOW, "ACCESS_PAGE_HELPER_TEST_ALLOW_LOOPBACK", *OVERRIDES):
        monkeypatch.delenv(name, raising=False)


class NoNetwork:
    """Fails the test if any request is made."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def post_form(self, url, form):
        self.calls.append(url)
        raise AssertionError(f"a request went out to {url}")


class Page:
    """One scripted answer per request."""

    def __init__(self, *answers) -> None:
        self.answers = list(answers)
        self.calls: list[str] = []

    def post_form(self, url, form):
        self.calls.append(url)
        return self.answers.pop(0)


def stale_record(root, service="models"):
    Store(root).save(
        service=service, agent="atlas", token=Token("tok-old", "Bearer", 60, refresh_token="refresh-1"), now=1000.0
    )


def refreshed():
    return 200, {"access_token": "tok-new", "token_type": "Bearer", "expires_in": 3600}


# --- defaults --------------------------------------------------------------


def test_the_default_endpoints():
    assert endpoints.DEFAULT_SIGNIN_URL == "https://login.purplegirafa.com"
    assert resolve_mcp_url("tools") == "https://tools.mcp.purplegirafa.com/mcp"
    assert resolve_mcp_url("knowledge") == "https://kb.mcp.purplegirafa.com/mcp"
    assert endpoints.DEFAULT_GATEWAY_URL == "https://gateway.purplegirafa.com"


def test_the_models_snippet_uses_the_default_gateway(tmp_path, capsys):
    Store(tmp_path).save(service="models", agent="atlas", token=Token("t", "Bearer", 10**9))
    assert main(["models", "--agent", "atlas", "--home", str(tmp_path)], transport=NoNetwork()) == 0
    assert '"ANTHROPIC_BASE_URL": "https://gateway.purplegirafa.com"' in capsys.readouterr().out


# --- the allow-list ---------------------------------------------------------


def test_a_listed_host_is_allowed_for_its_role(monkeypatch):
    monkeypatch.setenv(ALLOW, "signin=login.example.test, mcp=mcp.example.test")
    assert resolve_refresh_url("https://login.example.test", unattended=True) == "https://login.example.test"
    assert resolve_mcp_url("tools", "https://mcp.example.test/mcp") == "https://mcp.example.test/mcp"


def test_listing_is_case_insensitive_and_ignores_a_trailing_dot(monkeypatch):
    monkeypatch.setenv(ALLOW, "SignIn=Login.Example.Test.")
    assert resolve_refresh_url("https://LOGIN.example.test:8443", unattended=True)


@pytest.mark.parametrize(
    "url",
    [
        "https://sub.login.example.test",
        "https://example.test",
        "https://login.example.test.evil.test",
        "https://evillogin.example.test",
    ],
)
def test_no_suffix_or_parent_match(monkeypatch, url):
    monkeypatch.setenv(ALLOW, "signin=login.example.test")
    with pytest.raises(BaseUrlError):
        resolve_refresh_url(url, unattended=True)


@pytest.mark.parametrize(
    "url",
    [
        "http://login.example.test",
        "ftp://login.example.test",
        "https://user@example.com",
        "https://login.example.test\\@evil.test",
        "https://evil.test\\@login.example.test",
        "https://login.example.test%2eevil.test",
        "https://login.exa\tmple.test",
        "https://login.example.test:x",
        "//login.example.test",
    ],
)
def test_a_listed_host_still_needs_a_plain_https_url(monkeypatch, url):
    monkeypatch.setenv(ALLOW, "signin=login.example.test,signin=example.com,mcp=login.example.test,mcp=example.com")
    for unattended in (True, False):
        with pytest.raises(BaseUrlError):
            resolve_refresh_url(url, unattended=unattended)
    with pytest.raises(BridgeError):
        resolve_mcp_url("tools", url)


@pytest.mark.parametrize(
    "entry",
    [
        "*",
        "*.example.test",
        ".example.test",
        "https://login.example.test",
        "login.example.test:443",
        "login.example.test/path",
        "user@example.com",
        "exa mple..test",
    ],
)
def test_an_entry_that_is_not_an_exact_host_name_refuses_the_run(tmp_path, capsys, monkeypatch, entry):
    """Fail closed, even for a run that would only use the built-in hosts, and never echo the value."""
    monkeypatch.setenv(ALLOW, f"signin=ok.example.test,signin={entry}")
    stale_record(tmp_path)
    page = NoNetwork()
    code = main(["models", "--agent", "atlas", "--home", str(tmp_path), "--refresh-only"], transport=page)
    err = capsys.readouterr().err
    assert code == 1
    assert page.calls == []
    assert ALLOW in err
    assert entry not in err


def test_built_in_hosts_are_scoped_to_their_role():
    """The refresh token never goes to a service host, and a service token never to the sign-in host."""
    for url in ("https://tools.mcp.purplegirafa.com", "https://gateway.purplegirafa.com"):
        with pytest.raises(BaseUrlError):
            resolve_refresh_url(url, unattended=True)
    with pytest.raises(BridgeError):
        resolve_mcp_url("tools", "https://login.purplegirafa.com/mcp")


# --- where the refresh token goes -------------------------------------------


@pytest.mark.parametrize("flags", [[], ["--refresh-only"]])
def test_an_unlisted_sign_in_host_is_refused_before_any_request(tmp_path, capsys, flags):
    stale_record(tmp_path)
    page = NoNetwork()
    argv = ["models", "--agent", "atlas", "--home", str(tmp_path), "--base-url", "https://login.example.test"]
    assert main(argv + flags, transport=page) == 1
    assert page.calls == []
    err = capsys.readouterr().err
    assert ALLOW in err
    assert "login.example.test" not in err


def test_an_env_override_of_the_sign_in_url_needs_listing(tmp_path, monkeypatch):
    stale_record(tmp_path)
    monkeypatch.setenv("ACCESS_PAGE_URL", "https://login.example.test")
    argv = ["models", "--agent", "atlas", "--home", str(tmp_path), "--refresh-only"]
    assert main(argv, transport=NoNetwork(), now=lambda: 1000.0) == 1

    monkeypatch.setenv(ALLOW, "signin=login.example.test")
    bind(tmp_path, "https://login.example.test", service="models")
    page = Page(refreshed())
    assert main(argv, transport=page, now=lambda: 1000.0) == 0
    assert page.calls == ["https://login.example.test/oauth/token"]


# --- MCP overrides ------------------------------------------------------------


@pytest.mark.parametrize(
    "service,name", [("tools", "AGENT_LOGIN_TOOLS_URL"), ("knowledge", "AGENT_LOGIN_KNOWLEDGE_URL")]
)
def test_the_mcp_env_override_needs_listing(monkeypatch, service, name):
    monkeypatch.setenv(name, "https://mcp.example.test/mcp")
    with pytest.raises(BridgeError):
        resolve_mcp_url(service)
    monkeypatch.setenv(ALLOW, "mcp=mcp.example.test")
    assert resolve_mcp_url(service) == "https://mcp.example.test/mcp"


def test_the_mcp_flag_beats_the_env(monkeypatch):
    monkeypatch.setenv("AGENT_LOGIN_TOOLS_URL", "https://env.example.test/mcp")
    assert resolve_mcp_url("tools", "https://kb.mcp.purplegirafa.com/mcp") == "https://kb.mcp.purplegirafa.com/mcp"


def test_an_unlisted_mcp_url_stops_the_bridge_before_it_reads_stdin(tmp_path, capsys, monkeypatch):
    stdin = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n")
    monkeypatch.setattr("sys.stdin", stdin)
    argv = ["mcp-bridge", "tools", "--agent", "atlas", "--home", str(tmp_path)]
    assert main([*argv, "--mcp-url", "https://mcp.example.test/mcp"], transport=NoNetwork()) == 1
    assert stdin.tell() == 0
    assert capsys.readouterr().out == ""


# --- the gateway ----------------------------------------------------------------


@pytest.mark.parametrize("how", ["flag", "env"])
def test_an_unlisted_gateway_is_refused_before_any_request(tmp_path, capsys, monkeypatch, how):
    argv = ["models", "--agent", "atlas", "--home", str(tmp_path)]
    if how == "flag":
        argv += ["--gateway-url", "https://gw.example.test"]
    else:
        monkeypatch.setenv("AGENT_LOGIN_GATEWAY_URL", "https://gw.example.test")
    page = NoNetwork()
    assert main(argv, transport=page) == 1
    assert page.calls == []
    captured = capsys.readouterr()
    assert "gw.example.test" not in captured.out + captured.err


def test_a_listed_gateway_is_written_into_the_snippet(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(ALLOW, "gateway=gw.example.test")
    Store(tmp_path).save(service="models", agent="atlas", token=Token("t", "Bearer", 10**9))
    bind(tmp_path, endpoints.DEFAULT_SIGNIN_URL, "https://gw.example.test", service="models")
    argv = ["models", "--agent", "atlas", "--home", str(tmp_path), "--gateway-url", "https://gw.example.test"]
    assert main(argv, transport=NoNetwork()) == 0
    assert '"ANTHROPIC_BASE_URL": "https://gw.example.test"' in capsys.readouterr().out


def test_gateway_url_is_only_for_models(tmp_path):
    with pytest.raises(SystemExit) as excinfo:
        main(["tools", "--agent", "atlas", "--gateway-url", "https://gateway.purplegirafa.com"])
    assert excinfo.value.code == 2


# --- what is printed after sign-in ------------------------------------------


@pytest.mark.parametrize("service", ["tools", "knowledge"])
def test_an_mcp_service_prints_how_to_connect_not_a_model_key_setting(tmp_path, capsys, service):
    Store(tmp_path).save(service=service, agent="atlas", token=Token("t", "Bearer", 10**9))
    assert main([service, "--agent", "atlas", "--home", str(tmp_path)], transport=NoNetwork()) == 0
    out = capsys.readouterr().out
    assert f"-- agent-login mcp-bridge {service} --agent atlas" in out
    assert "apiKeyHelper" not in out


# --- the sign-in transport never follows a redirect ---------------------------


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_the_sign_in_transport_does_not_follow_a_redirect(status):
    seen: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            seen.append(self.path)
            self.send_response(status)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):  # noqa: N802
            seen.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/oauth/token"
        answer = UrllibTransport(timeout=5).post_form(url, {"refresh_token": "refresh-1"})
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
    assert answer[0] == status
    assert seen == ["/oauth/token"]
