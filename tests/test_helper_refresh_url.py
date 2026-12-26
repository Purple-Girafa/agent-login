"""Pin where the refresh token may go.

Every mode may only send the refresh token over https to the built-in sign-in
host or a listed one (test_endpoints.py), with no userinfo. Plain-http loopback
is the test-only exception for interactive mode. Every refusal must happen
BEFORE any request: the recording transport stays untouched. No live calls.
"""

from __future__ import annotations

import time

import pytest
from conftest import OWN_TOOLS, bind

from agent_login.cli import main
from agent_login.device_flow import Token
from agent_login.store import Store

AGENT = "atlas"
ACCESS_CANARY = "canary-access-VALUE-do-not-log"
REFRESH_CANARY = "canary-refresh-VALUE-do-not-log"
NEW_CANARY = "canary-new-access-VALUE-do-not-log"
PINNED = "https://login.purplegirafa.com"
LOOPBACK_ENV = "ACCESS_PAGE_HELPER_TEST_ALLOW_LOOPBACK"


class FakePageTransport:
    """A recording fake page: every POST is recorded, every refresh succeeds."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def post_form(self, url, form):
        self.calls.append((url, dict(form)))
        return 200, {
            "access_token": NEW_CANARY,
            "token_type": "Bearer",
            "expires_in": 900,
            "refresh_token": "***",
            "scope": "tools",
        }


def write_record(root, *, stale: bool) -> None:
    expires_in = 60 if stale else 3600
    refresh = REFRESH_CANARY if stale else None
    Store(root).save(
        service="tools",
        agent=AGENT,
        token=Token(ACCESS_CANARY, "Bearer", expires_in, refresh_token=refresh, scope="tools"),
        now=time.time(),
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.test",
        "https://evil.test",
        "http://127.0.0.1:8080",
        "https://login.purplegirafa.com.evil.test",
        "https://***@login.purplegirafa.com",
    ],
)
def test_refresh_only_refuses_an_unpinned_base_url_before_any_request(tmp_path, capsys, url):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    transport = FakePageTransport()
    code = main(
        ["tools", "--agent", AGENT, "--refresh-only", "--home", str(root), "--base-url", url],
        transport=transport,
    )
    assert code == 1
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert url not in err, "the refused url must never be echoed"
    assert transport.calls == [], "the pin must refuse before any request"


@pytest.mark.parametrize("url", ["http://evil.test", "https://evil.test", "http://127.0.0.1:8080"])
def test_bridge_refuses_an_unpinned_base_url_before_any_request(tmp_path, capsys, url):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    transport = FakePageTransport()
    code = main(
        ["mcp-bridge", "tools", "--agent", AGENT, "--home", str(root), "--base-url", url],
        transport=transport,
    )
    assert code == 1
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert transport.calls == [], "the pin must refuse before any request"


def test_refresh_only_accepts_the_pinned_host(tmp_path, capsys):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    transport = FakePageTransport()
    code = main(
        ["tools", "--agent", AGENT, "--refresh-only", "--home", str(root), "--base-url", PINNED],
        transport=transport,
    )
    assert code == 0
    assert len(transport.calls) == 1, "the pinned host may be refreshed"


def test_refresh_only_defaults_to_the_pinned_host(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=False)
    transport = FakePageTransport()
    code = main(["tools", "--agent", AGENT, "--refresh-only", "--home", str(root)], transport=transport)
    assert code == 0
    assert transport.calls == []


@pytest.mark.parametrize("url", ["http://evil.test", "http://127.0.0.1:8080", "ftp://login.purplegirafa.com"])
def test_interactive_refuses_a_non_https_base_url(tmp_path, capsys, url):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    transport = FakePageTransport()
    code = main(["models", "--agent", AGENT, "--home", str(root), "--base-url", url], transport=transport)
    assert code == 1
    assert "Traceback" not in capsys.readouterr().err
    assert transport.calls == [], "interactive mode must still be https"


def test_interactive_allows_an_https_override_only_to_a_listed_host(tmp_path, monkeypatch):
    # The stored refresh token goes to this host, so a person at the terminal
    # is not enough: the host has to be listed.
    root = tmp_path / "keys"
    write_record(root, stale=True)
    transport = FakePageTransport()
    argv = ["tools", "--agent", AGENT, "--home", str(root), "--base-url", "https://other.test"]
    monkeypatch.delenv("AGENT_LOGIN_ALLOWED_HOSTS", raising=False)
    assert main(argv, transport=transport) == 1
    assert transport.calls == []
    monkeypatch.setenv("AGENT_LOGIN_ALLOWED_HOSTS", "signin=other.test,mcp=mcp.test")
    monkeypatch.setenv("AGENT_LOGIN_TOOLS_URL", OWN_TOOLS["AGENT_LOGIN_TOOLS_URL"])
    bind(root, "https://other.test", OWN_TOOLS["AGENT_LOGIN_TOOLS_URL"])
    code = main(argv, transport=transport)
    assert code == 0
    assert len(transport.calls) == 1


def test_interactive_refuses_http_loopback_without_the_test_switch(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv(LOOPBACK_ENV, raising=False)
    root = tmp_path / "keys"
    write_record(root, stale=False)
    code = main(
        ["tools", "--agent", AGENT, "--home", str(root), "--base-url", "http://127.0.0.1:9"],
        transport=FakePageTransport(),
    )
    assert code == 1
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert LOOPBACK_ENV in err, "the refusal must name the test-only switch"


def test_interactive_allows_loopback_with_the_test_switch(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv(LOOPBACK_ENV, "1")
    for name, value in OWN_TOOLS.items():
        monkeypatch.setenv(name, value)
    root = tmp_path / "keys"
    write_record(root, stale=False)
    bind(root, "http://127.0.0.1:9", OWN_TOOLS["AGENT_LOGIN_TOOLS_URL"])
    transport = FakePageTransport()
    code = main(
        ["tools", "--agent", AGENT, "--home", str(root), "--base-url", "http://127.0.0.1:9"],
        transport=transport,
    )
    assert code == 0
    assert transport.calls == []


def test_unattended_refuses_loopback_even_with_the_test_switch(tmp_path, capsys, monkeypatch):
    # The unattended pin is strict: the test-only loopback switch never unlocks
    # it. Only interactive mode may talk to loopback, and only with the switch.
    monkeypatch.setenv(LOOPBACK_ENV, "1")
    root = tmp_path / "keys"
    write_record(root, stale=True)
    transport = FakePageTransport()
    code = main(
        ["tools", "--agent", AGENT, "--refresh-only", "--home", str(root), "--base-url", "http://127.0.0.1:9"],
        transport=transport,
    )
    assert code == 1
    assert transport.calls == []


def test_an_invalid_base_url_is_a_clean_error(tmp_path, capsys):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    code = main(
        ["tools", "--agent", AGENT, "--refresh-only", "--home", str(root), "--base-url", "http://["],
        transport=FakePageTransport(),
    )
    assert code == 1
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert "valid url" in err
