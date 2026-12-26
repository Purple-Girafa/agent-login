"""Refresh-only exit codes, the CLI wiring and ensure_fresh.

Shares the fakes of test_helper_bridge.py.
"""

from __future__ import annotations

import json
import time

import pytest
from conftest import bind
from test_helper_bridge import (
    ACCESS2_CANARY,
    ACCESS_CANARY,
    AGENT,
    REFRESH_CANARY,
    SIGNIN_TOOLS,
    PageTransport,
    refresh_ok,
    write_record,
)

from agent_login.cli import main
from agent_login.device_flow import Token
from agent_login.refresh import FRESH, REFRESHED, REFUSED, ensure_fresh
from agent_login.store import Store

# --- (i) the refresh-only mode: exit codes, never a prompt ----------------


def run_refresh(argv, transport, *, now=lambda: 1000.0):
    return main([*argv, "--refresh-only"], transport=transport, now=now)


def test_refresh_only_exits_0_when_the_key_is_fresh(tmp_path, capsys):
    root = tmp_path / "keys"
    Store(root).save(service="tools", agent=AGENT, token=Token(ACCESS_CANARY, "Bearer", 3600), now=1000.0)
    transport = PageTransport()
    code = run_refresh(["tools", "--agent", AGENT, "--home", str(root)], transport)
    assert code == 0
    assert transport.calls == []
    assert "sign-in needed" not in capsys.readouterr().err


def test_refresh_only_exits_0_after_refreshing(tmp_path, capsys):
    root = tmp_path / "keys"
    Store(root).save(
        service="tools",
        agent=AGENT,
        token=Token(ACCESS_CANARY, "Bearer", 60, refresh_token=REFRESH_CANARY),
        now=1000.0,
    )
    transport = PageTransport(refresh_ok())
    code = run_refresh(["tools", "--agent", AGENT, "--home", str(root)], transport)
    assert code == 0
    assert transport.paths == ["/oauth/token"]
    record = json.loads((root / f"tools-{AGENT}.json").read_text())
    assert record["access_token"] == ACCESS2_CANARY
    captured = capsys.readouterr()
    assert ACCESS_CANARY not in captured.out + captured.err
    assert ACCESS2_CANARY not in captured.out + captured.err
    assert REFRESH_CANARY not in captured.out + captured.err


def test_refresh_only_exits_nonzero_when_signin_is_needed(tmp_path, capsys):
    transport = PageTransport()
    code = run_refresh(["tools", "--agent", AGENT, "--home", str(tmp_path)], transport)
    assert code != 0
    captured = capsys.readouterr()
    assert SIGNIN_TOOLS in captured.err
    assert transport.calls == []  # no device flow, no prompt
    assert "verification" not in captured.out.lower()
    assert "enter this code" not in captured.out


def test_refresh_only_exits_nonzero_when_the_refresh_is_refused(tmp_path, capsys):
    root = tmp_path / "keys"
    Store(root).save(
        service="tools",
        agent=AGENT,
        token=Token(ACCESS_CANARY, "Bearer", 60, refresh_token=REFRESH_CANARY),
        now=1000.0,
    )
    transport = PageTransport((400, {"error": "invalid_grant", "error_description": "the family is gone"}))
    code = run_refresh(["tools", "--agent", AGENT, "--home", str(root)], transport)
    assert code != 0
    captured = capsys.readouterr()
    assert SIGNIN_TOOLS in captured.err
    assert ACCESS_CANARY not in captured.out + captured.err
    assert REFRESH_CANARY not in captured.out + captured.err


# --- (j) the CLI wiring ----------------------------------------------------


def test_mcp_bridge_without_a_service_is_a_usage_error(tmp_path):
    with pytest.raises(SystemExit) as excinfo:
        main(["mcp-bridge", "--agent", AGENT, "--home", str(tmp_path)])
    assert excinfo.value.code == 2


@pytest.mark.parametrize("url", ["http://evil.test/mcp", "https://evil.test/mcp"])
def test_mcp_bridge_refuses_a_bad_override_at_the_cli(tmp_path, capsys, url):
    code = main(
        ["mcp-bridge", "tools", "--agent", AGENT, "--home", str(tmp_path), "--mcp-url", url],
        transport=PageTransport(),
    )
    assert code == 1
    assert "https" in capsys.readouterr().err


def test_refresh_only_and_mcp_bridge_do_not_mix(tmp_path):
    with pytest.raises(SystemExit) as excinfo:
        main(["mcp-bridge", "tools", "--agent", AGENT, "--refresh-only", "--home", str(tmp_path)])
    assert excinfo.value.code == 2


# --- (k) ensure_fresh itself: the states the two callers branch on ---------


def test_ensure_fresh_re_reads_after_the_lock_and_skips_a_done_refresh(tmp_path):
    root = tmp_path / "keys"
    write_record(root, stale=True)
    bind(root)
    result = ensure_fresh(
        store=Store(root),
        service="tools",
        agent=AGENT,
        transport=PageTransport(refresh_ok()),
        base_url="https://page.test",
        client_id="agent-login",
        now=time.time,
    )
    assert result.state == REFRESHED
    assert result.record["access_token"] == ACCESS2_CANARY
    # A second call on the fresh record does nothing, without the transport.
    again = ensure_fresh(
        store=Store(root),
        service="tools",
        agent=AGENT,
        transport=PageTransport(),
        base_url="https://page.test",
        client_id="agent-login",
        now=time.time,
    )
    assert again.state == FRESH


def test_ensure_fresh_reports_refused_and_no_record(tmp_path):
    root = tmp_path / "keys"
    missing = ensure_fresh(
        store=Store(root),
        service="tools",
        agent=AGENT,
        transport=PageTransport(),
        base_url="https://page.test",
        client_id="agent-login",
        now=time.time,
    )
    assert missing.state == "no-record"
    write_record(root, stale=True)
    bind(root)
    refused = ensure_fresh(
        store=Store(root),
        service="tools",
        agent=AGENT,
        transport=PageTransport((400, {"error": "invalid_grant"})),
        base_url="https://page.test",
        client_id="agent-login",
        now=time.time,
    )
    assert refused.state == REFUSED
    assert "invalid_grant" in (refused.reason or "")
