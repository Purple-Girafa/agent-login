"""A key is bound to the server that issued it and the service it is for.

A later process that lost the self-hosted settings must refuse, not send the
refresh token or the key to the built-in hosts.
"""

from __future__ import annotations

import io
import json
import pathlib

import pytest

from agent_login import mcp_bridge
from agent_login.cli import main
from agent_login.device_flow import Token
from agent_login.store import Store

ALLOW = "AGENT_LOGIN_ALLOWED_HOSTS"
HOSTS = "signin=login.example.test,mcp=mcp.example.test,gateway=gw.example.test"
ISSUER = "https://login.example.test"
TOOLS = "https://mcp.example.test/mcp"
SETTINGS = (
    ALLOW,
    "ACCESS_PAGE_URL",
    "ACCESS_PAGE_CLIENT_ID",
    "ACCESS_PAGE_HELPER_HOME",
    "AGENT_LOGIN_TOOLS_URL",
    "AGENT_LOGIN_KNOWLEDGE_URL",
    "AGENT_LOGIN_GATEWAY_URL",
)
NOW = 1000.0


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in SETTINGS:
        monkeypatch.delenv(name, raising=False)


def self_hosted(monkeypatch):
    monkeypatch.setenv(ALLOW, HOSTS)
    monkeypatch.setenv("ACCESS_PAGE_URL", ISSUER)
    monkeypatch.setenv("AGENT_LOGIN_TOOLS_URL", TOOLS)
    monkeypatch.setenv("AGENT_LOGIN_KNOWLEDGE_URL", "https://mcp.example.test/kb")
    monkeypatch.setenv("AGENT_LOGIN_GATEWAY_URL", "https://gw.example.test")


class Page:
    def __init__(self, *answers) -> None:
        self.answers = list(answers)
        self.calls: list[str] = []

    def post_form(self, url, form):
        self.calls.append(url)
        if not self.answers:
            raise AssertionError(f"a request went out to {url}")
        return self.answers.pop(0)


def approved():
    authorization = {
        "device_code": "d",
        "user_code": "ABCD-EFGH",
        "verification_uri": ISSUER,
        "expires_in": 600,
        "interval": 5,
    }
    token = {"access_token": "key", "token_type": "Bearer", "expires_in": 3600, "refresh_token": "r"}
    return Page((200, authorization), (200, token))


def cli(root, *argv, page=None, now=lambda: NOW):
    return main([*argv, "--agent", "atlas", "--home", str(root)], transport=page or Page(), now=now)


def save(root, service="tools", *, life=10**9, issuer=ISSUER, resource="https://mcp.example.test"):
    token = Token("key", "Bearer", life, refresh_token="refresh-1")
    Store(root).save(service=service, agent="atlas", token=token, now=NOW, issuer=issuer, resource=resource)


def bridge(root, monkeypatch, service="tools"):
    """Run the bridge for one request; return its answer and what reached the service."""
    sent: list[str] = []

    def post(self, *, token, payload, session_id, match_id=None):
        sent.append(self.url)
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}).encode()
        return mcp_bridge.UpstreamAnswer(200, {"Content-Type": "application/json"}, body)

    out = io.StringIO()
    monkeypatch.setattr(mcp_bridge.McpHttp, "post", post)
    monkeypatch.setattr("sys.stdin", io.StringIO('{"jsonrpc": "2.0", "id": 1, "method": "ping"}\n'))
    monkeypatch.setattr("sys.stdout", out)
    assert cli(root, "mcp-bridge", service) == 0
    return json.loads(out.getvalue()), sent


# --- what a sign-in records ----------------------------------------------------


@pytest.mark.parametrize(
    "service,resource",
    [
        ("tools", "https://mcp.example.test"),
        ("models", "https://gw.example.test"),
        ("messaging", None),
    ],
)
def test_sign_in_records_the_issuer_and_the_service_origin(tmp_path, monkeypatch, service, resource):
    self_hosted(monkeypatch)
    assert cli(tmp_path, service, page=approved()) == 0
    record = json.loads((tmp_path / f"{service}-atlas.json").read_text())
    assert (record["issuer"], record.get("resource")) == (ISSUER, resource)


def test_a_refresh_keeps_the_binding(tmp_path, monkeypatch):
    self_hosted(monkeypatch)
    save(tmp_path, life=60)
    page = Page((200, {"access_token": "new", "token_type": "Bearer", "expires_in": 3600}))
    assert cli(tmp_path, "tools", "--refresh-only", page=page) == 0
    record = json.loads((tmp_path / "tools-atlas.json").read_text())
    assert (record["issuer"], record["resource"]) == (ISSUER, "https://mcp.example.test")


# --- the settings are missing in a later process -------------------------------


@pytest.mark.parametrize("flags", [[], ["--refresh-only"]])
@pytest.mark.parametrize("life", [60, 10**9], ids=["stale", "fresh"])
def test_a_self_hosted_key_is_never_refreshed_at_the_built_in_server(tmp_path, capsys, flags, life):
    save(tmp_path, life=life)
    page = Page()
    assert cli(tmp_path, "tools", *flags, page=page) == 1
    assert page.calls == []
    assert "issued by a different sign-in server" in capsys.readouterr().err


@pytest.mark.parametrize("life", [60, 10**9], ids=["stale", "fresh"])
def test_the_bridge_with_no_settings_sends_nothing(tmp_path, monkeypatch, life):
    save(tmp_path, life=life)
    answer, sent = bridge(tmp_path, monkeypatch)
    assert sent == []
    assert "issued by a different sign-in server" in answer["error"]["message"]


def test_the_bridge_with_only_the_service_address_missing_sends_nothing(tmp_path, monkeypatch):
    self_hosted(monkeypatch)
    monkeypatch.delenv("AGENT_LOGIN_TOOLS_URL")
    save(tmp_path)
    answer, sent = bridge(tmp_path, monkeypatch)
    assert sent == []
    assert "different service address" in answer["error"]["message"]


def test_the_bridge_with_all_settings_sends_to_the_bound_service(tmp_path, monkeypatch):
    self_hosted(monkeypatch)
    save(tmp_path)
    answer, sent = bridge(tmp_path, monkeypatch)
    assert sent == [TOOLS]
    assert "result" in answer


def test_a_self_hosted_key_never_goes_to_a_built_in_service(tmp_path, monkeypatch):
    self_hosted(monkeypatch)
    monkeypatch.delenv("AGENT_LOGIN_TOOLS_URL")
    save(tmp_path, resource="https://tools.mcp.purplegirafa.com")
    answer, sent = bridge(tmp_path, monkeypatch)
    assert sent == []
    assert "error" in answer


def test_a_record_with_no_issuer_counts_as_built_in(tmp_path, capsys, monkeypatch):
    save(tmp_path, issuer=None, resource=None)
    answer, sent = bridge(tmp_path, monkeypatch)
    assert sent == ["https://tools.mcp.purplegirafa.com/mcp"]

    monkeypatch.undo()
    self_hosted(monkeypatch)
    page = Page()
    assert cli(tmp_path, "tools", "--refresh-only", page=page) == 1
    assert page.calls == []


def test_a_record_with_no_service_address_only_goes_to_the_built_in_one(tmp_path, monkeypatch):
    monkeypatch.setenv(ALLOW, HOSTS)
    monkeypatch.setenv("AGENT_LOGIN_TOOLS_URL", TOOLS)
    save(tmp_path, issuer=None, resource=None)
    answer, sent = bridge(tmp_path, monkeypatch)
    assert sent == []


# --- a self-hosted sign-in needs its own service address ------------------------


@pytest.mark.parametrize(
    "service,setting",
    [
        ("tools", "AGENT_LOGIN_TOOLS_URL"),
        ("knowledge", "AGENT_LOGIN_KNOWLEDGE_URL"),
        ("models", "AGENT_LOGIN_GATEWAY_URL"),
    ],
)
def test_a_self_hosted_sign_in_without_the_service_address_is_refused(tmp_path, capsys, monkeypatch, service, setting):
    self_hosted(monkeypatch)
    monkeypatch.delenv(setting)
    page = Page()
    assert cli(tmp_path, service, page=page) == 1
    assert page.calls == []
    assert setting in capsys.readouterr().err


# --- what is printed -------------------------------------------------------------


def test_the_connect_command_carries_every_setting_and_the_key_folder(tmp_path, capsys, monkeypatch):
    self_hosted(monkeypatch)
    monkeypatch.setenv("ACCESS_PAGE_CLIENT_ID", "my-client")
    root = tmp_path / "my keys"
    assert cli(root, "tools", page=approved()) == 0
    out = capsys.readouterr().out
    for pair in (
        f"--env ACCESS_PAGE_URL={ISSUER}",
        f"--env AGENT_LOGIN_TOOLS_URL={TOOLS}",
        "--env AGENT_LOGIN_ALLOWED_HOSTS=" + HOSTS,
        "--env ACCESS_PAGE_CLIENT_ID=my-client",
        "--transport stdio company-tools -- agent-login mcp-bridge tools --agent atlas",
        f"--home '{root}'",
    ):
        assert pair in out, pair


def test_the_defaults_print_no_settings(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("pathlib.Path.home", classmethod(lambda cls: tmp_path))
    Store().save(service="tools", agent="atlas", token=Token("key", "Bearer", 10**9))
    assert main(["tools", "--agent", "atlas"], transport=Page()) == 0
    out = capsys.readouterr().out
    assert "--env" not in out
    assert "--home" not in out


def test_the_models_output_says_how_to_renew_with_the_same_settings(tmp_path, capsys, monkeypatch):
    self_hosted(monkeypatch)
    assert cli(tmp_path, "models", page=approved()) == 0
    out = capsys.readouterr().out
    renew = next(line for line in out.splitlines() if "--refresh-only" in line)
    assert f"ACCESS_PAGE_URL={ISSUER}" in renew
    assert f"AGENT_LOGIN_ALLOWED_HOSTS={HOSTS}" in renew
    assert f"--home {tmp_path}" in renew


# --- the key folder is never the current directory -----------------------------


@pytest.mark.parametrize("how", ["env", "flag"])
def test_an_empty_home_is_unset(tmp_path, monkeypatch, how):
    monkeypatch.setattr("pathlib.Path.home", classmethod(lambda cls: tmp_path))
    if how == "env":
        monkeypatch.setenv("ACCESS_PAGE_HELPER_HOME", "")
        root = Store().root
    else:
        root = Store("").root
    assert root == tmp_path / ".config" / "access-page"


@pytest.mark.parametrize("how", ["env", "flag"])
def test_a_relative_home_is_made_absolute_and_tilde_expanded(tmp_path, monkeypatch, how):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path / "me"))
    for given, expected in (("keys", pathlib.Path.cwd() / "keys"), ("~/keys", tmp_path / "me" / "keys")):
        if how == "env":
            monkeypatch.setenv("ACCESS_PAGE_HELPER_HOME", given)
            assert Store().root == expected
        else:
            assert Store(given).root == expected


# --- the allow-list is per role --------------------------------------------------


@pytest.mark.parametrize(
    "setting,value",
    [
        ("ACCESS_PAGE_URL", "https://mcp.example.test"),
        ("ACCESS_PAGE_URL", "https://gw.example.test"),
        ("AGENT_LOGIN_GATEWAY_URL", "https://login.example.test"),
    ],
)
def test_a_host_listed_for_one_role_is_refused_for_another(tmp_path, monkeypatch, setting, value):
    self_hosted(monkeypatch)
    monkeypatch.setenv(setting, value)
    page = Page()
    assert cli(tmp_path, "models", page=page) == 1
    assert page.calls == []


@pytest.mark.parametrize("entry", ["login.example.test", "admin=login.example.test", "signin="])
def test_an_entry_without_a_known_role_refuses_the_run(tmp_path, capsys, monkeypatch, entry):
    monkeypatch.setenv(ALLOW, entry)
    assert cli(tmp_path, "models") == 1
    assert "signin=" in capsys.readouterr().err
