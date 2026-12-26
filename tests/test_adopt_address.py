"""Keys saved by an earlier version, which recorded no service address."""

import json

import pytest
from test_binding import ALLOW, ISSUER, bridge, cli, save

from agent_login.binding import BUILTIN_ISSUER

LISTED = "mcp=mcp.example.test"
TOOLS = "https://mcp.example.test/mcp"


@pytest.fixture
def fleet(monkeypatch):
    """The default sign-in server with a tools service listed by the user."""
    monkeypatch.setenv(ALLOW, LISTED)
    monkeypatch.setenv("AGENT_LOGIN_TOOLS_URL", TOOLS)


def record(root):
    return json.loads((root / "tools-atlas.json").read_text())


def test_adopting_records_the_address_and_the_bridge_then_works(tmp_path, monkeypatch, fleet, capsys):
    save(tmp_path, issuer=None, resource=None)
    answer, sent = bridge(tmp_path, monkeypatch)
    assert sent == [] and "--adopt-address" in json.dumps(answer)
    capsys.readouterr()
    monkeypatch.undo()
    monkeypatch.setenv(ALLOW, LISTED)
    monkeypatch.setenv("AGENT_LOGIN_TOOLS_URL", TOOLS)

    assert cli(tmp_path, "tools", "--adopt-address") == 0  # Page() fails on any request
    assert (record(tmp_path)["issuer"], record(tmp_path)["resource"]) == (BUILTIN_ISSUER, "https://mcp.example.test")
    assert "Nothing was sent" in capsys.readouterr().out
    _, sent = bridge(tmp_path, monkeypatch)
    assert sent == [TOOLS]


@pytest.mark.parametrize(
    "issuer,resource",
    [(None, "https://tools.mcp.purplegirafa.com"), (ISSUER, None)],
)
def test_a_recorded_address_or_another_issuer_is_never_rewritten(tmp_path, fleet, issuer, resource):
    save(tmp_path, issuer=issuer, resource=resource)
    before = record(tmp_path)
    assert cli(tmp_path, "tools", "--adopt-address") == 1
    assert record(tmp_path) == before


def test_no_key_and_unlisted_host_are_refused(tmp_path, monkeypatch, fleet):
    assert cli(tmp_path, "tools", "--adopt-address") == 1
    assert list(tmp_path.iterdir()) == []
    save(tmp_path, issuer=None, resource=None)
    monkeypatch.delenv(ALLOW)
    assert cli(tmp_path, "tools", "--adopt-address") == 1
    assert record(tmp_path).get("resource") is None


@pytest.mark.parametrize("argv", [("messaging", "--adopt-address"), ("tools", "--adopt-address", "--refresh-only")])
def test_adopt_is_refused_where_it_has_no_meaning(tmp_path, argv):
    with pytest.raises(SystemExit):
        cli(tmp_path, *argv)
