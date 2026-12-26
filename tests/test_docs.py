"""Every ``agent-login`` command, flag and setting the docs name really exists."""

from __future__ import annotations

import json
import pathlib
import re
import shlex
import subprocess
import sys
import time

import pytest

from agent_login import __version__, endpoints
from agent_login.claude_code import render_next_steps
from agent_login.cli import _resolve_command, build_parser

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOCS = [ROOT / "README.md", ROOT / "skills" / "agent-login" / "SKILL.md"]

#: What a reader substitutes for each placeholder.
PLACEHOLDERS = {"<service>": "tools", "<name>": "atlas"}
#: Flags the docs quote that belong to another program.
OTHER_PROGRAMS_FLAGS = {"--scope", "--env", "--transport"}


def code_snippets(text: str) -> list[str]:
    """Each line of every fenced block, and every inline code span."""
    fence = re.compile(r"^```[^\n]*\n(.*?)^```", re.M | re.S)
    lines = [line for block in fence.findall(text) for line in block.splitlines()]
    spans = re.findall(r"`([^`\n]+)`", fence.sub("", text))
    return lines + spans


def command_lines(text: str) -> list[list[str]]:
    """The arguments of every ``agent-login ...`` invocation, shell or config form."""
    found = []
    for snippet in code_snippets(text):
        # "agent-login" as a command: not part of a path, url or package spec.
        match = re.search(r"(?<![\w/.\-])agent-login (?=[-a-z<])(.*)", snippet)
        # "run agent-login again" is an error message quoted, not a command to check.
        if match and match.group(1) != "again":
            found.append(shlex.split(match.group(1).replace("<", "'<").replace(">", ">'")))
    for args in re.findall(r'args"?: (\[[^\]]*\])', text):
        found.append(json.loads(args))
    return found


def every_option() -> set[str]:
    return {option for action in build_parser()._actions for option in action.option_strings}


@pytest.mark.parametrize("doc", DOCS, ids=lambda path: path.name)
def test_every_documented_command_parses(doc, capsys):
    commands = command_lines(doc.read_text(encoding="utf-8"))
    assert len(commands) >= 4, "the extractor stopped finding commands"
    for command in commands:
        argv = [PLACEHOLDERS.get(word, word) for word in command]
        parser = build_parser()
        if "--version" in argv:
            with pytest.raises(SystemExit) as excinfo:
                parser.parse_args(argv)
            assert excinfo.value.code == 0, command
            continue
        _resolve_command(parser, parser.parse_args(argv))


@pytest.mark.parametrize("doc", DOCS, ids=lambda path: path.name)
def test_every_documented_flag_is_in_the_help(doc):
    named = {
        flag
        for snippet in code_snippets(doc.read_text(encoding="utf-8"))
        for flag in re.findall(r"(?<![\w-])--[a-z][a-z-]+", snippet)
    }
    help_text = build_parser().format_help()
    for flag in named - OTHER_PROGRAMS_FLAGS:
        assert flag in every_option(), flag
        assert flag in help_text, flag


@pytest.mark.parametrize("doc", DOCS, ids=lambda path: path.name)
def test_every_documented_setting_is_read_by_the_code(doc):
    named = set(re.findall(r"\b(?:AGENT_LOGIN|ACCESS_PAGE)_[A-Z_]+", doc.read_text(encoding="utf-8")))
    source = "".join(path.read_text(encoding="utf-8") for path in (ROOT / "src").rglob("*.py"))
    assert named
    for name in named:
        assert f'"{name}"' in source, name


def test_the_version_badge_is_this_release():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"badge/version-{__version__}-" in text


def test_the_readme_names_the_default_endpoints():
    readme = DOCS[0].read_text(encoding="utf-8")
    for url in (
        endpoints.DEFAULT_SIGNIN_URL,
        endpoints.DEFAULT_TOOLS_URL,
        endpoints.DEFAULT_KNOWLEDGE_URL,
        endpoints.DEFAULT_GATEWAY_URL,
    ):
        assert url in readme


@pytest.mark.parametrize(
    "message",
    [
        "the code expired; run agent-login again",
        "the request was denied on the page; nothing was stored",
        "sign-in needed: run agent-login",
        "the service rejected the key after one re-read and retry",
        "the service answered HTTP",
        "the page is unreachable, try again",
        "the service could not be reached",
        "the service took too long to answer",
        "the agent is paused on the access page, try again after it is unpaused",
        "must be https to one of:",
        "must be entries like signin=host, mcp=host or gateway=host",
        "this key was issued by a different sign-in server than the one in use",
        "this key was issued for a different service address than the one in use",
        "a self-hosted sign-in server needs its own",
    ],
)
def test_the_error_messages_the_skill_quotes_are_in_the_code(message):
    source = "".join(path.read_text(encoding="utf-8") for path in (ROOT / "src").rglob("*.py"))
    assert message in source
    assert message in DOCS[1].read_text(encoding="utf-8")


def test_the_skill_has_its_frontmatter():
    head = DOCS[1].read_text(encoding="utf-8").split("---\n")
    assert head[0] == ""
    assert "name: agent-login\n" in head[1]
    assert "description: " in head[1]


@pytest.mark.parametrize("doc", DOCS, ids=lambda path: path.name)
def test_the_install_commands_and_download_are_pinned_to_this_release(doc):
    text = doc.read_text(encoding="utf-8")
    tag = f"v{__version__}"
    assert f'version = "{__version__}"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    installs = re.findall(r"git\+https://github\.com/Purple-Girafa/agent-login([^\s`]*)", text)
    assert installs
    assert set(installs) == {f"@{tag}"}
    downloads = re.findall(r"raw\.githubusercontent\.com/Purple-Girafa/agent-login/([^/]+)/", text)
    assert set(downloads) <= {tag}
    if doc.name == "SKILL.md":
        assert downloads


@pytest.mark.parametrize("service", ["tools", "knowledge"])
def test_the_printed_connect_command_uses_the_documented_server_name(service):
    printed = render_next_steps(service, "atlas", pathlib.Path("/k"))
    (command,) = [line.strip() for line in printed.splitlines() if "claude mcp add" in line]
    documented = command.replace("--agent atlas", "--agent <name>")
    for doc in DOCS:
        assert documented in doc.read_text(encoding="utf-8").splitlines(), doc.name


def hermes_key_command() -> str:
    """The command inside the README's ``key_cmd``, unquoted the way YAML reads it."""
    (quoted,) = re.findall(r'^    key_cmd: ("(?:[^"\\]|\\.)*")$', (ROOT / "README.md").read_text(), re.M)
    return json.loads(quoted)


@pytest.mark.parametrize("lifetime", [3600, -5, None])
def test_the_hermes_key_command_says_how_long_the_key_lasts(tmp_path: pathlib.Path, lifetime: int | None) -> None:
    """Hermes keeps a bare key for 15 minutes; with ``expires_in`` it reads again in time."""
    command = hermes_key_command()
    default_path = "~/.config/access-page/models-<name>.json"
    assert command.endswith(default_path)
    key_file = tmp_path / "models-atlas.json"
    expires_at = None if lifetime is None else time.time() + lifetime
    key_file.write_text(json.dumps({"access_token": "key-" + "one", "expires_at": expires_at}))
    argv = shlex.split(command.removesuffix(default_path))
    assert argv[:3] == ["python3", "-I", "-c"]
    done = subprocess.run([sys.executable, *argv[1:], str(key_file)], capture_output=True, text=True, check=True)
    answer = json.loads(done.stdout)
    assert answer["access_token"] == "key-" + "one"
    if lifetime is None:
        assert answer["expires_in"] is None
    elif lifetime < 0:
        assert answer["expires_in"] == 1
    else:
        assert lifetime - 30 < answer["expires_in"] <= lifetime
