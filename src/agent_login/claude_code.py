"""What to do with a new key. Only the key file's path is printed, never the key.

``apiKeyHelper`` is a command whose stdout Claude Code uses as the API key, so
the settings snippet reads the value from the 0600 record at request time.
"""

from __future__ import annotations

import json
import pathlib
import shlex
from collections.abc import Mapping
from typing import Any

from agent_login.endpoints import DEFAULT_GATEWAY_URL

#: The reader the ``apiKeyHelper`` command uses. ``python3`` rather than ``jq``:
#: this tool already needs it on the host. ``-I`` (isolated mode) is required:
#: the helper runs in whatever directory the app is in, and without it a
#: ``json.py`` there, on PYTHONPATH or in the user site would run.
KEY_READER = "python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))[\"access_token\"])'"


def api_key_helper(key_path: pathlib.Path | str) -> str:
    """The ``apiKeyHelper`` command for one key file: reads the record, prints the key."""
    return f"{KEY_READER} {shlex.quote(str(key_path))}"


def render_claude_code_settings(key_path: pathlib.Path | str, gateway_url: str = DEFAULT_GATEWAY_URL) -> dict[str, Any]:
    """The two entries to add to ``~/.claude/settings.json``."""
    return {
        "apiKeyHelper": api_key_helper(key_path),
        "env": {"ANTHROPIC_BASE_URL": gateway_url},
    }


def render_claude_code_snippet(key_path: pathlib.Path | str, gateway_url: str = DEFAULT_GATEWAY_URL) -> str:
    """The block printed for a models key: paste into ``~/.claude/settings.json``."""
    return "\n".join(
        [
            "Add this to ~/.claude/settings.json:",
            "",
            "  {",
            f'    "apiKeyHelper": {json.dumps(api_key_helper(key_path))},',
            '    "env": {',
            f'      "ANTHROPIC_BASE_URL": {json.dumps(gateway_url)}',
            "    }",
            "  }",
            "",
            "The key is read from the file above at request time; it is never printed or embedded here.",
        ]
    )


def render_next_steps(
    service: str,
    agent: str,
    key_path: pathlib.Path,
    *,
    gateway_url: str = DEFAULT_GATEWAY_URL,
    settings: Mapping[str, str] | None = None,
    home: pathlib.Path | None = None,
) -> str:
    """The instructions that fit the service the key is for.

    ``settings`` and ``home`` are what differs from the defaults. A later run
    does not see this shell, so both are written into every command printed.
    """
    settings = settings or {}
    folder = ["--home", shlex.quote(str(home))] if home is not None else []
    renew = [shlex.quote(f"{name}={value}") for name, value in settings.items()]
    renew += ["agent-login", service, "--agent", agent, "--refresh-only", *folder]
    renewal = f"To renew the key later, run: {' '.join(renew)}"
    if service == "models":
        return "\n".join([render_claude_code_snippet(key_path, gateway_url), "", renewal])
    if service in ("tools", "knowledge"):
        command = ["claude", "mcp", "add", "--scope", "user"]
        for name, value in settings.items():
            command += ["--env", shlex.quote(f"{name}={value}")]
        if settings:
            # Keeps the server name from being read as one more --env pair.
            command += ["--transport", "stdio"]
        command += [f"company-{service}", "--", "agent-login", "mcp-bridge", service, "--agent", agent, *folder]
        return "\n".join(
            ["To connect Claude Code, run:", "", f"  {' '.join(command)}", "", "Then check it with: claude mcp list"]
        )
    return "\n".join(
        ["Point your messaging plugin at the key file above (agent-login does not include one).", "", renewal]
    )
