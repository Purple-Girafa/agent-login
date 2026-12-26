"""Shared helpers for tests that stand in their own sign-in and service servers."""

from __future__ import annotations

import json
import pathlib

from agent_login.endpoints import origin

TEST_ISSUER = "https://page.test"

#: What a run against a stand-in sign-in server needs: its own tools address.
OWN_TOOLS = {"AGENT_LOGIN_TOOLS_URL": "https://mcp.test/mcp", "AGENT_LOGIN_ALLOWED_HOSTS": "mcp=mcp.test"}


def bind(root, issuer: str = TEST_ISSUER, url: str | None = None, service: str = "tools") -> None:
    """Make the stored records belong to ``issuer`` and, when given, to ``url``."""
    for path in pathlib.Path(root).glob(f"{service}-*.json"):
        record = json.loads(path.read_text())
        record["issuer"] = origin(issuer)
        if url is not None:
            record["resource"] = origin(url)
        path.write_text(json.dumps(record))
