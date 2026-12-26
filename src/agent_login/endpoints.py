"""The servers this tool talks to, and which hosts may be handed a token.

The defaults are the hosted service. A self-hosted deployment overrides them by
flag or environment variable AND lists each of its host names in
``AGENT_LOGIN_ALLOWED_HOSTS`` as ``role=host``. A token or refresh token is only
ever sent over https to a built-in host for that role, or to a host listed for
that role, matched by its exact name: no wildcard and no suffix match.
"""

from __future__ import annotations

import os
import re
import urllib.parse

DEFAULT_SIGNIN_URL = "https://login.purplegirafa.com"
DEFAULT_TOOLS_URL = "https://tools.mcp.purplegirafa.com/mcp"
DEFAULT_KNOWLEDGE_URL = "https://kb.mcp.purplegirafa.com/mcp"
DEFAULT_GATEWAY_URL = "https://gateway.purplegirafa.com"

#: Built-in hosts, per role: the refresh token never goes to a service host.
SIGNIN = "signin"
MCP = "mcp"
GATEWAY = "gateway"
BUILTIN_HOSTS = {
    SIGNIN: frozenset({"login.purplegirafa.com"}),
    MCP: frozenset({"tools.mcp.purplegirafa.com", "kb.mcp.purplegirafa.com"}),
    GATEWAY: frozenset({"gateway.purplegirafa.com"}),
}

ENV_ALLOWED_HOSTS = "AGENT_LOGIN_ALLOWED_HOSTS"
ENV_TOOLS_URL = "AGENT_LOGIN_TOOLS_URL"
ENV_KNOWLEDGE_URL = "AGENT_LOGIN_KNOWLEDGE_URL"
ENV_GATEWAY_URL = "AGENT_LOGIN_GATEWAY_URL"

_LABEL = r"[a-z0-9]([a-z0-9_-]*[a-z0-9])?"
_HOST_NAME = re.compile(rf"{_LABEL}(\.{_LABEL})*")


class EndpointError(Exception):
    """A url or a listed host was refused; the refused value is never echoed."""


def listed_hosts() -> dict[str, set[str]]:
    """The ``role=host`` entries in ``AGENT_LOGIN_ALLOWED_HOSTS``, comma separated.

    One entry that is not a known role and a plain host name refuses the whole
    list: a mistake there is never read as "allow more".
    """
    hosts: dict[str, set[str]] = {role: set() for role in BUILTIN_HOSTS}
    for entry in os.environ.get(ENV_ALLOWED_HOSTS, "").split(","):
        if not entry.strip():
            continue
        role, _, name = entry.strip().lower().partition("=")
        name = name.rstrip(".")
        if role not in hosts or not _HOST_NAME.fullmatch(name):
            raise EndpointError(
                f"{ENV_ALLOWED_HOSTS} must be entries like signin=host, mcp=host or gateway=host,"
                " separated by commas (exact host names: no https://, port, path or wildcard)"
            )
        hosts[role].add(name)
    return hosts


def pinned_url(url: str, role: str, what: str) -> str:
    """``url`` when it is a plain https url to a host built in or listed for ``role``."""
    builtin = BUILTIN_HOSTS[role]
    allowed = builtin | listed_hosts()[role]
    refusal = EndpointError(
        f"{what} must be https to one of: {', '.join(sorted(builtin))},"
        f" or to a host you list in {ENV_ALLOWED_HOSTS} as {role}=<host>"
    )
    # A backslash, space or control character is read differently by different
    # url parsers, so the host checked might not be the host connected to.
    if any(char <= " " or char == "\\" or char > "~" for char in url):
        raise refusal
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
        _ = parts.port  # raises ValueError on a port that is not a number
    except ValueError:
        raise EndpointError(f"{what} is not a valid url") from None
    if parts.scheme != "https" or "@" in parts.netloc or host not in allowed:
        raise refusal
    return url


def origin(url: str) -> str:
    """``scheme://host[:port]`` of an already validated url, in one spelling."""
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".")
    if ":" in host:
        host = f"[{host}]"
    port = parts.port
    if port is None or port == {"https": 443, "http": 80}.get(scheme):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"
