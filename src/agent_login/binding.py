"""Which server issued a key and which service it is for.

A record stores both origins, and every read that leads to a refresh or to the
key being sent checks them. Without this, a later run that lost the self-hosted
settings would fall back to the built-in hosts and hand them another server's
refresh token or key. A record with neither counts as the built-in ones.
"""

from __future__ import annotations

import urllib.parse
from typing import Any

from agent_login.endpoints import (
    BUILTIN_HOSTS,
    DEFAULT_GATEWAY_URL,
    DEFAULT_KNOWLEDGE_URL,
    DEFAULT_SIGNIN_URL,
    DEFAULT_TOOLS_URL,
    ENV_GATEWAY_URL,
    ENV_KNOWLEDGE_URL,
    ENV_TOOLS_URL,
    GATEWAY,
    MCP,
    origin,
)

BUILTIN_ISSUER = origin(DEFAULT_SIGNIN_URL)

#: The services that have an address of their own. ``messaging`` does not: its
#: plugin reads the key file and chooses the server itself.
SERVICE_DEFAULTS = {
    "tools": DEFAULT_TOOLS_URL,
    "knowledge": DEFAULT_KNOWLEDGE_URL,
    "models": DEFAULT_GATEWAY_URL,
}
SERVICE_SETTINGS = {
    "tools": f"{ENV_TOOLS_URL} (or --mcp-url)",
    "knowledge": f"{ENV_KNOWLEDGE_URL} (or --mcp-url)",
    "models": f"{ENV_GATEWAY_URL} (or --gateway-url)",
}

WRONG_ISSUER = (
    "this key was issued by a different sign-in server than the one in use; set the same ACCESS_PAGE_URL"
    " (or --base-url) and AGENT_LOGIN_ALLOWED_HOSTS as at sign-in, use another --home, or delete the key file"
)
WRONG_SERVICE = (
    "this key was issued for a different service address than the one in use; set {setting}"
    " to the same address as at sign-in, use another --home, or delete the key file"
)
ADOPT_HINT = (
    ". This key was saved without an address: if that address is right, record it once with"
    " agent-login <service> --agent <name> --adopt-address"
)
NEEDS_OWN_SERVICE = (
    "a self-hosted sign-in server needs its own {service} address: set {setting}"
    " and list its host in AGENT_LOGIN_ALLOWED_HOSTS"
)


class KeyMismatch(Exception):
    """The key and the servers in use do not belong together; nothing was sent."""


def record_issuer(record: dict[str, Any]) -> str:
    return record.get("issuer") or BUILTIN_ISSUER


def record_resource(record: dict[str, Any], service: str) -> str | None:
    default = SERVICE_DEFAULTS.get(service)
    return record.get("resource") or (origin(default) if default else None)


def require_own_service(issuer_url: str, service: str, service_url: str) -> None:
    """A self-hosted issuer's key is never used with a built-in service host."""
    builtin = BUILTIN_HOSTS[MCP] | BUILTIN_HOSTS[GATEWAY]
    if origin(issuer_url) != BUILTIN_ISSUER and urllib.parse.urlsplit(service_url).hostname in builtin:
        raise KeyMismatch(NEEDS_OWN_SERVICE.format(service=service, setting=SERVICE_SETTINGS[service]))


def check_binding(record: dict[str, Any], *, service: str, issuer_url: str, service_url: str | None = None) -> None:
    """Raise unless ``record`` belongs to this issuer and, when given, this service address."""
    if record_issuer(record) != origin(issuer_url):
        raise KeyMismatch(WRONG_ISSUER)
    if service_url is None or service not in SERVICE_DEFAULTS:
        return
    if record_resource(record, service) != origin(service_url):
        hint = ""
        if not record.get("resource") and record_issuer(record) == BUILTIN_ISSUER:
            hint = ADOPT_HINT
        raise KeyMismatch(WRONG_SERVICE.format(setting=SERVICE_SETTINGS[service]) + hint)
    require_own_service(issuer_url, service, service_url)
