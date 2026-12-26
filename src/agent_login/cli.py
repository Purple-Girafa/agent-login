"""``agent-login``: one credential, one service, one agent.

    agent-login models --agent atlas

Runs the device flow against the sign-in page, stores the key 0600 under
``~/.config/access-page/``, and prints how to use it. Running it again before
expiry refreshes the stored key instead of asking the person a second time. Run
it once per service: there is no key covering several.
"""

from __future__ import annotations

import argparse
import http.client
import os
import sys
import time
import urllib.error
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from agent_login import SERVICES, __version__
from agent_login.adopt import adopt_address
from agent_login.binding import SERVICE_DEFAULTS, KeyMismatch, require_own_service
from agent_login.claude_code import render_next_steps
from agent_login.device_flow import (
    DEFAULT_BASE_URL,
    DEFAULT_CLIENT_ID,
    DeviceFlowError,
    Transport,
    TransportTimeout,
    UrllibTransport,
    poll_for_token,
    request_device_authorization,
)
from agent_login.endpoints import (
    DEFAULT_GATEWAY_URL,
    ENV_ALLOWED_HOSTS,
    ENV_GATEWAY_URL,
    GATEWAY,
    SIGNIN,
    EndpointError,
    origin,
    pinned_url,
)
from agent_login.lock import LockError
from agent_login.mcp_bridge import (
    SERVICE_URL_ENV,
    SIGNIN_MESSAGE,
    TOTAL_TIMEOUT_SECONDS,
    BridgeError,
    resolve_mcp_url,
    run_bridge,
)
from agent_login.refresh import (
    FRESH,
    PAUSED,
    REFRESHED,
    REFUSED,
    UNREACHABLE,
    UNREACHABLE_REASON,
    ensure_fresh,
)
from agent_login.store import (
    ENV_HOME,
    REFRESH_LEEWAY_SECONDS,
    Store,
    StoreError,
    builtin_root,
    is_valid_agent_name,
)

#: The subcommand that runs the stdio MCP bridge instead of a key flow.
BRIDGE_COMMAND = "mcp-bridge"

#: The services the bridge can front (the streamable-HTTP ones).
BRIDGE_SERVICES = ("tools", "knowledge")

ENV_BASE_URL = "ACCESS_PAGE_URL"
ENV_CLIENT_ID = "ACCESS_PAGE_CLIENT_ID"

#: Loopback hosts: the test-only exception, interactive mode only.
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

#: The explicit test-only switch that unlocks the loopback exception.
ENV_TEST_LOOPBACK = "ACCESS_PAGE_HELPER_TEST_ALLOW_LOOPBACK"


class BaseUrlError(Exception):
    """The sign-in url was refused by the pin; the refused value is never echoed."""


def resolve_refresh_url(base_url: str, *, unattended: bool) -> str:
    """Validate the sign-in url before any request goes out.

    Every mode may send the refresh token there, so every mode takes only https
    to the built-in sign-in host or a host listed in
    ``AGENT_LOGIN_ALLOWED_HOSTS``, with no userinfo. Plain-http loopback is a
    test-only exception for interactive mode and needs
    ``ACCESS_PAGE_HELPER_TEST_ALLOW_LOOPBACK=1``. The refused value is never
    echoed back.
    """
    if not unattended:
        try:
            parts = urllib.parse.urlsplit(base_url)
        except ValueError:
            raise BaseUrlError("the sign-in url is not a valid url") from None
        if parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS and "@" not in parts.netloc:
            if os.environ.get(ENV_TEST_LOOPBACK) == "1":
                return base_url
            raise BaseUrlError(f"the sign-in url must be https; loopback is only for tests, with {ENV_TEST_LOOPBACK}=1")
    try:
        return pinned_url(base_url, SIGNIN, "the sign-in url")
    except EndpointError as exc:
        raise BaseUrlError(str(exc)) from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-login",
        description="Get one access key for ONE service of ONE agent. A person approves it in a browser.",
    )
    parser.add_argument("--version", action="version", version=f"agent-login {__version__}")
    parser.add_argument(
        "service",
        nargs="?",
        choices=(*SERVICES, BRIDGE_COMMAND),
        help="the ONE service to get a key for: "
        + ", ".join(SERVICES)
        + f", or '{BRIDGE_COMMAND}' to run the stdio MCP bridge",
    )
    parser.add_argument(
        "mcp_service",
        nargs="?",
        choices=BRIDGE_SERVICES,
        help=f"the service the bridge fronts (with {BRIDGE_COMMAND}): " + ", ".join(BRIDGE_SERVICES),
    )
    parser.add_argument(
        "--service",
        dest="service_flag",
        choices=SERVICES,
        help="the same thing, when the flag reads better than the positional",
    )
    parser.add_argument("--agent", required=True, help="the agent this key is for, e.g. atlas")
    parser.add_argument(
        "--refresh-only",
        action="store_true",
        help="non-interactive refresh for a scheduled job: refresh if needed, exit 0 when the key is"
        " fresh, exit nonzero when a sign-in is needed; never prompts",
    )
    parser.add_argument(
        "--adopt-address",
        action="store_true",
        help="record the current service address on a key saved by an earlier version, which did not"
        " record one (default sign-in server only); sends nothing",
    )
    parser.add_argument(
        "--mcp-url",
        default=None,
        help="override the tools or knowledge service url: https to a built-in or listed host only",
    )
    parser.add_argument(
        "--gateway-url",
        default=None,
        help=f"the models gateway to print in the settings (models only, env {ENV_GATEWAY_URL});"
        " https to a built-in or listed host only",
    )
    parser.add_argument(
        "--total-timeout",
        type=float,
        default=TOTAL_TIMEOUT_SECONDS,
        help=f"total seconds one {BRIDGE_COMMAND} request may take, connect through last byte"
        f" (default {TOTAL_TIMEOUT_SECONDS:g})",
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get(ENV_BASE_URL) or DEFAULT_BASE_URL,
        help=f"the sign-in page to talk to (env {ENV_BASE_URL})",
    )
    parser.add_argument(
        "--client-id",
        default=os.environ.get(ENV_CLIENT_ID) or DEFAULT_CLIENT_ID,
        help=f"the public client id (env {ENV_CLIENT_ID})",
    )
    parser.add_argument(
        "--home",
        default=os.environ.get(ENV_HOME),
        help=f"a folder used only for keys; it is made mode 0700 (env {ENV_HOME}; default ~/.config/access-page)",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    transport: Transport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    now: Callable[[], float] = time.time,
) -> int:
    """Run the helper. Returns the process exit code; raises nothing for a user error."""
    parser = build_parser()
    args = parser.parse_args(argv)
    service, mode = _resolve_command(parser, args)

    # Where any token may go is pinned before any request.
    service_url = None
    try:
        resolve_refresh_url(args.base_url, unattended=mode != "service")
        if service == "models":
            service_url = pinned_url(
                args.gateway_url or os.environ.get(ENV_GATEWAY_URL) or DEFAULT_GATEWAY_URL,
                GATEWAY,
                "the gateway url",
            )
        elif service in BRIDGE_SERVICES:
            service_url = resolve_mcp_url(service, args.mcp_url)
        if mode == "service" and service_url is not None:
            require_own_service(args.base_url, service, service_url)
    except (BaseUrlError, BridgeError, EndpointError, KeyMismatch) as exc:
        print(f"agent-login: {exc}", file=sys.stderr)
        return 1
    if args.total_timeout <= 0:
        parser.error("--total-timeout must be greater than zero")

    client = _NetworkErrors(transport if transport is not None else UrllibTransport())
    store = Store(args.home)
    try:
        if mode == "bridge":
            return run_bridge(
                service=service,
                agent=args.agent,
                url=service_url,
                store=store,
                transport=client,
                base_url=args.base_url,
                client_id=args.client_id,
                now=now,
                clock=clock,
                total_timeout=args.total_timeout,
            )
        if mode == "adopt-address":
            return adopt_address(
                store=store, service=service, agent=args.agent, base_url=args.base_url, service_url=service_url
            )
        if mode == "refresh-only":
            return _refresh_only(
                store=store,
                service=service,
                agent=args.agent,
                base_url=args.base_url,
                client_id=args.client_id,
                transport=client,
                now=now,
            )
        stored_agent = _obtain_token(
            client,
            store=store,
            service=service,
            agent=args.agent,
            base_url=args.base_url,
            client_id=args.client_id,
            sleep=sleep,
            clock=clock,
            now=now,
            service_url=service_url,
        )
        path = store.path_for(service=service, agent=stored_agent)
    except (DeviceFlowError, StoreError, LockError, BridgeError, BaseUrlError, KeyMismatch) as exc:
        print(f"agent-login: {exc}", file=sys.stderr)
        return 1
    except (TransportTimeout, http.client.HTTPException):
        print(f"agent-login: {UNREACHABLE_REASON}", file=sys.stderr)
        return 1
    except urllib.error.URLError:
        # An OSError too, but from the network rather than the disk.
        print(f"agent-login: {UNREACHABLE_REASON}", file=sys.stderr)
        return 1
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        print(f"agent-login: a file operation failed ({reason}); the key may not be saved", file=sys.stderr)
        return 1

    print()
    print(f"  Key stored for {service} / {stored_agent}: {path} (0600)")
    print()
    print(
        render_next_steps(
            service,
            stored_agent,
            path,
            gateway_url=service_url if service == "models" else DEFAULT_GATEWAY_URL,
            settings=_settings_to_repeat(service, args.base_url, args.client_id, service_url),
            home=None if store.root == builtin_root() else store.root,
        )
    )
    return 0


def _settings_to_repeat(service: str, base_url: str, client_id: str, service_url: str | None) -> dict[str, str]:
    """The environment a later run needs: everything in use that is not the default."""
    settings = {}
    if origin(base_url) != origin(DEFAULT_BASE_URL):
        settings[ENV_BASE_URL] = base_url
    if service_url is not None and service_url != SERVICE_DEFAULTS[service]:
        settings[SERVICE_URL_ENV.get(service, ENV_GATEWAY_URL)] = service_url
    listed = "".join(os.environ.get(ENV_ALLOWED_HOSTS, "").split())
    if settings and listed:
        settings[ENV_ALLOWED_HOSTS] = listed
    if client_id != DEFAULT_CLIENT_ID:
        settings[ENV_CLIENT_ID] = client_id
    return settings


class _NetworkErrors:
    """The transport with every raw network ``OSError`` marked as ``URLError``,
    so that an ``OSError`` left over in ``main`` is the disk's."""

    def __init__(self, inner: Transport) -> None:
        self._inner = inner

    def post_form(self, url: str, form: Mapping[str, str]) -> tuple[int, dict[str, Any]]:
        try:
            return self._inner.post_form(url, form)
        except urllib.error.URLError:
            raise
        except OSError as exc:
            raise urllib.error.URLError(exc) from exc


def _resolve_command(parser: argparse.ArgumentParser, args: argparse.Namespace) -> tuple[str, str]:
    """Resolve what to run: the bridge, a refresh-only pass, or the key flow."""
    service = _resolve_service(parser, args)
    if service == BRIDGE_COMMAND:
        if not args.mcp_service:
            parser.error(
                f"{BRIDGE_COMMAND} needs a service: agent-login {BRIDGE_COMMAND}"
                f" <{'|'.join(BRIDGE_SERVICES)}> --agent <name>"
            )
        if args.refresh_only:
            parser.error("--refresh-only does not apply to mcp-bridge")
        if args.adopt_address:
            parser.error("--adopt-address does not apply to mcp-bridge")
        if args.gateway_url:
            parser.error("--gateway-url applies only to models")
        return args.mcp_service, "bridge"
    if args.mcp_service:
        parser.error(
            f"the second positional is only for {BRIDGE_COMMAND}: agent-login {BRIDGE_COMMAND}"
            f" <{'|'.join(BRIDGE_SERVICES)}> --agent <name>"
        )
    if args.mcp_url and service not in BRIDGE_SERVICES:
        parser.error("--mcp-url applies only to tools and knowledge")
    if args.gateway_url and service != "models":
        parser.error("--gateway-url applies only to models")
    if args.adopt_address:
        if args.refresh_only:
            parser.error("use --adopt-address or --refresh-only, not both")
        if service not in SERVICE_DEFAULTS:
            parser.error("--adopt-address applies only to tools, knowledge and models")
        return service, "adopt-address"
    if args.refresh_only:
        return service, "refresh-only"
    return service, "service"


def _resolve_service(parser: argparse.ArgumentParser, args: argparse.Namespace) -> str | None:
    """The positional wins; ``--service`` is the same knob in flag form."""
    if args.service and args.service_flag and args.service != args.service_flag:
        parser.error(f"two different services given: {args.service!r} and {args.service_flag!r}")
    service = args.service or args.service_flag
    if not service:
        parser.error("a service is required: " + ", ".join(SERVICES))
    return service


def _refresh_only(
    *,
    store: Store,
    service: str,
    agent: str,
    base_url: str,
    client_id: str,
    transport: Transport,
    now: Callable[[], float],
) -> int:
    """The non-interactive mode for a scheduled job: refresh if needed, never prompt.

    Exit 0 when the key is fresh (reused or refreshed); nonzero when a sign-in
    is needed. It never starts a device flow and never prints a code to type.
    """
    result = ensure_fresh(
        store=store,
        service=service,
        agent=agent,
        transport=transport,
        base_url=base_url,
        client_id=client_id,
        now=now,
        leeway=REFRESH_LEEWAY_SECONDS,
    )
    if result.state in (FRESH, REFRESHED):
        print(f"the key for {service} / {agent} is fresh.")
        return 0
    if result.state == PAUSED:
        print(f"agent-login: {result.reason}", file=sys.stderr)
        return 1
    if result.state == UNREACHABLE:
        # The page never answered: transient, and nothing is remembered
        #: one bounded line, exit nonzero, no traceback.
        print(result.reason or UNREACHABLE_REASON, file=sys.stderr)
        return 1
    print(SIGNIN_MESSAGE.format(service=service, agent=agent), file=sys.stderr)
    return 1


def _obtain_token(
    transport: Transport,
    *,
    store: Store,
    service: str,
    agent: str,
    base_url: str,
    client_id: str,
    sleep: Callable[[float], None],
    clock: Callable[[], float],
    now: Callable[[], float],
    service_url: str | None,
) -> str:
    """Reuse, refresh, or run the device flow - in that order of preference.

    The first two steps go through ``ensure_fresh`` (refresh.py), which takes
    the cross-process lock and re-reads the record after the lock: two helper
    runs can never spend the same refresh token.

    Returns the agent the key is actually stored for, which can differ from
    ``agent`` when the person picked another agent on the page.
    """
    result = ensure_fresh(
        store=store,
        service=service,
        agent=agent,
        transport=transport,
        base_url=base_url,
        client_id=client_id,
        now=now,
        notice=print,
        service_url=service_url,
    )
    if result.state in (FRESH, REFRESHED):
        if result.state == FRESH:
            print(f"  Using the stored key for {service} / {agent}; it is still valid.")
        settled = result.agent
        if settled != agent:
            print(f"  The page approved this for {settled}, not {agent}; the key is stored for {settled}.")
        return settled
    if result.state == REFUSED:
        print(f"  Refresh refused ({result.reason}); starting a new approval.", file=sys.stderr)
    elif result.state in (UNREACHABLE, PAUSED):
        # The page never answered: the device flow would fail the same way, so
        # surface the bounded reason instead of starting a flow that cannot
        # reach the page. main() prints it and exits 1.
        raise DeviceFlowError(result.reason or UNREACHABLE_REASON)

    device = request_device_authorization(
        transport, base_url=base_url, client_id=client_id, service=service, agent=agent
    )
    print(f"  Approve this request for service {service} and agent {agent}:")
    print()
    print(f"    {device.verification_uri}")
    print()
    print("  Then enter this code:")
    print()
    print(f"    {device.user_code}")
    print()
    # Flushed now: an agent reads this through a pipe while the command waits.
    print(f"  Waiting for approval (the code expires in {device.expires_in // 60} minutes).", flush=True)
    token = poll_for_token(
        transport,
        base_url=base_url,
        client_id=client_id,
        device=device,
        sleep=sleep,
        clock=clock,
        # The person watching the terminal gets one short line if the network
        # stops answering, and nothing else: the wait is still a wait.
        notice=print,
    )
    settled = _settled_agent(token, agent)
    resource = origin(service_url) if service_url else None
    store.save(service=service, agent=settled, token=token, now=now(), issuer=origin(base_url), resource=resource)
    return settled


def _settled_agent(token: Any, asked: str) -> str:
    """Resolve the real agent from the token response.

    An older server omits ``agent`` (None), so ``asked`` stands. When the server
    names an agent that is not a valid safe filename id, refuse outright rather
    than falling back to ``asked`` and labeling a key with the wrong agent.
    """
    answered = getattr(token, "agent", None)
    if answered is None:
        return asked
    if not is_valid_agent_name(answered):
        # Never echo the untrusted value and never save under the wrong agent.
        raise DeviceFlowError(
            "the access page answered with an unusable agent name; refusing to save the key under the wrong agent"
        )
    if answered != asked:
        print(f"  The page approved this for {answered}, not {asked}; the key is stored for {answered}.")
        return answered
    return asked


if __name__ == "__main__":  # pragma: no cover - exercised through __main__
    raise SystemExit(main())
