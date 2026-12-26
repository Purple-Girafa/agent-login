"""RFC 8628 device flow against the access page, over an injectable transport.

Three calls: request a device code, poll the token endpoint until the person
approves, and refresh. The transport is a one-method seam so the tests drive a
scripted fake (or a stdlib ``http.server``) instead of a live server.
"""

from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from agent_login import SERVICES
from agent_login.deadline import MAX_BODY_BYTES, Deadline, build_opener, read_capped
from agent_login.endpoints import DEFAULT_SIGNIN_URL

DEVICE_CODE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
REFRESH_TOKEN_GRANT = "refresh_token"  # noqa: S105 - a grant type name

#: The sign-in page. Overridden with ``--base-url`` or ``ACCESS_PAGE_URL``.
DEFAULT_BASE_URL = DEFAULT_SIGNIN_URL

#: A public client id: the CLI holds no secret, so there is nothing to keep.
DEFAULT_CLIENT_ID = "agent-login"

#: The CLI identifies itself on every call. Required: an edge firewall may refuse
#: ``urllib``'s default User-Agent with a bare 403.
USER_AGENT = "agent-login/0.1 (+https://login.purplegirafa.com)"

#: RFC 8628 section 3.5: every ``slow_down`` adds five seconds to the interval.
SLOW_DOWN_STEP = 5

#: The total wall-clock budget for one call to the page, name lookup through
#: last byte. Below the key lock's 30 s wait, so a refresh
#: that hits it releases the lock before a waiter gives up.
TOTAL_TIMEOUT_SECONDS = 20.0
#: How far the per-read timeout sits above the total deadline.
PER_READ_MARGIN_SECONDS = 5.0

OVERSIZE_MESSAGE = "the access page answered with more than the helper will read"


#: A lifetime or interval past this (about 300 years) is a broken reply.
MAX_SECONDS = 10**10


class DeviceFlowError(Exception):
    """A failure the person can act on; the CLI prints it and exits non-zero."""


class AuthorizationDenied(DeviceFlowError):
    """The person pressed Deny on the page."""


class AuthorizationExpired(DeviceFlowError):
    """The code expired, or the response's ``expires_in`` ran out."""


class RefreshRefused(DeviceFlowError):
    """``invalid_grant``: the page judged the refresh token and it will not work again."""


class RefreshPaused(DeviceFlowError):
    """``invalid_grant`` with ``error_code=agent_paused``: the token lives on for the unpause."""


class TransportTimeout(Exception):
    """The connection timed out, or the read did.

    Transient by nature: the request never got an answer, so the flow has not
    been decided. Deliberately NOT a ``DeviceFlowError`` - that class means "the
    person should read this and act", and during the poll a timeout means "wait
    and ask again". A 5xx is the same situation arriving as a status code.
    """


class Transport(Protocol):
    """The one thing the flow needs from the network."""

    def post_form(self, url: str, form: Mapping[str, str]) -> tuple[int, dict[str, Any]]:
        """POST a form; return ``(status, parsed json body)`` even on 4xx."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A 3xx is an answer, never a new request: no token exchange follows one."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
        return None


class UrllibTransport:
    """The default transport: ``urllib.request``, no third-party client."""

    def __init__(
        self,
        timeout: float = 30.0,
        *,
        total_timeout: float = TOTAL_TIMEOUT_SECONDS,
        max_body_bytes: int = MAX_BODY_BYTES,
    ) -> None:
        # Strictly above the total, so the watchdog always fires first: 3.9
        # times a whole TLS handshake against the per-read value.
        self._timeout = max(timeout, total_timeout + PER_READ_MARGIN_SECONDS)
        self.total_timeout = total_timeout
        self.max_body_bytes = max_body_bytes

    def post_form(self, url: str, form: Mapping[str, str]) -> tuple[int, dict[str, Any]]:
        data = urllib.parse.urlencode(dict(form)).encode("utf-8")
        request = urllib.request.Request(  # noqa: S310 - the base URL is the operator's choice
            url,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            },
        )
        with Deadline(self.total_timeout) as deadline:
            try:
                status, payload = self._exchange(request, deadline)
            except Exception as exc:
                if deadline.expired:
                    # Whatever a shut socket turned into, it is a timeout.
                    raise TransportTimeout("the token request timed out") from exc
                raise
            # A complete JSON answer is kept even if the timer fired just
            # after it: it may carry the only copy of a rotated token. A cut
            # one never parses into anything.
            if deadline.expired and not payload:
                raise TransportTimeout("the token request timed out")
            return status, payload

    def _exchange(self, request: urllib.request.Request, deadline: Deadline) -> tuple[int, dict[str, Any]]:
        opener = build_opener(deadline, _NoRedirect())
        try:
            with opener.open(request, timeout=self._timeout) as response:  # noqa: S310
                return response.status, _parse(self._body(response))
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, _parse(self._body(exc))
            except DeviceFlowError:
                # A gateway's HTML error page: the status is all it says.
                return exc.code, {}
        except (TimeoutError, socket.timeout) as exc:  # noqa: UP041 - two classes on 3.9
            # socket.timeout is TimeoutError only on 3.10+; this is the read timeout
            # seen in live use as "the helper crashed: TimeoutError: The read
            # operation timed out".
            raise TransportTimeout("the token request timed out") from exc
        except urllib.error.URLError as exc:
            # urllib wraps a CONNECT timeout in URLError(reason=...). Anything
            # else here (DNS failure, TLS refusal) is not a timeout and stays
            # fatal: retrying those would hide a real misconfiguration.
            if isinstance(exc.reason, (TimeoutError, socket.timeout)):  # noqa: UP041
                raise TransportTimeout("the connection timed out") from exc
            raise

    def _body(self, response: Any) -> bytes:
        # An HTTPError wraps the response; either way ``read1`` is what reads it.
        raw = read_capped(response, self.max_body_bytes)
        if raw is None:
            raise DeviceFlowError(OVERSIZE_MESSAGE)
        return raw


def _parse(raw: bytes) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (ValueError, RecursionError) as exc:  # not JSON, not text, or nested past the parser
        why = str(exc)
    else:
        why = ""
    if why:
        # Raised outside the except on purpose: the decode error keeps the whole
        # body, and a token answer carries the token.
        raise DeviceFlowError(f"the access page answered with non-JSON: {why}")
    if not isinstance(parsed, dict):
        raise DeviceFlowError("the access page answered with a non-object body")
    return parsed


@dataclass(frozen=True)
class DeviceAuthorization:
    """``DeviceAuthorizationResponse``: the code the person types, and the knobs."""

    device_code: str
    user_code: str
    verification_uri: str
    expires_in: int
    interval: int
    verification_uri_complete: str | None = None


@dataclass(frozen=True)
class Token:
    """``TokenResponse`` plus the wall-clock expiry the store records."""

    access_token: str
    token_type: str
    #: ``None`` for a never-expiring key: the response carried no ``expires_in``.
    expires_in: int | None
    refresh_token: str | None = None
    scope: str | None = None
    #: The agent the key is actually bound to, when the server names it.
    #: ``None`` means an older server omitted the field and the asked name stands.
    agent: str | None = None

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any]) -> Token:
        access_token = _required_text(payload, "access_token", "the token response")
        if "token_type" not in payload:
            raise DeviceFlowError("the token response is missing 'token_type'")
        raw_type = payload["token_type"]
        token_type = str(raw_type) if not isinstance(raw_type, (dict, list)) else ""
        raw_expires_in = payload.get("expires_in")
        expires_in: int | None
        if raw_expires_in is None:
            # A never-expiring key: the field is absent by design. RFC 6749's
            # expires_in describes the access token's lifetime, and a never
            # key's has none to state. None flows on to the store, which
            # records expires_at null - no window, nothing to count down.
            expires_in = None
        else:
            expires_in = _required_int(payload, "expires_in", "the token response")
            # A token that arrives already expired is not a key. Storing it would
            # print "stored" and then send the person round the loop again on the
            # very next run, with a record that claims a lifetime it never had
            # The record's window is only as good as this number.
            if expires_in <= 0:
                raise DeviceFlowError(
                    "the token response says the key has already expired "
                    f"(expires_in={expires_in}); refusing to store it"
                )
        refresh_token = payload.get("refresh_token")
        scope = payload.get("scope")
        agent: str | None = None
        if "agent" in payload and payload["agent"] is not None:
            raw_agent = payload["agent"]
            if not isinstance(raw_agent, str) or not raw_agent:
                raise DeviceFlowError("the token response has an invalid 'agent' field")
            agent = raw_agent
        return cls(
            access_token=access_token,
            token_type=token_type,
            expires_in=expires_in,
            refresh_token=refresh_token if isinstance(refresh_token, str) and refresh_token else None,
            scope=scope if isinstance(scope, str) and scope else None,
            agent=agent,
        )


def endpoint(base_url: str, path: str) -> str:
    return base_url.rstrip("/") + path


def _required_int(payload: Mapping[str, Any], key: str, what: str) -> int:
    """A numeric field, or a ``DeviceFlowError`` naming the field that is wrong.

    Every other failure in this module reaches the person as a printed
    ``agent-login: ...`` line and a non-zero exit. An ``int()`` on a malformed
    body raises ValueError, which nothing catches, so it would surface as a
    traceback instead — on the one path a person runs by hand. The rejected value
    is never echoed: it comes from the server and can be arbitrarily long.
    """
    try:
        number = int(payload[key])
    except KeyError as exc:
        raise DeviceFlowError(f"{what} is missing {key!r}") from exc
    except (TypeError, ValueError, OverflowError) as exc:
        raise DeviceFlowError(f"{what} has a non-numeric {key!r}") from exc
    if abs(number) > MAX_SECONDS:
        raise DeviceFlowError(f"{what} has an impossible {key!r}")
    return number


def _required_text(payload: Mapping[str, Any], key: str, what: str) -> str:
    if key not in payload:
        raise DeviceFlowError(f"{what} is missing {key!r}")
    value = payload[key]
    if not isinstance(value, str) or not value:
        raise DeviceFlowError(f"{what} has an invalid {key!r}")
    return value


def _printable(text: str, secrets: tuple[str, ...] = ()) -> str:
    """Server text made safe to show: no control characters, no key or code."""
    text = "".join(char for char in text if char.isprintable())
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[hidden]")
    return text


def request_device_authorization(
    transport: Transport,
    *,
    base_url: str,
    client_id: str,
    service: str,
    scope: str | None = None,
    agent: str | None = None,
) -> DeviceAuthorization:
    """Ask for a device code for ONE service."""
    if service not in SERVICES:
        raise DeviceFlowError(f"unknown service {service!r}; expected one of {', '.join(SERVICES)}")
    form = {"client_id": client_id, "service": service, "scope": scope or service}
    if agent:
        # Claim only: the page shows which agent was asked for and
        # checks ownership at approve time.
        form["agent"] = agent
    status, payload = transport.post_form(endpoint(base_url, "/oauth/device_authorization"), form)
    if status != 200:
        raise DeviceFlowError(_describe(status, payload, "the device authorization request"))
    what = "the device authorization response"
    device_code = _required_text(payload, "device_code", what)
    user_code = _printable(_required_text(payload, "user_code", what))
    verification_uri = _printable(_required_text(payload, "verification_uri", what))
    complete = payload.get("verification_uri_complete")
    return DeviceAuthorization(
        device_code=device_code,
        user_code=user_code,
        verification_uri=verification_uri,
        expires_in=_required_int(payload, "expires_in", "the device authorization response"),
        interval=_required_int(payload, "interval", "the device authorization response"),
        verification_uri_complete=_printable(complete) if isinstance(complete, str) and complete else None,
    )


def poll_for_token(
    transport: Transport,
    *,
    base_url: str,
    client_id: str,
    device: DeviceAuthorization,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    notice: Callable[[str], None] | None = None,
) -> Token:
    """Poll until the person approves, honouring ``interval``, ``slow_down`` and ``expires_in``."""
    url = endpoint(base_url, "/oauth/token")
    deadline = clock() + max(0, device.expires_in)
    interval = max(1, device.interval)
    form = {"grant_type": DEVICE_CODE_GRANT, "client_id": client_id, "device_code": device.device_code}
    timed_out = False
    while True:
        remaining = deadline - clock()
        if remaining <= 0:
            raise AuthorizationExpired(f"the code expired after {device.expires_in}s; run agent-login again")
        try:
            status, payload = transport.post_form(url, form)
        except TransportTimeout:
            # The network did not answer. Same situation as a 5xx: the flow has
            # not been decided, so wait and ask again. The deadline above is the
            # budget - it cannot spin, and a connection that never comes back
            # still ends on the expiry path. Said once, not per attempt: a notice
            # every interval for ten minutes is noise, and the person can act on
            # the first one.
            if notice is not None and not timed_out:
                timed_out = True
                notice("  the token request timed out; still waiting for approval.")
            sleep(min(float(interval), max(0.0, deadline - clock())))
            continue
        if status == 200:
            return Token.from_payload(payload)
        error = str(payload.get("error", ""))
        if error == "authorization_pending":
            delay = interval
        elif error == "slow_down":
            interval += SLOW_DOWN_STEP
            delay = interval
        elif error == "access_denied":
            raise AuthorizationDenied("the request was denied on the page; nothing was stored")
        elif error == "expired_token":
            raise AuthorizationExpired("the code expired; run agent-login again")
        elif 500 <= status < 600:
            # A 5xx is the infrastructure answering, not the flow deciding.
            # A server is restarted by a deploy, and while it is down the
            # gateway's only honest answer is 502 - so a poll landing in that
            # window used to end a flow the person was still in the middle of,
            # with "the token request failed: HTTP 502", which reads as the
            # terminal's fault.
            #
            # Retry at the normal interval. The deadline above is the budget, so
            # this cannot spin: a gateway that never comes back ends on the
            # expiry path, with the message that tells the person what to do.
            delay = interval
        else:
            raise DeviceFlowError(_describe(status, payload, "the token request", (device.device_code,)))
        sleep(min(float(delay), max(0.0, deadline - clock())))


def refresh_access_token(
    transport: Transport,
    *,
    base_url: str,
    client_id: str,
    refresh_token: str,
) -> Token:
    """Trade a stored ``refresh_token`` for a new key, without asking the person again."""
    form = {"grant_type": REFRESH_TOKEN_GRANT, "client_id": client_id, "refresh_token": refresh_token}
    status, payload = transport.post_form(endpoint(base_url, "/oauth/token"), form)
    if status != 200:
        # Only invalid_grant is a verdict on the token. A 429, slow_down, a 5xx or
        # any other error leaves it as good as before.
        kind: type[DeviceFlowError] = DeviceFlowError
        if status in (400, 401) and payload.get("error") == "invalid_grant":
            kind = RefreshPaused if payload.get("error_code") == "agent_paused" else RefreshRefused
        raise kind(_describe(status, payload, "the refresh request", (refresh_token,)))
    return Token.from_payload(payload)


def _describe(status: int, payload: Mapping[str, Any], what: str, secrets: tuple[str, ...] = ()) -> str:
    # A reply may quote what was sent, or a key: neither is shown.
    quoted = (payload.get("access_token"), payload.get("refresh_token"))
    secrets += tuple(value for value in quoted if isinstance(value, str))
    error = payload.get("error")
    error = _printable(error, secrets) if isinstance(error, str) and error else f"HTTP {status}"
    description = payload.get("error_description")
    shown = _printable(description, secrets) if isinstance(description, str) else ""
    return f"{what} failed: {error}" + (f" ({shown})" if shown else "")
