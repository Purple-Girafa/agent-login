"""``agent-login mcp-bridge``: a stdio MCP server in front of one service.

The bridge speaks newline-delimited JSON-RPC on stdin/stdout and forwards each
message to the service's streamable-HTTP URL (``/mcp``), carrying the
``Mcp-Session-Id`` the service handed out and parsing both JSON and
``text/event-stream`` (SSE) answers. The bearer token comes from the agent's
key file: re-read on every request, refreshed before expiry under the
cross-process lock, re-read once and retried on a 401.

The bridge NEVER starts a device flow and never prompts: with no usable key it
stays alive and answers every request with the JSON-RPC error "sign-in needed:
run agent-login <svc> --agent <name>" until a key appears.

Security rules, each tested in tests/test_helper_bridge.py:

- the service URLs have fixed defaults; an override must be https to a built-in or listed host;
- every upstream read is bounded: a byte cap plus one byte and a total deadline
  per request, and an SSE stream stops at the frame whose id matches;
- redirects are never followed, so an Authorization header cannot leak;
- the key file is the agent's own: owner uid checked, opened with O_NOFOLLOW;
- the token is never in argv or env, never in stdout or stderr, and exception
  text never carries header values (a 401's WWW-Authenticate is not echoed);
- stdout is for JSON-RPC only; diagnostics go to stderr, without tokens.
"""

from __future__ import annotations

import json
import math
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from agent_login.binding import KeyMismatch, check_binding
from agent_login.deadline import MAX_BODY_BYTES, Deadline, build_opener
from agent_login.device_flow import (
    DEFAULT_BASE_URL,
    DEFAULT_CLIENT_ID,
    PER_READ_MARGIN_SECONDS,
    Transport,
    UrllibTransport,
)
from agent_login.endpoints import (
    DEFAULT_KNOWLEDGE_URL,
    DEFAULT_TOOLS_URL,
    ENV_KNOWLEDGE_URL,
    ENV_TOOLS_URL,
    MCP,
    EndpointError,
    pinned_url,
)
from agent_login.lock import LockError
from agent_login.refresh import FRESH, PAUSED, PAUSED_REASON, REFRESHED, UNREACHABLE, ensure_fresh
from agent_login.store import REFRESH_LEEWAY_SECONDS, Store, StoreError, is_fresh, read_record_strict

#: The default streamable-HTTP endpoint of each service the bridge can front,
#: and the environment variable that overrides it.
SERVICE_URLS = {"tools": DEFAULT_TOOLS_URL, "knowledge": DEFAULT_KNOWLEDGE_URL}
SERVICE_URL_ENV = {"tools": ENV_TOOLS_URL, "knowledge": ENV_KNOWLEDGE_URL}

#: The bridge's identity on every call it makes.
USER_AGENT = "agent-login-mcp-bridge/0.1 (+https://login.purplegirafa.com)"

#: JSON-RPC error codes the bridge uses. A bounded set: nothing else leaves.
CODE_PARSE_ERROR = -32700
CODE_SIGNIN_NEEDED = -32001
CODE_KEY_REFUSED = -32002
CODE_AUTH_REJECTED = -32003
CODE_UPSTREAM = -32004
CODE_INTERNAL = -32603

#: The message the person (or the client's log) sees when a key is due.
SIGNIN_MESSAGE = "sign-in needed: run agent-login {service} --agent {agent}"

#: The total wall-clock budget for one upstream request, connect through last
#: byte, headers included; the CLI exposes it
#: as ``--total-timeout``.
TOTAL_TIMEOUT_SECONDS = 120.0

#: How many bytes each read asks for: small, so the deadline can fire often.
_READ_CHUNK = 65536

#: Bounded messages for the two ways an upstream read is refused.
TIMEOUT_MESSAGE = "the service took too long to answer"
OVERSIZE_MESSAGE = "the service answered with more than the bridge will read"

#: The bounded answer when the page never answered at all: fixed
#: text, no exception detail, and the bridge stays alive for the next request.
UNREACHABLE_MESSAGE = "the page is unreachable, try again"

#: After the page could not refresh (unreachable or paused), leave it alone this long.
REFRESH_BACKOFF_SECONDS = 30.0


class BridgeError(Exception):
    """A failure with a bounded message and code; never carries header values."""

    def __init__(self, message: str, code: int = CODE_UPSTREAM) -> None:
        super().__init__(message)
        self.code = code


def resolve_mcp_url(service: str, override: str | None = None) -> str:
    """The service's URL: the ``override``, else its environment variable, else the default.

    It must be https to a built-in or listed host, with no userinfo. The refused
    value is never echoed back.
    """
    url = override if override is not None else os.environ.get(SERVICE_URL_ENV[service]) or SERVICE_URLS[service]
    try:
        return pinned_url(url, MCP, "the MCP url")
    except EndpointError as exc:
        raise BridgeError(str(exc)) from None


class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: a 3xx must not carry the Authorization header on."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
        raise BridgeError("the service answered with a redirect; the bridge never follows redirects")


@dataclass(frozen=True)
class UpstreamAnswer:
    """One HTTP answer from the service: status, headers and raw body.

    ``frame`` carries the one SSE event that answers the request:
    when the body was streamed, the bridge stopped at that frame instead of
    buffering the stream, so ``body`` stays empty.
    """

    status: int
    headers: dict[str, str]
    body: bytes
    frame: dict[str, Any] | None = None


def header_of(answer: UpstreamAnswer, name: str) -> str | None:
    """A response header by name, case-insensitively, or None."""
    target = name.lower()
    for key, value in answer.headers.items():
        if key.lower() == target:
            return value
    return None


class McpHttp:
    """The one outbound call the bridge makes: POST JSON-RPC, read JSON or SSE.

    Every read is bounded: a body is read at most
    ``max_body_bytes`` plus one byte, an oversize body is refused with a
    bounded error, and every request has a ``total_timeout`` wall-clock budget
    that holds while the server trickles headers or body (``deadline.py``).
    """

    def __init__(
        self,
        url: str,
        *,
        timeout: float = 30.0,
        max_body_bytes: int = MAX_BODY_BYTES,
        total_timeout: float = TOTAL_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.url = url
        # The socket timeout covers one connect or one read. Kept above the
        # total budget, so no single wait cuts a slow answer early and the
        # Deadline's watchdog is what ends a silent one.
        self.timeout = max(timeout, total_timeout + PER_READ_MARGIN_SECONDS)
        self.max_body_bytes = max_body_bytes
        self.total_timeout = total_timeout
        self._clock = clock

    def post(
        self, *, token: str, payload: dict[str, Any], session_id: str | None, match_id: Any = None
    ) -> UpstreamAnswer:
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        }
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        request = urllib.request.Request(  # noqa: S310 - the url is pinned to https hosts
            self.url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with Deadline(self.total_timeout) as watchdog:
            try:
                return self._exchange(request, watchdog, match_id=match_id)
            except Exception as exc:
                if watchdog.expired:
                    raise BridgeError(TIMEOUT_MESSAGE, CODE_UPSTREAM) from exc
                raise

    def _exchange(self, request: urllib.request.Request, watchdog: Deadline, *, match_id: Any) -> UpstreamAnswer:
        deadline = self._clock() + self.total_timeout
        opener = build_opener(watchdog, _RefuseRedirect())
        try:
            with opener.open(request, timeout=self.timeout) as response:
                if self._clock() >= deadline:
                    raise BridgeError(TIMEOUT_MESSAGE, CODE_UPSTREAM)
                ctype = (response.headers.get("Content-Type") or "").lower()
                if "text/event-stream" in ctype:
                    # Stream the body event by event: stop at the
                    # frame answering this request, never buffer the stream.
                    frame = self._read_sse(response, deadline=deadline, match_id=match_id)
                    if frame is None and watchdog.expired:
                        raise BridgeError(TIMEOUT_MESSAGE, CODE_UPSTREAM)
                    return UpstreamAnswer(
                        status=response.status, headers=dict(response.headers.items()), body=b"", frame=frame
                    )
                body = self._read_bounded(response, deadline=deadline)
                if watchdog.expired:
                    raise BridgeError(TIMEOUT_MESSAGE, CODE_UPSTREAM)
                return UpstreamAnswer(status=response.status, headers=dict(response.headers.items()), body=body)
        except urllib.error.HTTPError as exc:
            # 4xx/5xx are answers, not crashes: the caller reads the status.
            # The body is read under the same cap and deadline, and is kept for
            # the status handling only, never logged.
            try:
                body = self._read_bounded(exc, deadline=deadline)
            except (BridgeError, OSError):
                body = b""
            if watchdog.expired:
                raise BridgeError(TIMEOUT_MESSAGE, CODE_UPSTREAM) from exc
            return UpstreamAnswer(
                status=exc.code,
                headers=dict(exc.headers.items()) if exc.headers is not None else {},
                body=body,
            )

    def _read_bounded(self, stream: Any, *, deadline: float) -> bytes:
        """Read one body under the cap: at most ``max_body_bytes`` plus one byte.

        Reads a chunk at a time so the total deadline can fire between chunks;
        a body larger than the cap is refused with a bounded error, never
        buffered.
        """
        limit = self.max_body_bytes
        chunks: list[bytes] = []
        total = 0
        while total <= limit:
            if self._clock() >= deadline:
                raise BridgeError(TIMEOUT_MESSAGE, CODE_UPSTREAM)
            chunk = stream.read1(min(_READ_CHUNK, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            raise BridgeError(OVERSIZE_MESSAGE, CODE_UPSTREAM)
        return b"".join(chunks)

    def _read_sse(self, stream: Any, *, deadline: float, match_id: Any) -> dict[str, Any] | None:
        """Stream a ``text/event-stream`` body; return the frame for ``match_id``.

        Bytes are read a chunk at a time and events are parsed as their lines
        complete, so the total deadline can fire between chunks: a server that
        trickles forever never completes the request. Reading stops at the first
        event whose JSON-RPC id equals ``match_id`` and is not a
        server-to-client request; events with any other id and notifications
        (no id) are ignored. The whole body counts against the
        same cap as every other read.
        """
        buf = b""
        total = 0
        data_lines: list[str] = []
        while True:
            if self._clock() >= deadline:
                raise BridgeError(TIMEOUT_MESSAGE, CODE_UPSTREAM)
            if total > self.max_body_bytes:
                raise BridgeError(OVERSIZE_MESSAGE, CODE_UPSTREAM)
            chunk = stream.read1(_READ_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            buf += chunk
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                line = raw.decode("utf-8", errors="replace").rstrip("\r")
                if line.startswith(":"):
                    continue  # a comment or a keep-alive
                if not line:
                    frame = _sse_frame(data_lines, match_id)
                    data_lines = []
                    if frame is not None:
                        return frame
                    continue
                if line.startswith("data:"):
                    data_lines.append(line[5:].removeprefix(" "))
                # event:, id: and retry: fields carry no JSON-RPC payload.
        return _sse_frame(data_lines, match_id)


def _sse_frame(data_lines: list[str], match_id: Any) -> dict[str, Any] | None:
    """One SSE event's JSON frame, when it answers ``match_id`` and nothing else.

    Events arrive as blank-line-separated blocks; a block's ``data:`` lines
    join with newlines per the SSE spec. Non-JSON payloads are skipped. A
    server-to-client request (a ``method``) is never the answer to this one,
    and an event whose id is another request's is ignored, so the stream keeps
    being read.
    """
    if not data_lines or match_id is None:
        return None
    try:
        parsed = json.loads("\n".join(data_lines))
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict) or "method" in parsed:
        return None
    return parsed if _same_id(parsed, match_id) else None


def _same_id(parsed: dict[str, Any], match_id: Any) -> bool:
    """The same id by type AND value: JSON ``true`` and ``1.0`` are not ``1``."""
    return "id" in parsed and type(parsed["id"]) is type(match_id) and parsed["id"] == match_id


class McpBridge:
    """One stdio session in front of one service's streamable-HTTP endpoint."""

    def __init__(
        self,
        *,
        service: str,
        agent: str,
        url: str,
        store: Store,
        transport: Transport,
        base_url: str = DEFAULT_BASE_URL,
        client_id: str = DEFAULT_CLIENT_ID,
        now: Callable[[], float] = time.time,
        clock: Callable[[], float] = time.monotonic,
        timeout: float = 30.0,
        total_timeout: float = TOTAL_TIMEOUT_SECONDS,
        max_body_bytes: int = MAX_BODY_BYTES,
    ) -> None:
        self.service = service
        self.agent = agent
        self._url = url
        self._store = store
        self._path = store.path_for(service=service, agent=agent)
        self._transport = transport
        self._base_url = base_url
        self._client_id = client_id
        self._now = now
        # Elapsed time (the back-off) must not move with the wall clock.
        self._clock = clock
        self._http = McpHttp(url, timeout=timeout, total_timeout=total_timeout, max_body_bytes=max_body_bytes)
        self._session_id: str | None = None
        self._retry_at = 0.0
        self._held_state = UNREACHABLE

    # -- the token ---------------------------------------------------------

    def _bearer(self) -> str | None:
        """The access token to use now: read the file, refresh if inside the leeway.

        When the page is unreachable, a stored token that has not expired yet
        still serves, and the refresh is not retried for a back-off period.
        """
        if self._clock() < self._retry_at:
            record = self._read_record()
            if record is not None and not is_fresh(record, leeway=REFRESH_LEEWAY_SECONDS, now=self._now()):
                return self._held_token(self._held_state, record)
        result = ensure_fresh(
            store=self._store,
            service=self.service,
            agent=self.agent,
            transport=self._transport,
            base_url=self._base_url,
            client_id=self._client_id,
            now=self._now,
            leeway=REFRESH_LEEWAY_SECONDS,
            service_url=self._url,
        )
        if result.state in (UNREACHABLE, PAUSED):
            self._retry_at = self._clock() + REFRESH_BACKOFF_SECONDS
            self._held_state = result.state
            return self._held_token(result.state, result.record)
        if result.state not in (FRESH, REFRESHED):
            return None
        token = result.record.get("access_token") if result.record else None
        return token if isinstance(token, str) and token else None

    def _read_record(self) -> dict[str, Any] | None:
        """The key file, only if it was issued by this sign-in server for this service."""
        record = read_record_strict(self._path, expect_agent=self.agent)
        if record is not None:
            check_binding(record, service=self.service, issuer_url=self._base_url, service_url=self._url)
        return record

    def _held_token(self, state: str, record: dict[str, Any] | None) -> str:
        """What to send while the page cannot refresh: the unexpired token, or a bounded error."""
        if state == PAUSED:
            raise BridgeError(PAUSED_REASON, CODE_UPSTREAM)
        token = record.get("access_token") if record else None
        if record and isinstance(token, str) and token and is_fresh(record, leeway=0, now=self._now()):
            return token
        raise BridgeError(UNREACHABLE_MESSAGE, CODE_UPSTREAM)

    # -- one message ---------------------------------------------------------

    def process(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Handle one JSON-RPC message; return the answer to write, or None.

        Raises nothing: every failure becomes a bounded JSON-RPC error, so the
        bridge stays alive for the next message.
        """
        msg_id = message.get("id")
        if not _usable_id(msg_id):
            # Never echoed: it could not be written back, or is not JSON at all.
            return _error(None, CODE_PARSE_ERROR, "the request id must be a string, a number or null")
        # A client's own response carries an id but expects no answer.
        is_request = "id" in message and "result" not in message and "error" not in message
        try:
            token = self._bearer()
        except (StoreError, KeyMismatch) as exc:
            return _error(msg_id, CODE_KEY_REFUSED, str(exc)) if is_request else None
        except LockError:
            return _error(msg_id, CODE_UPSTREAM, "the key file is locked by another process") if is_request else None
        except BridgeError as exc:
            return _error(msg_id, exc.code, str(exc)) if is_request else None
        if token is None:
            if not is_request:
                return None
            return _error(msg_id, CODE_SIGNIN_NEEDED, SIGNIN_MESSAGE.format(service=self.service, agent=self.agent))

        try:
            answer = self._post(token, message)
        except BridgeError as exc:
            return _error(msg_id, exc.code, str(exc)) if is_request else None
        if answer is not None and answer.status == 401:
            # Re-read the key file ONCE: another process may have refreshed it
            # since the request went out. Then retry once, with whatever is
            # there now. A second 401 fails the request with a bounded code;
            # the service's WWW-Authenticate is never echoed.
            reread = self._reread_token()
            if reread:
                try:
                    retried = self._post(reread, message)
                except BridgeError as exc:
                    return _error(msg_id, exc.code, str(exc)) if is_request else None
                if retried is None:
                    return _error(msg_id, CODE_UPSTREAM, "the service could not be reached") if is_request else None
                answer = retried
            if answer.status == 401:
                return (
                    _error(msg_id, CODE_AUTH_REJECTED, "the service rejected the key after one re-read and retry")
                    if is_request
                    else None
                )
        if answer is None:
            return _error(msg_id, CODE_UPSTREAM, "the service could not be reached") if is_request else None
        if not (200 <= answer.status < 300):
            return _error(msg_id, CODE_UPSTREAM, f"the service answered HTTP {answer.status}") if is_request else None
        session = header_of(answer, "Mcp-Session-Id")
        if session:
            self._session_id = session
        if answer.frame is not None:
            # The SSE stream was read event by event and stopped at the frame
            # whose id matches this request.
            return answer.frame
        if not is_request:
            # A notification (no id) expects no body; the service answered 202.
            return None
        ctype = (header_of(answer, "Content-Type") or "").lower()
        if "text/event-stream" in ctype or not answer.body:
            # A stream that ended without the matching frame, or an empty body:
            # the client must still get an answer, or it waits forever.
            return _error(msg_id, CODE_UPSTREAM, "the service answered without a JSON-RPC response")
        try:
            parsed = json.loads(answer.body)
        except (ValueError, RecursionError):  # not JSON, not text, or nested past the parser
            return _error(msg_id, CODE_UPSTREAM, "the service answered without a JSON-RPC response")
        # Only the answer to THIS request passes: not another id, not a null id.
        if isinstance(parsed, dict) and "method" not in parsed and _same_id(parsed, msg_id):
            return parsed
        return _error(msg_id, CODE_UPSTREAM, "the service answered without a JSON-RPC response")

    def _post(self, token: str, message: dict[str, Any]) -> UpstreamAnswer | None:
        """POST one message; a BridgeError or a dead socket becomes None (bounded).

        A 404 on a session id the service handed out means it restarted: the
        id is dropped and the message is sent once more without it.
        """
        try:
            answer = self._send(token, message)
            if answer.status == 404 and self._session_id:
                self._session_id = None
                answer = self._send(token, message)
            return answer
        except BridgeError:
            # The redirect refusal, with its bounded message, is re-raised: the
            # caller must answer, and the message must survive.
            raise
        except Exception:
            # Network failures and anything else: a bounded answer, never the
            # exception text (which can carry connection details).
            return None

    def _send(self, token: str, message: dict[str, Any]) -> UpstreamAnswer:
        return self._http.post(token=token, payload=message, session_id=self._session_id, match_id=message.get("id"))

    def _reread_token(self) -> str | None:
        """The access token on disk right now, for the one 401 retry."""
        try:
            record = self._read_record()
        except (StoreError, LockError, KeyMismatch):
            return None
        token = record.get("access_token") if record else None
        return token if isinstance(token, str) and token else None


def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _usable_id(msg_id: Any) -> bool:
    """A JSON-RPC id: a string, a finite number or null."""
    if isinstance(msg_id, float):
        return math.isfinite(msg_id)
    return msg_id is None or (isinstance(msg_id, (str, int)) and not isinstance(msg_id, bool))


def _write(stream: Any, message: dict[str, Any]) -> None:
    try:
        text = json.dumps(message, separators=(",", ":"))
    except (ValueError, RecursionError):  # a reply nested past what can be written
        failed = _error(message.get("id"), CODE_UPSTREAM, "the service answered without a JSON-RPC response")
        text = json.dumps(failed, separators=(",", ":"))
    stream.write(text + "\n")
    stream.flush()


def run_bridge(
    *,
    service: str,
    agent: str,
    url: str,
    store: Store | None = None,
    transport: Transport | None = None,
    base_url: str = DEFAULT_BASE_URL,
    client_id: str = DEFAULT_CLIENT_ID,
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
    now: Callable[[], float] = time.time,
    clock: Callable[[], float] = time.monotonic,
    timeout: float = 30.0,
    total_timeout: float = TOTAL_TIMEOUT_SECONDS,
    max_body_bytes: int = MAX_BODY_BYTES,
) -> int:
    """Serve newline-delimited JSON-RPC on stdin until EOF; return an exit code.

    ``url`` must already be resolved and validated (the CLI goes through
    ``resolve_mcp_url``); stdout carries JSON-RPC only, every diagnostic goes
    to stderr and never carries a token.
    """
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    bridge = McpBridge(
        service=service,
        agent=agent,
        url=url,
        store=store if store is not None else Store(),
        transport=transport if transport is not None else UrllibTransport(),
        base_url=base_url,
        client_id=client_id,
        now=now,
        clock=clock,
        timeout=timeout,
        total_timeout=total_timeout,
        max_body_bytes=max_body_bytes,
    )
    # Bytes where there are any, so one line that is not UTF-8 is one bad line.
    for line in getattr(stdin, "buffer", stdin):
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line.decode("utf-8") if isinstance(line, bytes) else line)
        except (ValueError, RecursionError):
            _write(stdout, _error(None, CODE_PARSE_ERROR, "the request was not valid JSON"))
            continue
        if not isinstance(message, dict):
            _write(stdout, _error(None, CODE_PARSE_ERROR, "the request was not a JSON object"))
            continue
        try:
            response = bridge.process(message)
        except BridgeError as exc:
            response = _error(message.get("id"), exc.code, str(exc))
        except Exception:
            # Never crash the bridge and never print exception text: a token
            # could be in it. Fixed message, bounded code.
            print("agent-login mcp-bridge: internal error", file=stderr, flush=True)
            response = _error(message.get("id"), CODE_INTERNAL, "internal error")
        if response is not None:
            _write(stdout, response)
    return 0
