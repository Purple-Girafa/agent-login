"""Refresh under the cross-process lock: read, lock, RE-READ, refresh, save.

The interactive helper, ``--refresh-only``
and the MCP bridge all go through this module, so every refresh path takes the
``flock`` beside the token file and re-reads the record after the lock is held:
a process that finds a newer record uses it instead of spending the refresh
token. Without this, two processes replay the same page refresh token and the
page's reuse detection kills the whole family, forcing a human re-approval.

The states a caller branches on:

- ``fresh``: the stored access token is comfortably valid (or never expires);
- ``refreshed``: the record was refreshed under the lock;
- ``no-record`` / ``no-refresh-token``: nothing to refresh with, sign-in is due;
- ``refused``: the page refused the refresh (family killed, key revoked): the
  human has to sign in again. ``reason`` carries the page's bounded error.
- ``unreachable``: the page never answered (timeout, DNS failure, refused
  connection), or answered with something other than ``invalid_grant`` (a 429,
  ``slow_down``, a 5xx, a non-JSON body): try again later.
- ``paused``: ``invalid_grant`` with ``error_code=agent_paused``: the token is
  still good after the unpause, so nothing is remembered and the next run tries
  the page again.

``StoreError`` (an untrustworthy file) and ``LockError`` propagate: they are not
sign-in situations, they are a file or a lock the caller has to surface.

A refusal is remembered in a sidecar file (``<token file>.refusal``, mode
0600) keyed on the token file's ``(st_ino, st_mtime_ns, st_size)``: while that
file is unchanged, unattended runs answer "sign-in needed" without contacting
the page again. A changed or new token file clears the memory, and a sidecar
that cannot be read is treated as no refusal.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import pathlib
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from agent_login.binding import check_binding
from agent_login.device_flow import (
    DeviceFlowError,
    RefreshPaused,
    RefreshRefused,
    Token,
    Transport,
    TransportTimeout,
    refresh_access_token,
)
from agent_login.endpoints import origin
from agent_login.lock import LOCK_TIMEOUT_SECONDS, refresh_lock
from agent_login.store import (
    REFRESH_LEEWAY_SECONDS,
    Store,
    is_fresh,
    is_valid_agent_name,
    read_record_strict,
)

FRESH = "fresh"
REFRESHED = "refreshed"
NO_RECORD = "no-record"
NO_REFRESH_TOKEN = "no-refresh-token"  # noqa: S105 - a state name
REFUSED = "refused"
UNREACHABLE = "unreachable"
PAUSED = "paused"

#: The bounded answer when the page never answered: never
#: carries exception text, never a traceback, never a remembered refusal.
UNREACHABLE_REASON = "the page is unreachable, try again"

PAUSED_REASON = "the agent is paused on the access page, try again after it is unpaused"

REFUSAL_SUFFIX = ".refusal"


def refusal_path_for(token_path: pathlib.Path) -> pathlib.Path:
    """The sidecar file that remembers a refusal for this token file."""
    return pathlib.Path(str(token_path) + REFUSAL_SUFFIX)


def _file_version(path: pathlib.Path) -> tuple[int, int, int] | None:
    """The version key of the token file: ``(st_ino, st_mtime_ns, st_size)``.

    ``None`` when the file is gone or unreadable: there is nothing to key a
    refusal on, so no memory applies.
    """
    try:
        info = os.stat(path)
    except OSError:
        return None
    return (info.st_ino, info.st_mtime_ns, info.st_size)


def _remembered_refusal(path: pathlib.Path, version: tuple[int, int, int] | None) -> str | None:
    """The remembered refusal reason, when the sidecar matches this file version.

    ``None`` means "no memory applies": no sidecar, a sidecar that cannot be
    read (a symlink refused by ``O_NOFOLLOW``, corrupt JSON), or a sidecar
    keyed on an older version of the token file.
    """
    if version is None:
        return None
    try:
        fd = os.open(refusal_path_for(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    if (data.get("ino"), data.get("mtime_ns"), data.get("size")) != version:
        return None
    reason = data.get("reason")
    return reason if isinstance(reason, str) and reason else None


def _write_refusal(path: pathlib.Path, version: tuple[int, int, int], reason: str) -> None:
    """Remember a refusal beside the token file; best effort, never fatal.

    The sidecar is written through a temporary file (0600, fsynced) and moved
    into place with ``os.replace``, so a concurrent reader sees either the old
    or the new sidecar, never a half-written one. If the disk refuses, the
    refusal simply is not remembered: the next run contacts the page again.
    """
    sidecar = refusal_path_for(path)
    payload = json.dumps({"ino": version[0], "mtime_ns": version[1], "size": version[2], "reason": reason}).encode(
        "utf-8"
    )
    temp_path: pathlib.Path | None = None
    try:
        fd, temp_name = tempfile.mkstemp(prefix=sidecar.name + ".", dir=str(sidecar.parent))
        temp_path = pathlib.Path(temp_name)
        with os.fdopen(fd, "wb") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, sidecar)
    except OSError:
        if temp_path is not None:
            with contextlib.suppress(OSError):
                temp_path.unlink()


@dataclass(frozen=True)
class RefreshResult:
    """What ``ensure_fresh`` found or did: the record, the state, and the agent.

    ``agent`` is the agent the record belongs to: the asked name, or the name
    the page settled on when a refresh was reassigned to another agent.
    """

    record: dict[str, Any] | None
    state: str
    agent: str
    reason: str | None = None


def ensure_fresh(
    *,
    store: Store,
    service: str,
    agent: str,
    transport: Transport,
    base_url: str,
    client_id: str,
    now: Callable[[], float] = time.time,
    leeway: float = REFRESH_LEEWAY_SECONDS,
    lock_timeout: float = LOCK_TIMEOUT_SECONDS,
    notice: Callable[[str], None] | None = None,
    service_url: str | None = None,
) -> RefreshResult:
    """Make the stored record usable: reuse, or refresh it under the lock.

    Reads the record, and refreshes only when it is stale. The refresh itself
    happens inside ``refresh_lock``, AFTER a re-read of the file: a holder that
    finds a newer record (another process refreshed while it waited) uses that
    instead of spending the refresh token again.

    A page refusal is remembered in a sidecar keyed on the file version: while
    the token file is unchanged, later runs answer
    ``REFUSED`` without contacting the page again.
    """
    path = store.path_for(service=service, agent=agent)

    def read_bound(at: pathlib.Path, expect: str) -> dict[str, Any] | None:
        found = read_record_strict(at, expect_agent=expect)
        if found is not None:
            # Before any refresh, and before the caller can send the key.
            check_binding(found, service=service, issuer_url=base_url, service_url=service_url)
        return found

    record = read_bound(path, agent)
    if record is not None and is_fresh(record, leeway=leeway, now=now()):
        return RefreshResult(record=record, state=FRESH, agent=agent)
    if record is None:
        return RefreshResult(record=None, state=NO_RECORD, agent=agent)
    if not record.get("refresh_token"):
        return RefreshResult(record=record, state=NO_REFRESH_TOKEN, agent=agent)
    reason = _remembered_refusal(path, _file_version(path))
    if reason is not None:
        # The page already refused a refresh for THIS file version: do not
        # bother the page again until the file changes.
        return RefreshResult(record=record, state=REFUSED, agent=agent, reason=reason)

    with refresh_lock(path, timeout=lock_timeout):
        # RE-READ after the lock: whoever held it first may have refreshed.
        record = read_bound(path, agent)
        if record is not None and is_fresh(record, leeway=leeway, now=now()):
            return RefreshResult(record=record, state=FRESH, agent=agent)
        refresh_token = record.get("refresh_token") if record else None
        if not refresh_token:
            return RefreshResult(record=record, state=NO_REFRESH_TOKEN, agent=agent)
        version = _file_version(path)
        reason = _remembered_refusal(path, version)
        if reason is not None:
            # The file may have been refused while this process waited for
            # the lock: the memory still applies, the page stays untouched.
            return RefreshResult(record=record, state=REFUSED, agent=agent, reason=reason)
        if notice is not None:
            notice(f"  Refreshing the stored key for {service} / {agent} before it expires.")
        try:
            token = refresh_access_token(
                transport,
                base_url=base_url,
                client_id=client_id,
                refresh_token=str(refresh_token),
            )
        except RefreshPaused:
            return RefreshResult(record=record, state=PAUSED, agent=agent, reason=PAUSED_REASON)
        except RefreshRefused as exc:
            # Remember the refusal for THIS file version:
            # unattended runs answer "sign-in needed" without contacting the
            # page again until the token file changes.
            if version is not None:
                _write_refusal(path, version, str(exc))
            return RefreshResult(record=record, state=REFUSED, agent=agent, reason=str(exc))
        except DeviceFlowError as exc:
            # An invalid agent field in a 200 response must fail closed rather
            # than fall back to a new device flow or mislabel the key (cli rule).
            if "invalid 'agent' field" in str(exc):
                raise
            # Any other answer (5xx, 429, slow_down, a non-JSON or malformed
            # body) is no verdict on the token: nothing is remembered.
            return RefreshResult(record=record, state=UNREACHABLE, agent=agent, reason=UNREACHABLE_REASON)
        except (TransportTimeout, OSError, http.client.HTTPException):
            # The page never answered: a timeout, a DNS failure, a refused
            # connection. This is NOT a refusal and is NOT remembered: the
            # next run tries the page again, and the caller answers a bounded
            # "try again". socket.timeout is not
            # TimeoutError on 3.9, so the OSError half is what catches it.
            return RefreshResult(record=record, state=UNREACHABLE, agent=agent, reason=UNREACHABLE_REASON)
        settled = _settled_agent(token, agent)
        bound = {"issuer": origin(base_url), "resource": record.get("resource")}
        if settled != agent:
            store.save_reassigned(service=service, asked=agent, settled=settled, token=token, now=now(), **bound)
            record = read_record_strict(store.path_for(service=service, agent=settled), expect_agent=settled)
        else:
            store.save(service=service, agent=agent, token=token, now=now(), **bound)
            record = read_record_strict(path, expect_agent=agent)
        return RefreshResult(record=record, state=REFRESHED, agent=settled)


def _settled_agent(token: Token, asked: str) -> str:
    """Resolve the real agent from the refresh response, or refuse.

    An older server omits ``agent`` (None), so ``asked`` stands. A name that is
    not a valid safe filename id is refused outright rather than falling back to
    ``asked`` and labeling a key with the wrong agent.
    """
    answered = token.agent
    if answered is None:
        return asked
    if not is_valid_agent_name(answered):
        raise DeviceFlowError(
            "the access page answered with an unusable agent name; refusing to save the key under the wrong agent"
        )
    return answered
