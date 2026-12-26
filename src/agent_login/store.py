"""Where the key lives: one 0600 file per agent and service, in a 0700 directory.

The file is the only copy of the secret. It is written atomically (temp file in
the same directory, then ``os.replace``) so a crashed run cannot leave a
half-written key, and its mode is forced to 0600 regardless of the process umask.

The write is durable end to end: the key file is
fsynced before the rename - on darwin with ``fcntl.F_FULLFSYNC``, which is the
only call that reaches the platter - and the directory is fsynced after the
rename, so a crash cannot lose the new key while the spent refresh token is
already gone from the page.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import pathlib
import re
import stat
import sys
import tempfile
import time
from collections.abc import Callable
from typing import Any

DIR_MODE = 0o700
FILE_MODE = 0o600

#: Refresh this long before the key expires, so a run never hands a dying key to a client.
#: Shared by the interactive helper, ``--refresh-only`` and the MCP bridge.
REFRESH_LEEWAY_SECONDS = 300

ENV_HOME = "ACCESS_PAGE_HELPER_HOME"

#: Allowed shape for an agent name used in ``<service>-<agent>.json``.
#: The sign-in server uses the same shape for agent ids.
AGENT_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


def is_valid_agent_name(name: Any) -> bool:
    """True when ``name`` is safe to use as part of a key filename."""
    return isinstance(name, str) and AGENT_NAME.fullmatch(name) is not None


def builtin_root() -> pathlib.Path:
    return pathlib.Path.home() / ".config" / "access-page"


def default_root() -> pathlib.Path:
    """``$ACCESS_PAGE_HELPER_HOME`` when set and not empty, else ``~/.config/access-page``."""
    override = os.environ.get(ENV_HOME)
    return pathlib.Path(override) if override else builtin_root()


def current_uid() -> int:
    """The uid the token file must be owned by. A module function so tests can swap it."""
    return os.getuid()


def read_record_strict(
    path: pathlib.Path,
    *,
    expect_agent: str | None = None,
    uid_fn: Callable[[], int] | None = None,
) -> dict[str, Any] | None:
    """Read a key record the way the bridge and the locked refresh must.

    The file is opened once, with ``O_NOFOLLOW`` (a symlink is refused, not
    followed) and ``O_NONBLOCK`` (a FIFO cannot hang the open), and every check
    runs on that open descriptor, so nothing can be swapped in between: it must
    be a regular file, owned by the current uid, with no group or other
    permission bits. A record naming another agent is refused, the same rule as
    ``Store.load``.

    Returns ``None`` when the file does not exist. Raises ``StoreError`` when
    the file exists but cannot be trusted; the message never carries the record
    or any part of its content beyond an agent name that passes the safe-name
    check (the same label ``Store.load`` has always printed).
    """
    uid = current_uid() if uid_fn is None else uid_fn()
    try:
        handle = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise StoreError("the key file is a symlink; refusing to use it") from exc
        raise StoreError(f"the key file cannot be opened ({exc}); delete it and run agent-login again") from exc
    try:
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode):
            raise StoreError("the key file is not a regular file; refusing to use it")
        if info.st_uid != uid:
            raise StoreError("the key file is owned by another user; refusing to use it")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise StoreError("the key file is open to group or others; run chmod 600 on it")
        with os.fdopen(handle, encoding="utf-8", closefd=False) as stream:
            record = json.load(stream)
    except (OSError, ValueError) as exc:
        raise StoreError(
            f"the key file is unreadable ({type(exc).__name__}); delete it and run agent-login again"
        ) from exc
    finally:
        os.close(handle)
    if not isinstance(record, dict):
        raise StoreError("the key file is not a key record; delete it and run agent-login again")
    recorded_agent = record.get("agent")
    if recorded_agent is not None and (
        not isinstance(recorded_agent, str) or (expect_agent is not None and recorded_agent != expect_agent)
    ):
        # Echo only the agent name when it passes the safe-name check, the
        # same rule Store.load follows; never echo any other part of the file.
        label = recorded_agent if is_valid_agent_name(recorded_agent) else "another agent"
        if expect_agent is not None:
            raise StoreError(
                f"the key file holds a key for {label}, not {expect_agent}; move or delete it and run agent-login again"
            )
        raise StoreError(f"the key file holds a key for {label}; move or delete it and run agent-login again")
    return record


def _fsync_token_file(fd: int) -> None:
    """Make the key file's bytes durable before the rename.

    On darwin only ``fcntl.F_FULLFSYNC`` guarantees the bytes left the cache;
    if the filesystem refuses it, fall back to a plain ``os.fsync``. Elsewhere
    a plain ``os.fsync`` is the durability call.
    """
    if sys.platform == "darwin":
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError:
            pass
    os.fsync(fd)


def _fsync_directory(directory: pathlib.Path) -> None:
    """Make renames inside ``directory`` durable: fsync the directory itself."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Store:
    """The on-disk record for one (service, agent) pair."""

    def __init__(self, root: pathlib.Path | None = None) -> None:
        # Empty means unset, and the folder is always absolute: a key is never
        # written into whatever directory the command happens to run in.
        chosen = pathlib.Path(root) if root is not None and str(root) != "" else default_root()
        self.root = pathlib.Path(os.path.abspath(chosen.expanduser()))

    def path_for(self, *, service: str, agent: str) -> pathlib.Path:
        if not is_valid_agent_name(agent):
            raise StoreError(
                "the agent name is not usable as a file name: only lowercase letters,"
                " digits, hyphens and underscores, starting with a letter or digit"
            )
        return self.root / f"{service}-{agent}.json"

    def _record_for(
        self,
        *,
        service: str,
        agent: str,
        token: Any,
        now: float | None = None,
        issuer: str | None = None,
        resource: str | None = None,
    ) -> dict[str, Any]:
        issued_at = time.time() if now is None else now
        return {
            "service": service,
            "agent": agent,
            "access_token": token.access_token,
            "token_type": token.token_type,
            "refresh_token": token.refresh_token,
            "scope": token.scope,
            # A never-expiring key carries no lifetime: expires_at stays null.
            "expires_at": issued_at + token.expires_in if token.expires_in is not None else None,
            "issued_at": issued_at,
            # The origins the key is bound to (binding.py).
            "issuer": issuer,
            "resource": resource,
        }

    def save(
        self,
        *,
        service: str,
        agent: str,
        token: Any,
        now: float | None = None,
        issuer: str | None = None,
        resource: str | None = None,
    ) -> pathlib.Path:
        """Write the record for this pair, atomically and 0600, and return its path."""
        record = self._record_for(service=service, agent=agent, token=token, now=now, issuer=issuer, resource=resource)
        return self.write(service=service, agent=agent, record=record)

    def save_reassigned(
        self,
        *,
        service: str,
        asked: str,
        settled: str,
        token: Any,
        now: float | None = None,
        issuer: str | None = None,
        resource: str | None = None,
    ) -> pathlib.Path:
        """Crash-safe save when a refresh for ``asked`` settled on ``settled``.

        1. Validate both names before writing anything.
        2. Atomically overwrite ``models-<asked>.json`` with the new record
           naming ``settled`` FIRST, erasing the spent refresh token from disk.
        3. Atomically rename ``models-<asked>.json`` to ``models-<settled>.json``.

        A crash between step 2 and step 3 leaves ``models-<asked>.json`` holding
        a record whose ``agent`` is ``settled`` (never the spent token), and
        ``load()`` refuses any file naming another agent so it can never be
        replayed or misread as ``asked``.
        """
        asked_path = self.path_for(service=service, agent=asked)
        settled_path = self.path_for(service=service, agent=settled)
        record = self._record_for(
            service=service, agent=settled, token=token, now=now, issuer=issuer, resource=resource
        )
        if asked_path == settled_path:
            return self.write(service=service, agent=settled, record=record)
        self.write(service=service, agent=asked, record=record)
        os.replace(asked_path, settled_path)
        os.chmod(settled_path, FILE_MODE)
        _fsync_directory(self.root)
        return settled_path

    def write(self, *, service: str, agent: str, record: dict[str, Any]) -> pathlib.Path:
        self.ensure_root()
        target = self.path_for(service=service, agent=agent)
        payload = json.dumps(record, indent=2, sort_keys=True) + "\n"
        handle, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(self.root))
        temp_path = pathlib.Path(temp_name)
        try:
            os.fchmod(handle, FILE_MODE)
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                stream.write(payload)
                stream.flush()
                _fsync_token_file(stream.fileno())
            os.replace(temp_path, target)
            _fsync_directory(self.root)
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise
        os.chmod(target, FILE_MODE)
        return target

    def load(self, *, service: str, agent: str) -> dict[str, Any] | None:
        path = self.path_for(service=service, agent=agent)
        try:
            with path.open(encoding="utf-8") as stream:
                record = json.load(stream)
        except FileNotFoundError:
            return None
        except (OSError, json.JSONDecodeError) as exc:
            raise StoreError(f"{path} is unreadable ({exc}); delete it and run agent-login again") from exc
        if not isinstance(record, dict):
            raise StoreError(f"{path} is not a key record; delete it and run agent-login again")
        # Refuse a file whose recorded agent names another
        # agent (e.g. after a crash between overwrite and rename during refresh
        # reassignment). Legacy records with no agent key still load.
        recorded_agent = record.get("agent")
        if recorded_agent is not None and (not isinstance(recorded_agent, str) or recorded_agent != agent):
            label = recorded_agent if is_valid_agent_name(recorded_agent) else "another agent"
            raise StoreError(
                f"{path} holds a key for {label}, not {agent}; move or delete it and run agent-login again"
            )
        return record

    def delete(self, *, service: str, agent: str) -> bool:
        path = self.path_for(service=service, agent=agent)
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        return True

    def ensure_root(self) -> None:
        """Create the directory 0700; chmod it because ``mkdir`` honours the umask."""
        self.root.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
        os.chmod(self.root, DIR_MODE)


class StoreError(Exception):
    """The key file exists but cannot be trusted."""


def is_fresh(record: dict[str, Any], *, leeway: float, now: float | None = None) -> bool:
    """True when the stored key is comfortably valid: not expiring inside ``leeway``."""
    current = time.time() if now is None else now
    expires_at = record.get("expires_at")
    if expires_at is None:
        # A never-expiring key: no window to count down, so it is never stale
        # and never needs a refresh - at any leeway, at any distance.
        return True
    # `int | float` in an isinstance needs 3.10; this tool supports
    # python3.9, so keep the tuple form.
    if not isinstance(expires_at, (int, float)) or isinstance(expires_at, bool):
        return False
    return float(expires_at) - current > leeway
