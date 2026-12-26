"""The cross-process lock around every refresh: ``flock`` beside the token file.

The page's refresh-reuse detection kills the WHOLE
family when one refresh token is spent twice, which is exactly what happens when
a launchd job, the MCP bridge and a manual run refresh at the same time. So the
helper and the bridge take an exclusive ``flock`` on a lock file next to the
token file around every refresh, and RE-READ the token file after the lock is
held: a process that finds a newer record uses it instead of refreshing. Two
processes then never spend the same refresh token.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import pathlib
import time
from collections.abc import Callable, Iterator

#: The lock file sits beside the token file: ``<service>-<agent>.json.lock``.
LOCK_SUFFIX = ".lock"

#: The lock file is created 0600: it is in the agent's own 0700 directory and
#: names the key it guards.
LOCK_MODE = 0o600

#: How long a waiter keeps trying before giving up. A refresh is one HTTP call,
#: so a holder that is still stuck after this is a hung process, not a race.
LOCK_TIMEOUT_SECONDS = 30.0

#: Poll interval between non-blocking lock attempts.
LOCK_RETRY_SECONDS = 0.05


class LockError(Exception):
    """The refresh lock could not be taken or held."""


class LockTimeout(LockError):
    """Another process held the refresh lock for longer than the timeout."""


def lock_path_for(token_path: pathlib.Path) -> pathlib.Path:
    """The lock file that belongs to a token file: the same name plus ``.lock``."""
    return token_path.with_name(token_path.name + LOCK_SUFFIX)


@contextlib.contextmanager
def refresh_lock(
    token_path: pathlib.Path,
    *,
    timeout: float = LOCK_TIMEOUT_SECONDS,
    sleep: Callable[[float], None] | None = None,
) -> Iterator[None]:
    """Hold an exclusive flock on the lock file beside ``token_path``.

    Blocks until the lock is held or ``timeout`` elapses (``LockTimeout``). The
    lock file is created 0600 and opened with ``O_NOFOLLOW``: a symlink planted
    there is refused, the same way the token file itself is.
    """
    nap = time.sleep if sleep is None else sleep
    parent = pathlib.Path(token_path).parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(parent, 0o700)
    lock_path = lock_path_for(token_path)
    try:
        handle = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, LOCK_MODE)
    except OSError as exc:
        raise LockError(
            "the refresh lock cannot be opened; delete the .lock file beside the key and try again"
        ) from exc
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN):
                    raise LockError("the refresh lock could not be taken") from exc
                if time.monotonic() >= deadline:
                    raise LockTimeout("another agent-login process is refreshing this key; try again shortly") from exc
                nap(LOCK_RETRY_SECONDS)
        yield
    finally:
        os.close(handle)
