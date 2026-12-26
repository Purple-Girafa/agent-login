"""One TOTAL deadline for one upstream HTTP call.

A socket timeout bounds one read, so a server that sends a byte just before
each timeout holds a request, and a refresh holds the key lock, for as long as
it likes. ``Deadline`` bounds the whole call: name lookup, connect, TLS
handshake, request, status line, headers and body. When the budget runs out a
timer shuts the socket down, which wakes whatever read is blocked on it.

A shut socket looks like the end of the stream, which HTTP can mistake for a
complete answer. So a caller that reads a body MUST check ``expired`` before it
trusts a short one.

Stdlib only, and Python 3.9.
"""

from __future__ import annotations

import contextlib
import http.client
import socket
import threading
import time
import urllib.request
from typing import Any

#: The most bytes of one upstream answer the helper buffers: 4 MiB, read
#: cap-plus-one so an oversize body is refused, never buffered.
MAX_BODY_BYTES = 4 * 1024 * 1024

#: How many bytes each read asks for.
READ_CHUNK = 65536


class Deadline:
    """The budget of one call. Use as a context manager around all of it."""

    def __init__(self, seconds: float) -> None:
        self._end = time.monotonic() + seconds
        self._lock = threading.Lock()
        self._sockets: list[socket.socket] = []
        self._timer = threading.Timer(seconds, self._expire)
        self._timer.daemon = True
        self.expired = False

    def __enter__(self) -> Deadline:
        self._timer.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._timer.cancel()
        with self._lock:
            for sock in self._sockets:
                sock.close()
            self._sockets.clear()

    def _expire(self) -> None:
        with self._lock:
            self.expired = True
            for sock in self._sockets:
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)

    def _remaining(self) -> float:
        left = self._end - time.monotonic()
        if left <= 0 or self.expired:
            self.expired = True
            raise TimeoutError("the call ran past its total deadline")
        return left

    def _lookup(self, host: str, port: int) -> list[Any]:
        """``getaddrinfo`` takes no timeout: wait for it on a thread we can leave."""
        found: list[Any] = []

        def resolve() -> None:
            try:
                found.append(socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM))
            except OSError as exc:
                found.append(exc)

        worker = threading.Thread(target=resolve, daemon=True)
        worker.start()
        worker.join(self._remaining())
        if not found:
            self.expired = True
            raise TimeoutError("the name lookup ran past the total deadline")
        if isinstance(found[0], OSError):
            raise found[0]
        return found[0]

    def create_connection(self, address: tuple[str, int], timeout: Any = None, source_address: Any = None) -> Any:
        """``socket.create_connection``, inside the budget and under the watchdog."""
        failure: OSError = OSError("the name has no address")
        per_read = timeout if isinstance(timeout, (int, float)) else None
        for family, kind, proto, _name, target in self._lookup(*address):
            left = self._remaining()
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(left if per_read is None else min(per_read, left))
                if source_address:
                    sock.bind(source_address)
                sock.connect(target)
                sock.settimeout(per_read)
                # A duplicate: TLS takes over the original's descriptor, and
                # shutting the duplicate still ends the same connection.
                with self._lock:
                    self._sockets.append(sock.dup())
                self._remaining()
                return sock
            except OSError as exc:
                sock.close()
                failure = exc
        raise failure


def build_opener(deadline: Deadline, *handlers: Any) -> urllib.request.OpenerDirector:
    """A urllib opener whose connections live inside ``deadline``."""

    def bounded(http_class: Any) -> Any:
        def connect(host: str, **kwargs: Any) -> Any:
            connection = http_class(host, **kwargs)
            connection._create_connection = deadline.create_connection
            return connection

        return connect

    class Http(urllib.request.HTTPHandler):
        def do_open(self, http_class: Any, req: Any, **kwargs: Any) -> Any:
            return super().do_open(bounded(http_class), req, **kwargs)

    class Https(urllib.request.HTTPSHandler):
        def do_open(self, http_class: Any, req: Any, **kwargs: Any) -> Any:
            return super().do_open(bounded(http_class), req, **kwargs)

    return urllib.request.build_opener(Http, Https, *handlers)


def read_capped(stream: http.client.HTTPResponse, limit: int) -> bytes | None:
    """The whole body, or None when it is longer than ``limit`` bytes."""
    chunks: list[bytes] = []
    total = 0
    while total <= limit:
        chunk = stream.read1(min(READ_CHUNK, limit + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return None if total > limit else b"".join(chunks)
