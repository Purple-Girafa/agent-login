"""Record a service address on a key that was saved without one.

Earlier, unreleased versions did not record which address a
key was for, so such a key only goes to the built-in one. Recording another is
an explicit, one-time command: settings alone never widen where a key may go.
It sends nothing, never changes a recorded address, and applies only to keys
from the built-in sign-in server.
"""

from __future__ import annotations

import sys

from agent_login.binding import BUILTIN_ISSUER, WRONG_ISSUER, KeyMismatch, record_issuer
from agent_login.endpoints import origin
from agent_login.lock import refresh_lock
from agent_login.store import Store, read_record_strict


def adopt_address(*, store: Store, service: str, agent: str, base_url: str, service_url: str) -> int:
    if origin(base_url) != BUILTIN_ISSUER:
        raise KeyMismatch("--adopt-address is only for keys from the default sign-in server")
    path = store.path_for(service=service, agent=agent)
    missing = f"agent-login: there is no stored key for {service} / {agent}"
    if not path.exists():
        print(missing, file=sys.stderr)
        return 1
    with refresh_lock(path):
        record = read_record_strict(path, expect_agent=agent)
        if record is None:
            print(missing, file=sys.stderr)
            return 1
        if record_issuer(record) != BUILTIN_ISSUER:
            raise KeyMismatch(WRONG_ISSUER)
        if record.get("resource"):
            raise KeyMismatch("this key already has a service address, and it is never changed")
        record.update(issuer=BUILTIN_ISSUER, resource=origin(service_url))
        store.write(service=service, agent=agent, record=record)
    print(f"recorded {origin(service_url)} on the key for {service} / {agent}. Nothing was sent.")
    return 0
