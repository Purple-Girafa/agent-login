"""The helper on the other side of a never-expiring key.

The token response for a never key carries NO expires_in (RFC 6749: the field
describes the access token's lifetime, and this one has none). The helper must
accept its absence, store the key as never expiring, and never send the person
round a refresh loop for a key that cannot expire.
"""

from __future__ import annotations

import pytest

from agent_login.device_flow import DeviceFlowError, Token
from agent_login.store import Store, is_fresh

NEVER_TOKEN = "never-token-value"
DATED_TOKEN = "dated-token-value"
REFRESH_VALUE = "refresh-value"


def test_a_token_response_without_expires_in_is_accepted() -> None:
    """The never key's answer: access_token, token_type, refresh_token, scope -
    and no expires_in. That is a valid RFC 6749 response for a key with no
    stated lifetime."""
    token = Token.from_payload(
        {
            "access_token": NEVER_TOKEN,
            "token_type": "Bearer",
            "refresh_token": REFRESH_VALUE,
            "scope": "models",
        }
    )
    assert token.access_token == NEVER_TOKEN
    assert token.expires_in is None
    assert token.refresh_token == REFRESH_VALUE


def test_a_token_response_with_expires_in_still_works() -> None:
    token = Token.from_payload(
        {
            "access_token": DATED_TOKEN,
            "token_type": "Bearer",
            "expires_in": 604800,
        }
    )
    assert token.expires_in == 604800


def test_a_zero_or_negative_expires_in_is_still_refused() -> None:
    """The existing rule stands: a token that arrives already expired is not a
    key. Only the ABSENCE of the field means never."""
    with pytest.raises(DeviceFlowError):
        Token.from_payload({"access_token": NEVER_TOKEN, "token_type": "Bearer", "expires_in": 0})


def test_a_never_record_is_stored_and_reads_as_fresh(tmp_path) -> None:
    """The stored record carries expires_at null, and is_fresh says yes without
    any arithmetic - the key never expires, so it never needs a refresh."""
    store = Store(root=tmp_path)
    token = Token.from_payload({"access_token": NEVER_TOKEN, "token_type": "Bearer"})
    path = store.save(service="models", agent="atlas", token=token, now=1000.0)
    record = store.load(service="models", agent="atlas")
    assert record is not None
    assert record["expires_at"] is None
    # Fresh a year later, and with no leeway at all: nothing to expire.
    assert is_fresh(record, leeway=0.0, now=1000.0 + 365 * 86400)
    assert path.exists()


def test_a_dated_record_still_expires_as_before(tmp_path) -> None:
    store = Store(root=tmp_path)
    token = Token.from_payload({"access_token": DATED_TOKEN, "token_type": "Bearer", "expires_in": 600})
    store.save(service="models", agent="atlas", token=token, now=1000.0)
    record = store.load(service="models", agent="atlas")
    assert record is not None
    assert record["expires_at"] == 1600.0
    assert is_fresh(record, leeway=60.0, now=1000.0)
    assert not is_fresh(record, leeway=60.0, now=1000.0 + 600.0)


def test_a_garbage_expires_at_is_still_not_fresh(tmp_path) -> None:
    """A record whose expires_at is neither a number nor null cannot be vouched
    for: the old rule stands for it."""
    store = Store(root=tmp_path)
    store.write(service="models", agent="atlas", record={"expires_at": "soon", "issued_at": 1000.0})
    record = store.load(service="models", agent="atlas")
    assert record is not None
    assert not is_fresh(record, leeway=0.0, now=1000.0)
