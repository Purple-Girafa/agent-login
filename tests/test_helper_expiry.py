"""The helper records the lifetime the SERVER granted, not a number of its own.

The record's window is exactly ``expires_in`` from the response, and a response
that says the key is already dead is refused rather than stored.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from agent_login.device_flow import DeviceFlowError, Token
from agent_login.store import Store

WEEK = 7 * 24 * 3600
ACCESS = "fake-access-value"
REFRESH = "fake-refresh-value"


def _payload(**overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "access_token": ACCESS,
        "token_type": "Bearer",
        "expires_in": WEEK,
        "refresh_token": REFRESH,
        "scope": "models",
    }
    body.update(overrides)
    return body


def test_the_record_carries_the_lifetime_the_response_granted(tmp_path: Path) -> None:
    """On the helper side: a week in, a week recorded."""
    token = Token.from_payload(_payload())
    path = Store(tmp_path).save(service="models", agent="atlas", token=token, now=1_000_000.0)

    record = json.loads(path.read_text())
    assert record["expires_at"] - record["issued_at"] == WEEK
    assert record["issued_at"] == 1_000_000.0
    assert record["refresh_token"] == REFRESH


def test_a_short_lifetime_is_recorded_as_short(tmp_path: Path) -> None:
    """Not a policy of its own: whatever the server says is what is written."""
    token = Token.from_payload(_payload(expires_in=285))
    path = Store(tmp_path).save(service="models", agent="atlas", token=token, now=500.0)

    record = json.loads(path.read_text())
    assert record["expires_at"] - record["issued_at"] == 285


@pytest.mark.parametrize("dead", [0, -1])
def test_a_token_that_arrives_expired_is_refused(dead: int) -> None:
    """Storing it would print "stored" and send the person round the loop again."""
    with pytest.raises(DeviceFlowError, match="already expired"):
        Token.from_payload(_payload(expires_in=dead))


def test_the_record_is_0600_in_a_0700_directory(tmp_path: Path) -> None:
    token = Token.from_payload(_payload())
    root = tmp_path / "state"
    path = Store(root).save(service="models", agent="atlas", token=token, now=1.0)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(root.stat().st_mode) == 0o700


def test_a_record_without_a_refresh_token_still_round_trips(tmp_path: Path) -> None:
    """The old server sent none; the helper must not invent one."""
    body = _payload()
    body["refresh_token"] = None
    token = Token.from_payload(body)
    path = Store(tmp_path).save(service="models", agent="atlas", token=token, now=1.0)

    assert json.loads(path.read_text())["refresh_token"] is None
