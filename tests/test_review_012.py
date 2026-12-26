"""Inputs that stopped the tool, or reached the terminal unfiltered."""

from __future__ import annotations

import io
import json
import pathlib
import tempfile

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from agent_login import device_flow
from agent_login.device_flow import DeviceFlowError, Token
from agent_login.mcp_bridge import McpHttp, UpstreamAnswer, run_bridge
from agent_login.store import Store

URL = "https://tools.mcp.purplegirafa.com/mcp"
DEEP = "[" * 992 + "]" * 992
ASCII_ESC = "\x1b"


def serve(data: bytes, answer: bytes | None = None) -> list[dict]:
    """Run the bridge over raw stdin bytes; the service answers ``answer``."""
    out = io.StringIO()
    with tempfile.TemporaryDirectory() as root:
        store = Store(root=pathlib.Path(root))
        if answer is not None:
            record = {"service": "tools", "agent": "atlas", "access_token": "k" * 20, "expires_at": None}
            store.write(service="tools", agent="atlas", record=record)

        class Service:
            def post_form(self, url, form):
                raise AssertionError("no sign-in here")

        from agent_login import mcp_bridge

        real = mcp_bridge.McpBridge._send
        mcp_bridge.McpBridge._send = lambda *_: UpstreamAnswer(200, {"Content-Type": "application/json"}, answer)
        try:
            code = run_bridge(
                service="tools",
                agent="atlas",
                url=URL,
                store=store,
                transport=Service(),
                stdin=io.TextIOWrapper(io.BytesIO(data), encoding="utf-8"),
                stdout=out,
                stderr=io.StringIO(),
            )
        finally:
            mcp_bridge.McpBridge._send = real
    assert code == 0
    return [json.loads(line) for line in out.getvalue().splitlines()]


@given(st.lists(st.binary(max_size=20).map(lambda b: b.replace(b"\n", b"").replace(b"\r", b"")), max_size=5))
@example([b"\xff\xfe", b"{}"])
def test_no_bytes_on_stdin_stop_the_bridge(lines) -> None:
    last = json.dumps({"jsonrpc": "2.0", "id": "last", "method": "ping"}).encode()
    answers = serve(b"\n".join([*lines, last]) + b"\n")
    assert answers[-1]["id"] == "last"


@pytest.mark.parametrize("bad", [DEEP, "[1]", "{}", "true", "1e999"])
def test_an_id_that_is_not_a_string_number_or_null_gets_a_null_id_error(bad) -> None:
    data = f'{{"jsonrpc":"2.0","id":{bad},"method":"ping"}}\n'.encode()
    (answer,) = serve(data)
    assert answer["id"] is None and answer["error"]


def test_a_deeply_nested_result_does_not_stop_the_bridge() -> None:
    reply = f'{{"jsonrpc":"2.0","id":1,"result":{DEEP}}}'.encode()
    (answer,) = serve(b'{"jsonrpc":"2.0","id":1,"method":"x"}\n', answer=reply)
    assert answer["id"] == 1


def test_a_deeply_nested_event_is_not_an_answer() -> None:
    body = io.BytesIO(b"data: " + b"[" * 100_000 + b"\n\n")
    assert McpHttp(URL)._read_sse(body, deadline=float("inf"), match_id=1) is None


def test_a_nested_sign_in_reply_is_a_plain_error() -> None:
    with pytest.raises(DeviceFlowError):
        device_flow._parse(b"[" * 100_000)


@pytest.mark.parametrize("seconds", [float("inf"), float("-inf"), 1e300, 10**400])
def test_an_impossible_lifetime_is_refused(seconds) -> None:
    with pytest.raises(DeviceFlowError):
        Token.from_payload({"access_token": "t", "token_type": "Bearer", "expires_in": seconds})


@pytest.mark.parametrize("key", [None, "", 7, True, ["t"], {"t": 1}])
def test_the_key_must_be_a_non_empty_string(key) -> None:
    with pytest.raises(DeviceFlowError):
        Token.from_payload({"access_token": key, "token_type": "Bearer"})


class Answers:
    def __init__(self, status, payload) -> None:
        self.reply = (status, payload)

    def post_form(self, url, form):
        return self.reply


@given(st.text(max_size=20), st.text(max_size=20))
@example(f"{ASCII_ESC}[2J", "\r\n")
def test_a_refusal_text_reaches_the_terminal_without_control_characters_or_secrets(before, after) -> None:
    secret = "rt-" + "x" * 20  # made at run time, so no scanner takes it for a real one
    split = secret[:5] + ASCII_ESC + secret[5:]
    payload = {"error": "invalid_request", "error_description": f"{before}{secret}{after}{split}"}
    with pytest.raises(DeviceFlowError) as refused:
        device_flow.refresh_access_token(
            Answers(400, payload), base_url="https://page.test", client_id="agent-login", refresh_token=secret
        )
    message = str(refused.value)
    assert secret not in message and message.isprintable()


@given(st.text(min_size=1, max_size=20))
@example(f"AB{ASCII_ESC}[31mCD\n")
def test_the_code_and_address_shown_to_the_person_are_printable(noise) -> None:
    payload = {
        "device_code": "d" * 20,
        "user_code": "AB" + noise,
        "verification_uri": "https://page.test/device" + noise,
        "verification_uri_complete": "https://page.test/device?c=1" + noise,
        "expires_in": 600,
        "interval": 5,
    }
    device = device_flow.request_device_authorization(
        Answers(200, payload), base_url="https://page.test", client_id="agent-login", service="tools"
    )
    for shown in (device.user_code, device.verification_uri, device.verification_uri_complete):
        assert shown.isprintable()


# Plain tests, not ``@example``: Hypothesis moves the recursion limit around a
# sample, and Python 3.9 then aborts the whole test run on these.
def test_a_line_nested_past_the_parser_gets_an_answer_and_the_next_one_too() -> None:
    first, second = serve(b"[" * 100_000 + b'\n{"jsonrpc":"2.0","id":2,"method":"x"}\n')
    assert first["id"] is None and second["id"] == 2


def test_a_reply_nested_past_the_parser_is_a_plain_error() -> None:
    (answer,) = serve(b'{"jsonrpc":"2.0","id":1,"method":"x"}\n', answer=b"[" * 100_000)
    assert answer["id"] == 1 and answer["error"]
