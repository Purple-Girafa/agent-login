"""Property tests: a broken or hostile server, and secrets in output.

Expected values follow from how each input is built. ``event`` marks the branch
a sample reaches (``pytest --hypothesis-show-statistics``).
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import tempfile

from hypothesis import event, example, given
from hypothesis import strategies as st

from agent_login.cli import main
from agent_login.mcp_bridge import BridgeError, McpBridge, McpHttp, UpstreamAnswer, run_bridge
from agent_login.store import Store

URL = "https://tools.mcp.purplegirafa.com/mcp"
SIGNIN = "https://login.purplegirafa.com"


# -- the event stream -------------------------------------------------------


class Chunks:
    """A response body that arrives in the given pieces."""

    def __init__(self, data: bytes, sizes: list[int]) -> None:
        self.data, self.sizes = data, list(sizes)

    def read1(self, limit: int) -> bytes:
        size = min(limit, self.sizes.pop(0) if self.sizes else len(self.data))
        out, self.data = self.data[:size], self.data[size:]
        return out


_TEXT = st.text(st.characters(blacklist_categories=["Cs"]), max_size=12)
_IDS = st.one_of(st.integers(0, 3), st.sampled_from(["0", "1", "a"]))


@st.composite
def streams(draw):
    """(bytes, chunk sizes, wanted id, the frame that answers it or None)."""
    wanted = draw(_IDS)
    other = draw(_IDS.filter(lambda i: type(i) is not type(wanted) or i != wanted))
    # Values that compare equal (True == 1 == 1.0) or read the same ("1" and 1).
    looks = [True, 1.0, "1"] if wanted == 1 else [str(wanted), float(wanted)] if type(wanted) is int else [1]
    look_alike = draw(st.sampled_from(looks))
    events, answer = [], None
    for index, kind in enumerate(
        draw(st.lists(st.sampled_from(["answer", "other", "alike", "request", "junk", "comment"]), max_size=6))
    ):
        marker = {"n": index, "text": draw(_TEXT)}
        if kind == "comment":
            events.append([": keep-alive"])
            continue
        if kind == "junk":
            events.append(["data: " + draw(st.sampled_from(["{", "not json", "[1]", '"x"', "null"]))])
            continue
        frame = {"jsonrpc": "2.0", "id": {"other": other, "alike": look_alike}.get(kind, wanted), "result": marker}
        if kind == "request":
            frame = {"jsonrpc": "2.0", "id": wanted, "method": "ping"}
        if kind == "answer" and answer is None:
            answer = frame
        body = json.dumps(frame, indent=draw(st.sampled_from([None, 1])))
        events.append(["event: message"] + ["data: " + line for line in body.split("\n")])
    newline = draw(st.sampled_from(["\n", "\r\n"]))
    data = "".join(newline.join(lines) + newline + newline for lines in events).encode("utf-8")
    return data, draw(st.lists(st.integers(1, 40), max_size=30)), wanted, answer


@given(streams())
def test_the_stream_yields_the_first_answer_to_this_request_however_it_is_cut(case) -> None:
    data, sizes, wanted, answer = case
    event(f"has an answer={answer is not None}")
    frame = McpHttp(URL)._read_sse(Chunks(data, sizes), deadline=float("inf"), match_id=wanted)
    assert frame == answer


@given(st.binary(max_size=300), st.lists(st.integers(1, 20), max_size=20))
def test_garbage_in_the_stream_is_never_an_answer(data, sizes) -> None:
    frame = McpHttp(URL)._read_sse(Chunks(b"data: \xff\xfe" + data, sizes), deadline=float("inf"), match_id=7)
    assert frame is None or (type(frame["id"]) is int and frame["id"] == 7)


@given(st.integers(0, 64), st.integers(1, 40))
def test_an_oversize_stream_stops_with_a_bounded_error(cap, chunk) -> None:
    http = McpHttp(URL, max_body_bytes=cap)
    data = b": " + b"x" * (cap + 100)
    try:
        http._read_sse(Chunks(data, [chunk] * len(data)), deadline=float("inf"), match_id=1)
    except BridgeError:
        return
    raise AssertionError("an oversize stream was read to the end")


# -- whatever the service answers, the request gets one answer -------------


def bridge_with_key(root: str, token: str) -> McpBridge:
    store = Store(root=pathlib.Path(root))
    record = {"service": "tools", "agent": "atlas", "access_token": token, "expires_at": None}
    store.write(service="tools", agent="atlas", record=record)
    return McpBridge(service="tools", agent="atlas", url=URL, store=store, transport=None)


_BODIES = st.one_of(
    st.binary(max_size=80),
    st.sampled_from([b"", b"{", b"null", b"[]", b'{"id": 1}', b'{"id": "1", "result": {}}', b"\xff\xfe"]),
)
_TYPES = st.sampled_from(["application/json", "text/event-stream", "text/html", ""])
_SECRET = st.from_regex(r"sk-[A-Za-z0-9]{24}", fullmatch=True)


@given(st.integers(100, 599), _TYPES, _BODIES, st.booleans(), _SECRET)
@example(200, "application/json", b"\xff\xfe\x00", False, "sk-" + "a" * 24)
def test_every_request_gets_one_answer_with_its_id_and_no_key(status, ctype, body, echo, token) -> None:
    if echo:  # a server that quotes the key back
        body = body + token.encode()
    message = {"jsonrpc": "2.0", "id": 41, "method": "tools/list"}
    with tempfile.TemporaryDirectory() as root:
        bridge = bridge_with_key(root, token)
        bridge._send = lambda *_: UpstreamAnswer(status, {"Content-Type": ctype, "WWW-Authenticate": token}, body)
        answer = bridge.process(message)
    event("2xx" if 200 <= status < 300 else "401" if status == 401 else "other status")
    assert answer["id"] == 41
    assert "error" in answer
    assert token not in json.dumps(answer)


@given(st.sampled_from([OSError, ValueError, KeyError, RuntimeError, UnicodeError]), _SECRET)
def test_a_failing_send_never_puts_the_exception_text_in_the_answer(kind, token) -> None:
    with tempfile.TemporaryDirectory() as root:
        bridge = bridge_with_key(root, token)

        def fail(*_):
            raise kind(token)

        bridge._send = fail
        answer = bridge.process({"jsonrpc": "2.0", "id": 5, "method": "x"})
    assert answer["id"] == 5 and token not in json.dumps(answer)


@given(st.lists(st.one_of(_TEXT, st.sampled_from(["{}", "[1]", "null", '{"id": 1}', "NaN"])), max_size=6))
def test_no_input_line_stops_the_bridge(lines) -> None:
    out, err = io.StringIO(), io.StringIO()
    with tempfile.TemporaryDirectory() as root:  # no key stored: nothing is sent
        code = run_bridge(
            service="tools",
            agent="atlas",
            url=URL,
            store=Store(root=pathlib.Path(root)),
            stdin=io.StringIO("\n".join(lines)),
            stdout=out,
            stderr=err,
        )
    assert code == 0
    for line in out.getvalue().splitlines():
        assert json.loads(line)["error"]


# -- secrets and the terminal ------------------------------------------------


class Server:
    def __init__(self, *answers) -> None:
        self.answers = list(answers)

    def post_form(self, url, form):
        return self.answers.pop(0) if self.answers else (400, {"error": "access_denied"})


@given(
    st.sampled_from(["models", "tools", "knowledge", "messaging"]),
    st.sampled_from(["approved", "denied", "expired", "gateway error first", "bad request", "broken token"]),
    st.lists(_SECRET, min_size=3, max_size=3, unique=True),
)
def test_no_key_or_device_code_is_ever_printed(service, outcome, secrets) -> None:
    access, refresh, device = secrets
    start = {
        "device_code": device,
        "user_code": "ABCD-EFGH",
        "verification_uri": f"{SIGNIN}/device",
        "expires_in": 600,
        "interval": 5,
    }
    key = {"access_token": access, "refresh_token": refresh, "token_type": "Bearer", "expires_in": 3600}
    polls = {
        "approved": [(200, key)],
        "denied": [(400, {"error": "access_denied", "access_token": access})],
        "expired": [(400, {"error": "expired_token", "refresh_token": refresh})],
        "gateway error first": [(502, {"echo": device}), (200, key)],
        "bad request": [(400, {"error": "invalid_request", "echo": [access, device]})],
        "broken token": [(200, {"access_token": [access], "refresh_token": refresh})],
    }[outcome]
    out, err = io.StringIO(), io.StringIO()
    with tempfile.TemporaryDirectory() as root, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(
            [service, "--agent", "atlas", "--home", root],
            transport=Server((200, start), *polls),
            sleep=lambda _: None,
            clock=lambda: 0.0,
            now=lambda: 1000.0,
        )
    ok = outcome in ("approved", "gateway error first")
    event(f"{service} stored={ok}")
    assert (code == 0) is ok, err.getvalue()
    printed = out.getvalue() + err.getvalue()
    for secret in secrets:
        assert secret not in printed
