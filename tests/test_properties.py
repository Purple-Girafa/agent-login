"""Property tests: where a key may be sent, and what a broken server can do.

Every expected value comes from literals in this file or from how the input was
built, never from the module's own tables. ``event`` marks the branch each
sample reaches (``pytest --hypothesis-show-statistics``). In CI, Hypothesis
loads its ``ci`` profile by itself (derandomized, no database).
"""

from __future__ import annotations

import os
from unittest import mock

import pytest
from hypothesis import event, example, given
from hypothesis import strategies as st

from agent_login.binding import KeyMismatch, check_binding
from agent_login.endpoints import EndpointError, listed_hosts, pinned_url

BUILTIN = {
    "signin": {"login.purplegirafa.com"},
    "mcp": {"tools.mcp.purplegirafa.com", "kb.mcp.purplegirafa.com"},
    "gateway": {"gateway.purplegirafa.com"},
}
ROLES = sorted(BUILTIN)
OWN = {"signin": "login.example.test", "mcp": "mcp.example.test", "gateway": "gw.example.test"}
LISTED = ",".join(f"{role}={host}" for role, host in OWN.items())


def listing(value: str):
    return mock.patch.dict(os.environ, {"AGENT_LOGIN_ALLOWED_HOSTS": value})


# -- where a key may be sent ----------------------------------------------

_KNOWN_HOSTS = sorted({host for hosts in BUILTIN.values() for host in hosts} | set(OWN.values()))
_HOSTS = st.one_of(
    st.sampled_from(_KNOWN_HOSTS),
    st.sampled_from(_KNOWN_HOSTS).map(str.upper),
    st.sampled_from(_KNOWN_HOSTS).map(lambda h: h + "."),
    st.sampled_from(_KNOWN_HOSTS).map(lambda h: "evil-" + h),
    st.sampled_from(_KNOWN_HOSTS).map(lambda h: "sub." + h),
    st.sampled_from(_KNOWN_HOSTS).map(lambda h: h + ".attacker.test"),
    st.sampled_from(["purplegirafa.com", "example.test", "attacker.test", "127.0.0.1", ""]),
)
_SCHEMES = st.sampled_from(["https", "https", "https", "HTTPS", "http", "ftp", "wss"])
_USERINFO = st.sampled_from(["", "", "", "user@", "user:pw@", "login.purplegirafa.com@", "@"])
_PORTS = st.sampled_from(["", "", ":443", ":8443", ":x", ":99999"])
_PATHS = st.sampled_from(["", "/", "/mcp", "/a?b=c#d", "/@login.purplegirafa.com"])
_JUNK = st.sampled_from(["", "", "", "", " ", "\\", "\n", "\t", "\x00", "\u00e9", "\uff0e"])


# (scheme, userinfo, port, junk): half the samples are well formed, so both verdicts are reached.
_WELL_FORMED = st.tuples(st.sampled_from(["https", "HTTPS"]), st.just(""), st.sampled_from(["", ":443"]), st.just(""))
_ANYTHING = st.tuples(_SCHEMES, _USERINFO, _PORTS, _JUNK)


@given(
    st.one_of(_WELL_FORMED, _ANYTHING),
    _HOSTS,
    _PATHS,
    st.integers(0, 80),
    st.sampled_from(ROLES),
    st.booleans(),
)
def test_a_url_is_accepted_only_for_a_plain_https_host_of_its_role(shape, host, path, at, role, listed) -> None:
    scheme, userinfo, port, junk = shape
    url = f"{scheme}://{userinfo}{host}{port}{path}"
    at = min(at, len(url))
    url = url[:at] + junk + url[at:]
    allowed = BUILTIN[role] | ({OWN[role]} if listed else set())
    expected = (
        junk == ""
        and scheme.lower() == "https"
        and userinfo == ""
        and port not in (":x", ":99999")
        and host.lower().rstrip(".") in allowed
    )
    event(f"accepted={expected}")
    with listing(LISTED if listed else ""):
        if expected:
            assert pinned_url(url, role, "the url") == url
        else:
            with pytest.raises(EndpointError):
                pinned_url(url, role, "the url")


# What each fault does to a good URL. One at a time: with several at once another
# fault hides a missing check.
_FAULTS = {
    "none": lambda host: f"https://{host}/a",
    "scheme": lambda host: f"http://{host}/a",
    "userinfo": lambda host: f"https://user@{host}/a",
    "port": lambda host: f"https://{host}:x/a",
    "space": lambda host: f"https://{host}/a b",
    "control": lambda host: f"https://{host}/a\nb",
    "backslash": lambda host: f"https://{host}/a\\b",
    "non-ascii": lambda host: f"https://{host}/\u00e9",
    "other host": lambda host: f"https://evil-{host}/a",
}


@pytest.mark.parametrize("fault", sorted(_FAULTS))
@given(st.sampled_from(ROLES), st.data())
def test_one_fault_in_a_good_url_is_enough_to_refuse_it(fault, role, data) -> None:
    host = data.draw(st.sampled_from(sorted(BUILTIN[role])))
    url = _FAULTS[fault](host)
    with listing(""):
        if fault == "none":
            assert pinned_url(url, role, "the url") == url
        else:
            with pytest.raises(EndpointError):
                pinned_url(url, role, "the url")


@given(
    st.one_of(
        st.text(max_size=60),
        st.tuples(st.sampled_from(_KNOWN_HOSTS), st.text(max_size=12)).map("".join),
    ),
    st.sampled_from(ROLES),
)
@example("https://login.purplegirafa.com\\@attacker.test", "signin")
@example("https://[login.purplegirafa.com", "signin")
def test_any_text_is_either_refused_or_points_at_a_known_host(text, role) -> None:
    with listing(""):
        for url in (text, "https://" + text):
            try:
                pinned_url(url, role, "the url")
            except EndpointError:
                event("refused")
                continue
            event("accepted")
            rest = url.split("://", 1)[1]
            authority = rest.split("/")[0].split("?")[0].split("#")[0].lower()
            assert authority.split(":")[0].rstrip(".") in BUILTIN[role]


_NAMES = st.from_regex(r"[a-z][a-z0-9]{0,6}(\.[a-z][a-z0-9]{0,6}){0,2}", fullmatch=True)
_BAD_ENTRIES = [
    "signin=*.example.test",
    "signin=https://a.test",
    "mcp=a.test:443",
    "mcp=a.test/mcp",
    "evil=a.test",
    "signin=.",
    "a.test",
    "gateway=a b",
]


@given(st.lists(st.tuples(st.sampled_from(ROLES), _NAMES), max_size=5))
def test_a_listed_host_counts_for_its_own_role_only(entries) -> None:
    expected = {role: {name for r, name in entries if r == role} for role in ROLES}
    with listing(",".join(f"{role}={name}" for role, name in entries)):
        assert listed_hosts() == expected
        for role, name in entries:
            for other in ROLES:
                event(f"own role={other == role}")
                if name in expected[other]:
                    assert pinned_url(f"https://{name}", other, "the url")
                else:
                    with pytest.raises(EndpointError):
                        pinned_url(f"https://{name}", other, "the url")


@given(st.lists(st.tuples(st.sampled_from(ROLES), _NAMES), max_size=3), st.sampled_from(_BAD_ENTRIES), st.data())
def test_one_bad_entry_refuses_the_whole_list_without_echoing_it(good, bad, data) -> None:
    entries = [f"{role}={name}" for role, name in good]
    entries.insert(data.draw(st.integers(0, len(entries))), bad)
    with listing(",".join(entries)):
        with pytest.raises(EndpointError) as refused:
            listed_hosts()
    assert bad not in str(refused.value)


# -- which server a key belongs to ----------------------------------------

# spelling -> the one origin it means
ORIGINS = {
    "https://login.purplegirafa.com": "signin-builtin",
    "https://LOGIN.purplegirafa.com:443/": "signin-builtin",
    "https://login.example.test": "signin-own",
    "https://login.example.test:8443": "signin-own-port",
    "https://tools.mcp.purplegirafa.com/mcp": "tools-builtin",
    "https://tools.mcp.purplegirafa.com:443/other": "tools-builtin",
    "https://kb.mcp.purplegirafa.com/mcp": "kb-builtin",
    "https://gateway.purplegirafa.com": "gateway-builtin",
    "https://mcp.example.test/mcp": "mcp-own",
}
DEFAULT_OF = {"tools": "tools-builtin", "knowledge": "kb-builtin", "models": "gateway-builtin"}
STORED = {
    "signin-builtin": "https://login.purplegirafa.com",
    "signin-own": "https://login.example.test",
    "signin-own-port": "https://login.example.test:8443",
    "tools-builtin": "https://tools.mcp.purplegirafa.com",
    "kb-builtin": "https://kb.mcp.purplegirafa.com",
    "gateway-builtin": "https://gateway.purplegirafa.com",
    "mcp-own": "https://mcp.example.test",
}
_SIGNINS = [s for s, name in ORIGINS.items() if name.startswith("signin")]
_SERVICE_URLS = [s for s, name in ORIGINS.items() if not name.startswith("signin")]


@given(
    st.sampled_from(["tools", "knowledge", "models", "messaging"]),
    st.sampled_from([None, "signin-builtin", "signin-own", "signin-own-port"]),
    st.sampled_from([None, "tools-builtin", "kb-builtin", "gateway-builtin", "mcp-own"]),
    st.sampled_from(_SIGNINS),
    st.one_of(st.none(), st.sampled_from(_SERVICE_URLS)),
)
def test_a_key_is_used_only_with_the_servers_it_was_issued_for(service, issued, resource, issuer_url, url) -> None:
    record = {}
    if issued:
        record["issuer"] = STORED[issued]
    if resource:
        record["resource"] = STORED[resource]
    signin = ORIGINS[issuer_url]
    if (issued or "signin-builtin") != signin:
        verdict = "another sign-in server"
    elif url is None or service == "messaging":
        verdict = "accepted"
    elif (resource or DEFAULT_OF[service]) != ORIGINS[url]:
        verdict = "another service address"
    elif signin != "signin-builtin" and ORIGINS[url].endswith("-builtin"):
        verdict = "own sign-in with a built-in service"
    else:
        verdict = "accepted"
    event(verdict)
    if verdict == "accepted":
        check_binding(record, service=service, issuer_url=issuer_url, service_url=url)
    else:
        with pytest.raises(KeyMismatch):
            check_binding(record, service=service, issuer_url=issuer_url, service_url=url)
