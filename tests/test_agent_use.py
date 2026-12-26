"""What an agent running this as a background command depends on."""

from __future__ import annotations

import io
import sys

from agent_login.cli import main
from agent_login.device_flow import TransportTimeout


class Screen(io.StringIO):
    """Remembers what had been flushed, which is all a reader of a pipe can see."""

    flushed = ""

    def flush(self) -> None:
        self.flushed = self.getvalue()


def test_the_link_and_code_are_flushed_before_the_wait(tmp_path, monkeypatch):
    screen = Screen()
    monkeypatch.setattr(sys, "stdout", screen)
    seen_at_first_poll = []

    class Page:
        def post_form(self, url, form):
            if url.endswith("/oauth/device_authorization"):
                return 200, {
                    "device_code": "d",
                    "user_code": "ABCD-EFGH",
                    "verification_uri": "https://login.purplegirafa.com/",
                    "expires_in": 600,
                    "interval": 5,
                }
            seen_at_first_poll.append(screen.flushed)
            return 200, {"access_token": "t", "token_type": "Bearer", "expires_in": 3600}

    assert main(["models", "--agent", "atlas", "--home", str(tmp_path)], transport=Page()) == 0
    assert "ABCD-EFGH" in seen_at_first_poll[0]
    assert "https://login.purplegirafa.com/" in seen_at_first_poll[0]


def test_a_timeout_on_the_first_request_is_one_clean_line(tmp_path, capsys):
    class Page:
        def post_form(self, url, form):
            raise TransportTimeout("the token request timed out")

    assert main(["models", "--agent", "atlas", "--home", str(tmp_path)], transport=Page()) == 1
    assert capsys.readouterr().err == "agent-login: the page is unreachable, try again\n"
