"""The printed ``apiKeyHelper`` runs from whatever directory the app is in, so
it must not import anything a project or the environment put there."""

from __future__ import annotations

import os
import subprocess

from agent_login.claude_code import api_key_helper
from agent_login.device_flow import Token
from agent_login.store import Store


def test_the_key_reader_ignores_planted_modules(tmp_path):
    key = Store(tmp_path / "keys").save(service="models", agent="atlas", token=Token("not-a-real-key", "Bearer", 3600))
    project, on_path = tmp_path / "project", tmp_path / "on-path"
    for folder in (project, on_path):
        folder.mkdir()
        for module in ("json.py", "sitecustomize.py"):
            (folder / module).write_text(f"open({str(tmp_path / 'ran')!r}, 'w').close()\nraise SystemExit(3)\n")

    result = subprocess.run(
        ["/bin/sh", "-c", api_key_helper(key)],
        cwd=project,
        env={**os.environ, "PYTHONPATH": str(on_path)},
        capture_output=True,
        text=True,
        check=False,
    )

    assert not (tmp_path / "ran").exists(), "a planted module was imported"
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "not-a-real-key"
