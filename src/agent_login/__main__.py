"""``python -m agent_login`` — the same entry point as the console script."""

from __future__ import annotations

import sys

from agent_login.cli import main

if __name__ == "__main__":
    sys.exit(main())
