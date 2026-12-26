"""``agent-login``: device-flow sign-in for one service of one agent (RFC 8628).

Stdlib only, Python 3.9 or newer, macOS and Linux.
"""

from __future__ import annotations

__all__ = ["SERVICES", "__version__"]

__version__ = "0.1.2"

#: The services a key can be for. One key covers exactly one.
SERVICES: tuple[str, ...] = ("models", "tools", "knowledge", "messaging")
