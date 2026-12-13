"""Dedicated executable entry point for the existing Module 2 CLI."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from pathlib import Path

if __name__ == "__main__" and __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from module_ai_agent.cli import main as cli_main


def main(argv: Sequence[str] | None = None) -> int:
    """Delegate to the established CLI with its flags and exit codes unchanged."""
    return cli_main(list(argv) if argv is not None else None)


if __name__ == "__main__":
    raise SystemExit(main())
