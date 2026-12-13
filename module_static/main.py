"""Executable entry point for the Module 1 static analyzer CLI."""

from __future__ import annotations

import sys
from collections.abc import Sequence
from pathlib import Path

if __name__ == "__main__" and __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from module_static.cli import main as cli_main


def main(argv: Sequence[str] | None = None) -> int:
    """Delegate to the Module 1 CLI."""
    return cli_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
