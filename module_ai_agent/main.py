"""Dedicated executable entry point for the existing Module 2 CLI."""

from __future__ import annotations

from collections.abc import Sequence

from module_ai_agent.cli import main as cli_main


def main(argv: Sequence[str] | None = None) -> int:
    """Delegate to the established CLI with its flags and exit codes unchanged."""
    return cli_main(list(argv) if argv is not None else None)


if __name__ == "__main__":
    raise SystemExit(main())
