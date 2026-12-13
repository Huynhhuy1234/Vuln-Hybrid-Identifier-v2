"""`python -m module_sandbox.main` entry point."""

from __future__ import annotations

from collections.abc import Sequence

from module_sandbox.cli import main as cli_main


def main(argv: Sequence[str] | None = None) -> int:
    """Delegate to the Module 3 CLI.

    Args:
        argv: Optional explicit arguments.

    """
    return cli_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
