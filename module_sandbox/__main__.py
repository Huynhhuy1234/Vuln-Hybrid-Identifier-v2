"""Allow ``python -m module_sandbox``."""

from module_sandbox.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
