"""Allow ``python -m module_verification``."""

from module_verification.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
