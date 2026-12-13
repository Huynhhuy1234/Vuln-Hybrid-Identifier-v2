"""Allow ``python -m module_static``."""

from module_static.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
