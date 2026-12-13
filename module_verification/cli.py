"""Read-only, offline Module 4 command-line interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from module_verification.core.pipeline import verify
from module_verification.input.loader import InputError
from module_verification.reporting.json_reporter import ReportWriteError, write_reports


def main(argv: Sequence[str] | None = None) -> int:
    """Verify existing local files without execution or network access."""
    parser = argparse.ArgumentParser(description="Offline Module 4 evidence verification")
    subparsers = parser.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser("run")
    run.add_argument("--candidates", type=Path, required=True)
    run.add_argument("--plans", type=Path, required=True)
    run.add_argument("--traces", type=Path, required=True)
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--markdown", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = verify(args.candidates, args.plans, args.traces)
        write_reports(
            report,
            args.output,
            args.markdown,
            input_paths=(args.candidates, args.plans, args.traces),
        )
    except (InputError, ReportWriteError) as exc:
        print(f"module4: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    except ValidationError:
        print("module4: ValidationError: invalid report contract", file=sys.stderr)
        return 2
    except OSError:
        print("module4: file operation failed", file=sys.stderr)
        return 2
    print(f"module4: {report.summary.model_dump()}; output={args.output}")
    return 0
