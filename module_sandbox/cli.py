"""Safe CLI for dry run validation and explicitly opted in Docker runs."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from module_sandbox.core.pipeline import RunOptions, run_pipeline
from module_sandbox.execution.transport import HttpxTransport
from module_sandbox.input.plan_loader import PlanLoadError
from module_sandbox.sandbox.docker_runtime import DockerRuntime, DockerRuntimeError


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments, execute the safe mode, and return an exit code.

    Args:
        argv: Explicit argument list, or process arguments when absent.

    """
    parser = argparse.ArgumentParser(description="Run Module 3 against an owned lab")
    subparsers = parser.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser("run")
    run.add_argument("--plans", type=Path, required=True)
    run.add_argument("--lab", required=True)
    run.add_argument("--output", type=Path, required=True)
    gate = run.add_mutually_exclusive_group()
    gate.add_argument("--dry-run", action="store_true")
    gate.add_argument("--allow-docker", action="store_true")
    args = parser.parse_args(argv)
    live = args.allow_docker
    try:
        envelope = run_pipeline(
            args.plans,
            args.lab,
            args.output,
            runtime=DockerRuntime() if live else None,
            transport=HttpxTransport() if live else None,
            options=RunOptions(allow_docker=live, dry_run=not live),
        )
    except (PlanLoadError, DockerRuntimeError, ValueError, OSError) as exc:
        print(f"module3: {exc}", file=sys.stderr)
        return 2
    counts = {
        status: sum(item.status == status for item in envelope.records)
        for status in ("completed", "skipped", "failed", "blocked")
    }
    print(f"{envelope.status}: {counts}; output={args.output}")
    return 0 if envelope.status == "completed" else 1
