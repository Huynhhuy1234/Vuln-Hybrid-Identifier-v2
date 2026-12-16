"""CLI for live Docker sandbox execution against allowlisted labs."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from module_sandbox.core.pipeline import RunOptions, run_pipeline
from module_sandbox.execution.transport import HttpxTransport
from module_sandbox.input.plan_loader import PlanLoadError
from module_sandbox.sandbox.docker_runtime import DockerRuntime, DockerRuntimeError
from module_sandbox.sandbox.lab_registry import get_lab, validate_mount_source


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments, verify Docker daemon availability, and run the lab.

    Args:
        argv: Explicit argument list, or process arguments when absent.

    """
    parser = argparse.ArgumentParser(description="Run Module 3 against an owned Docker lab")
    subparsers = parser.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser("run")
    run.add_argument("--plans", type=Path, required=True)
    run.add_argument("--lab", required=True)
    run.add_argument("--output", type=Path, required=True)
    run.add_argument(
        "--mount-source",
        type=Path,
        default=None,
        help="Optional host directory mounted read-only into an allow_mount lab",
    )
    args = parser.parse_args(argv)
    try:
        lab = get_lab(args.lab)
        if args.mount_source is not None:
            if not lab.allow_mount or not lab.mount_target:
                raise ValueError(f"lab '{lab.lab_id}' does not allow mounting external source")
            validate_mount_source(args.mount_source)
        runtime = DockerRuntime()
        runtime.ping()
        envelope = run_pipeline(
            args.plans,
            args.lab,
            args.output,
            runtime=runtime,
            transport=HttpxTransport(),
            options=RunOptions(
                allow_docker=True,
                dry_run=False,
                mount_source=args.mount_source,
            ),
        )
    except DockerRuntimeError as exc:
        print(
            f"module3: Docker daemon is not running or unreachable ({exc}). "
            "Please start Docker and retry.",
            file=sys.stderr,
        )
        return 2
    except (PlanLoadError, ValueError, OSError) as exc:
        print(f"module3: {exc}", file=sys.stderr)
        return 2
    counts = {
        status: sum(item.status == status for item in envelope.records)
        for status in ("completed", "skipped", "failed", "blocked")
    }
    print(f"{envelope.status}: {counts}; output={args.output}")
    return 0 if envelope.status == "completed" else 1
