"""General-purpose thin CLI orchestrator for the 4-stage vulnerability pipeline."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from module_ai_agent import cli as m2_cli
from module_sandbox import cli as m3_cli
from module_static import cli as m1_cli
from module_verification import cli as m4_cli

_STAGE_DISPATCH = {
    "m1": m1_cli.main,
    "m2": m2_cli.main,
    "m3": m3_cli.main,
    "m4": m4_cli.main,
}
_M1_COMPAT_COMMANDS = frozenset({"scan", "capabilities", "languages"})


def _build_parser() -> argparse.ArgumentParser:
    """Build the root orchestrator CLI parser."""
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            "Vuln-Hybrid-Identifier-v2 end-to-end pipeline orchestrator (M1 -> M2 -> M3 -> M4)"
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run = subparsers.add_parser("run", help="Run M1 -> M2 -> M3 -> M4 pipeline end-to-end")
    run.add_argument("--project", type=Path, required=True, help="Target source directory")
    run.add_argument(
        "--out-dir", type=Path, required=True, help="Output directory for stage artifacts"
    )
    run.add_argument(
        "--stop-after",
        choices=("m1", "m2", "m3", "m4"),
        default="m4",
        help="Stop pipeline cleanly after the selected stage (default: m4)",
    )
    # Module 1 options
    run.add_argument("--sast-only", action="store_true", help="Disable Module 1 ML inference")
    run.add_argument("--models-root", type=Path, default=None, help="Module 1 ML models directory")
    run.add_argument(
        "--ml-model",
        action="append",
        default=[],
        metavar="LANGUAGE=VERSION",
        help="Module 1 ML model version override (repeatable)",
    )
    run.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Module 1 glob pattern to exclude (repeatable)",
    )
    run.add_argument("--timeout", type=float, default=None, help="Module 1 scan timeout in seconds")
    run.add_argument(
        "--max-ml-candidates",
        type=int,
        default=None,
        help="Module 1 cap on ML-only candidates per language (default: 100, 0 = unlimited)",
    )
    # Module 2 options
    run.add_argument(
        "--provider",
        choices=("mock", "openai", "gemini"),
        default=None,
        help="Module 2 LLM provider (default: mock, or from --llm-config)",
    )
    run.add_argument("--llm-model", default=None, help="Module 2 LLM model ID")
    run.add_argument(
        "--exploratory",
        action="store_true",
        help="Enable Module 2 exploratory AI hypotheses",
    )
    run.add_argument(
        "--min-request-interval",
        type=float,
        default=None,
        help="Module 2 minimum seconds between live LLM requests including retries (0 = disabled)",
    )
    run.add_argument(
        "--max-requests",
        type=int,
        default=None,
        help="Module 2 hard cap on total live LLM requests per run (0 = unlimited)",
    )
    run.add_argument(
        "--request-timeout",
        type=float,
        default=None,
        help="Module 2 per-request timeout in seconds (0 = provider default)",
    )
    run.add_argument(
        "--llm-config",
        type=Path,
        default=None,
        help="Module 2 optional JSON config file for provider, model, and rate-limit settings",
    )
    # Module 3 options
    run.add_argument(
        "--lab",
        default="php-mini-lab",
        help="Module 3 allowlisted lab ID (default: php-mini-lab)",
    )
    run.add_argument(
        "--mount-source",
        type=Path,
        default=None,
        help="Optional host directory mounted read-only into an allow_mount lab",
    )

    # Delegated stage and Module 1 compatibility subcommands (for --help visibility)
    subparsers.add_parser("m1", help="Delegate directly to Module 1 (module_static) CLI")
    subparsers.add_parser("m2", help="Delegate directly to Module 2 (module_ai_agent) CLI")
    subparsers.add_parser("m3", help="Delegate directly to Module 3 (module_sandbox) CLI")
    subparsers.add_parser("m4", help="Delegate directly to Module 4 (module_verification) CLI")
    subparsers.add_parser("scan", help="Backward-compatible alias for `m1 scan`")
    subparsers.add_parser("capabilities", help="Backward-compatible alias for `m1 capabilities`")
    subparsers.add_parser("languages", help="Backward-compatible alias for `m1 languages`")
    return parser


def _run_pipeline(args: argparse.Namespace) -> int:
    """Chain M1 -> M2 -> M3 -> M4 with fixed artifact paths and fail-fast exit handling."""
    out_dir: Path = args.out_dir
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        print(f"Pipeline error: cannot create output directory {out_dir}: {error}", file=sys.stderr)
        return 2

    candidates_path = out_dir / "candidates.json"
    plans_path = out_dir / "test_plans.json"
    trace_path = out_dir / "execution_trace.json"
    report_json_path = out_dir / "verified_report.json"
    report_md_path = out_dir / "poc_report.md"

    # Stage 1: Static & optional ML scan
    m1_argv = ["scan", "--project", str(args.project), "--output", str(candidates_path)]
    if args.sast_only:
        m1_argv.append("--sast-only")
    if args.models_root is not None:
        m1_argv.extend(["--models-root", str(args.models_root)])
    for model_spec in args.ml_model:
        m1_argv.extend(["--model", model_spec])
    for pattern in args.ignore:
        m1_argv.extend(["--ignore", pattern])
    if args.timeout is not None:
        m1_argv.extend(["--timeout", str(args.timeout)])
    if args.max_ml_candidates is not None:
        m1_argv.extend(["--max-ml-candidates", str(args.max_ml_candidates)])

    code = m1_cli.main(m1_argv)
    if code != 0 or args.stop_after == "m1":
        return code

    # Stage 2: Evidence-grounded reasoning & test planning
    m2_argv = [
        "run",
        "--candidates",
        str(candidates_path),
        "--project",
        str(args.project),
        "--output",
        str(plans_path),
    ]
    if args.provider is not None:
        m2_argv.extend(["--provider", args.provider])
    if args.llm_model is not None:
        m2_argv.extend(["--model", args.llm_model])
    if args.exploratory:
        m2_argv.append("--exploratory")
    if args.min_request_interval is not None:
        m2_argv.extend(["--min-request-interval", str(args.min_request_interval)])
    if args.max_requests is not None:
        m2_argv.extend(["--max-requests", str(args.max_requests)])
    if args.request_timeout is not None:
        m2_argv.extend(["--request-timeout", str(args.request_timeout)])
    if args.llm_config is not None:
        m2_argv.extend(["--llm-config", str(args.llm_config)])

    code = m2_cli.main(m2_argv)
    if code != 0 or args.stop_after == "m2":
        return code

    # Stage 3: Bounded Docker sandbox execution
    m3_argv = [
        "run",
        "--plans",
        str(plans_path),
        "--lab",
        args.lab,
        "--output",
        str(trace_path),
    ]
    mount_source = args.mount_source
    if mount_source is None:
        from module_sandbox.sandbox.lab_registry import get_lab

        try:
            if get_lab(args.lab).allow_mount:
                mount_source = args.project
        except ValueError:
            pass
    if mount_source is not None:
        m3_argv.extend(["--mount-source", str(mount_source)])

    code = m3_cli.main(m3_argv)
    if code != 0 or args.stop_after == "m3":
        return code

    # Stage 4: Offline deterministic verification & reporting
    m4_argv = [
        "run",
        "--candidates",
        str(candidates_path),
        "--plans",
        str(plans_path),
        "--traces",
        str(trace_path),
        "--output",
        str(report_json_path),
        "--markdown",
        str(report_md_path),
    ]
    return m4_cli.main(m4_argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch end-to-end pipeline runs, per-stage delegation, or M1 legacy commands."""
    raw_args = list(sys.argv[1:] if argv is None else argv)
    if raw_args:
        head = raw_args[0]
        if head in _STAGE_DISPATCH:
            return _STAGE_DISPATCH[head](raw_args[1:])
        if head in _M1_COMPAT_COMMANDS:
            return m1_cli.main(raw_args)

    parser = _build_parser()
    args = parser.parse_args(raw_args)
    if args.command == "run":
        return _run_pipeline(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
