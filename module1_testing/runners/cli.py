"""Run isolated PHP suites and evaluate Candidate V2 outputs."""

from __future__ import annotations

import argparse
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema.exceptions import ValidationError

from module1_testing.runners.finding_matcher import classify
from module1_testing.runners.ground_truth import CWES, ROOT, load_records, safe_relative
from module1_testing.runners.independence import check_overlap
from module1_testing.runners.manifest_loader import load_sard
from module1_testing.runners.report_generator import write_reports
from module1_testing.runners.result_parser import report_state
from module1_testing.runners.scan_runner import PROJECT_ROOT, scan


def _revision() -> str | None:
    """Read the current revision without changing the repository."""
    result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=PROJECT_ROOT,
                            capture_output=True, text=True, check=False)
    return result.stdout.strip() if result.returncode == 0 else None


def _cases(suite: str) -> tuple[list[dict[str, Any]], Path]:
    """Load the selected suite and its source root."""
    if suite == "sard":
        root = ROOT / "sard" / "samples"
        return load_sard(ROOT / "sard" / "manifest.csv", root), root
    root = ROOT / "synthetic" if suite == "synthetic" else ROOT / "wordpress"
    return load_records(suite), root


def main(argv: list[str] | None = None) -> int:
    """Run manifest-registered cases; return 0, 1 for detection, or 2 for errors."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("synthetic", "sard", "wordpress"), required=True)
    parser.add_argument("--mode", choices=("sast-only", "hybrid", "both"), default="sast-only")
    parser.add_argument("--cwe", choices=sorted(CWES))
    parser.add_argument("--case-id")
    parser.add_argument("--php-model", default="v1")
    parser.add_argument("--models-root", type=Path, default=PROJECT_ROOT / "models")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "results")
    args = parser.parse_args(argv)
    if not args.php_model.isidentifier():
        parser.error("--php-model must be an identifier")
    try:
        records, source_root = _cases(args.suite)
        if args.suite == "sard":
            records = check_overlap(records, args.models_root, args.php_model)
        selected = [r for r in records if (not args.cwe or r["cwe"] == args.cwe)
                    and (not args.case_id or r["id"] == args.case_id)]
        if not selected:
            print("not_evaluated: no registered cases match the selection")
            return 0 if not records else 2
        modes = ("sast-only", "hybrid") if args.mode == "both" else (args.mode,)
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        run_root = args.output_dir.resolve() / args.suite / run_id
        observations: list[dict[str, Any]] = []
        for record in selected:
            case_project = source_root / safe_relative(
                record.get("project_path", record["source_path"])
            )
            if case_project.is_file():
                case_project = case_project.parent
            if not case_project.resolve().is_relative_to(source_root.resolve()):
                raise ValueError("Testcase project escapes suite root")
            source = case_project / safe_relative(record["source_path"])
            if not source.is_file() or not source.resolve().is_relative_to(case_project.resolve()):
                raise ValueError(f"Registered PHP source is missing or unsafe: {record['id']}")
            for mode in modes:
                candidate = run_root / "candidates" / record["id"] / f"{mode}.json"
                result = scan(case_project, candidate, mode, args.php_model, args.models_root)
                report = result["report"]
                state = report_state(report, mode) if report else "execution_failure"
                match = classify(record, report, mode) if report and state in {
                    "complete", "ml_unavailable"
                } else {}
                verdict = match.get("verdict", state) if state == "complete" else state
                observations.append({
                    **record, "mode": mode, "verdict": verdict,
                    "ml_binary": match.get("ml_binary"),
                    "ml_status": report["scan"].get("ml_status", {}).get("php") if report else None,
                    "candidate_json": str(candidate.relative_to(run_root))
                    if candidate.is_file() else None,
                    "match": match, "execution": {k: v for k, v in result.items() if k != "report"},
                    "diagnostics": report["diagnostics"] if report else [],
                    "scan_coverage": report["scan"].get("coverage") if report else None,
                })
        payload = {"suite": args.suite, "mode": args.mode, "php_model": args.php_model,
                   "revision": _revision(), "cases": observations,
                   "limitations": ["Static coverage is partial; ML is binary and method-level.",
                                   "SARD independence is not assumed without evidence."]}
        write_reports(run_root, payload)
        print(f"Reports written to {run_root}")
        if any(row["verdict"] == "execution_failure" for row in observations):
            return 2
        if any(row["verdict"] in {"fn", "fp", "manual_review", "incomplete", "ml_unavailable"}
               for row in observations):
            return 1
        return 0
    except (OSError, ValueError, TypeError, KeyError, ValidationError,
            subprocess.TimeoutExpired) as error:
        print(f"Evaluation failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
