"""Write machine-readable and human-readable reports after a real run."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from module1_testing.runners.metrics import calculate


def write_reports(output: Path, payload: dict[str, Any]) -> None:
    """Write JSON, CSV, and Markdown views of actual observations.

    Args:
        output: Unique output directory for one evaluation run.
        payload: Configuration, case observations, and limitations.
    """
    output.mkdir(parents=True, exist_ok=True)
    rows = payload["cases"]
    payload["total_cases"] = len({r["id"] for r in rows})
    payload["mode_executions"] = len(rows)
    payload["cases_executed"] = sum(r["execution"]["returncode"] == 0 for r in rows)
    payload["cases_skipped"] = sum(r["verdict"] in {
        "manual_review", "incomplete", "ml_unavailable", "execution_failure"
    } for r in rows)
    payload["metrics"] = {mode: calculate([r for r in rows if r["mode"] == mode])
                          for mode in sorted({r["mode"] for r in rows})}
    payload["per_cwe"] = {
        mode: {cwe: calculate([r for r in rows if r["mode"] == mode and r["cwe"] == cwe])
               for cwe in sorted({r["cwe"] for r in rows})}
        for mode in payload["metrics"]
    }
    payload["ml_binary_metrics"] = {
        mode: calculate([r for r in rows if r["mode"] == mode], "ml_binary")
        for mode in payload["metrics"] if mode == "hybrid"
    }
    pairs = {}
    for row in rows:
        pairs.setdefault(row["id"], {})[row["mode"]] = row
    comparison = []
    for case_id, pair in pairs.items():
        if "sast-only" not in pair or "hybrid" not in pair:
            continue
        static, hybrid = pair["sast-only"], pair["hybrid"]
        valid = (static["verdict"] in {"tp", "tn", "fp", "fn"}
                 and hybrid["verdict"] in {"tp", "tn", "fp", "fn"}
                 and hybrid["ml_status"] == "available"
                 and hybrid["ml_binary"] is not None)
        static_ids = {c["id"] for c in static["match"].get("observed_candidates", [])}
        hybrid_ids = {c["id"] for c in hybrid["match"].get("observed_candidates", [])}
        comparison.append({"id": case_id, "comparable": valid,
                           "reason": None if valid else (
                               "Incomplete scan, unavailable ML, or no method label"
                           ),
                           "sast_verdict": static["verdict"],
                           "hybrid_verdict": hybrid["verdict"],
                           "hybrid_ml_status": hybrid["ml_status"],
                           "unique_to_sast_ids": sorted(static_ids - hybrid_ids) if valid else [],
                           "unique_to_hybrid_ids": sorted(hybrid_ids - static_ids) if valid else [],
                           "additional_ml_warning_ids": hybrid["match"].get("relevant_ml_ids", [])
                           if valid else [],
                           "additional_ml_matches_binary_label": hybrid.get("ml_binary") == "tp"
                           if valid else None})
    payload["comparison"] = comparison
    payload["false_positives"] = [r["id"] for r in rows if r["verdict"] == "fp"]
    payload["false_negatives"] = [r["id"] for r in rows if r["verdict"] == "fn"]
    payload["unmatched_findings"] = {
        f"{r['id']}:{r['mode']}": r["match"].get("unmatched_static_ids", [])
        for r in rows if r["match"].get("unmatched_static_ids")
    }
    if payload["suite"] == "sard":
        statuses = {r["independence_verified"] for r in rows}
        payload["evaluation_role"] = (
            "independent" if statuses == {"yes"} else
            "regression_or_exploratory" if "no" in statuses else "exploratory_unverified"
        )
        payload["independent_metrics"] = {
            mode: calculate([r for r in rows if r["mode"] == mode
                             and r["independence_verified"] == "yes"])
            for mode in payload["metrics"]
        }
    (output / "report.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8")
    with (output / "cases.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["id", "suite", "mode", "cwe", "label",
                                                      "verdict", "ml_binary", "ml_status",
                                                      "independence_verified", "candidate_json"])
        writer.writeheader()
        for row in rows:
            writer.writerow({name: row.get(name) for name in writer.fieldnames})
    lines = [f"# {payload['suite']} evaluation", "", "Actual observations from this run.", "",
             f"Revision: {payload.get('revision') or 'unknown'}", "",
             f"Cases: {len(rows)} mode executions", ""]
    for mode, metrics in payload["metrics"].items():
        lines.extend([f"## {mode}", "", "```json", json.dumps(metrics, indent=2), "```", ""])
        lines.extend(["| CWE | TP | FP | FN | TN | Evaluated |",
                      "| --- | ---: | ---: | ---: | ---: | ---: |"])
        for cwe, values in payload["per_cwe"][mode].items():
            lines.append(f"| {cwe} | {values['tp']} | {values['fp']} | {values['fn']} | "
                         f"{values['tn']} | {values['evaluated']} |")
        lines.append("")
    if comparison:
        lines.extend(["## Mode comparison", "",
                      "Only rows with complete SAST scans and applicable ML are comparable.", "",
                      "| ID | Comparable | SAST | Hybrid | Added method warnings |",
                      "| --- | --- | --- | --- | ---: |"])
        for item in comparison:
            lines.append(f"| {item['id']} | {item['comparable']} | {item['sast_verdict']} | "
                         f"{item['hybrid_verdict']} | {len(item['additional_ml_warning_ids'])} |")
        lines.append("")
    lines.extend(["## Case outcomes", "", "| ID | Mode | CWE | Label | Verdict | ML |",
                  "| --- | --- | --- | --- | --- | --- |"])
    for row in rows:
        lines.append(f"| {row['id']} | {row['mode']} | {row['cwe']} | {row['label']} | "
                     f"{row['verdict']} | {row.get('ml_binary') or row.get('ml_status') or '-'} |")
    lines.extend(["", "Review report.json for diagnostics, candidates, unmatched findings, "
                  "and ground-truth independence evidence."])
    lines.extend(["", "## Known limitations", ""])
    lines.extend(f"- {item}" for item in payload["limitations"])
    (output / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
