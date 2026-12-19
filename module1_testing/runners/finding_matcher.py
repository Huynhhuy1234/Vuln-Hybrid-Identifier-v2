"""Match sink-level SAST and CWE-agnostic method-level ML separately."""

from __future__ import annotations

from typing import Any


def classify(record: dict[str, Any], report: dict[str, Any], mode: str) -> dict[str, Any]:
    """Classify one completed scan against explicit ground truth.

    Args:
        record: Validated testcase ground truth.
        report: Candidate V2 envelope for the testcase project.
        mode: Requested execution mode.

    Returns:
        Separate SAST and ML judgments, with unmatched warnings retained.
    """
    candidates = [c for c in report["candidates"] if c["language"] == "php"]
    static = [c for c in candidates if any(s["kind"] == "static" for s in c["signals"])]
    ml = [c for c in candidates if any(s["kind"] == "ml" for s in c["signals"])]
    expected = record.get("location") or {}
    source_path = record["source_path"]
    matches = []
    manual = []
    for finding in static:
        anchor = finding["anchor"]
        if anchor["file_path"] != expected.get("file_path", source_path):
            continue
        if record["cwe"] not in {h["cwe"] for h in finding["cwe_hypotheses"]}:
            continue
        if record.get("function") and anchor.get("symbol") != record["function"]:
            continue
        start = expected.get("start_line")
        end = expected.get("end_line")
        if start is not None and end is not None:
            if anchor["end_line"] < start or anchor["start_line"] > end:
                continue
        elif record["label"] == "vulnerable" and not record.get("function"):
            # File-only ground truth is insufficient for exact finding localization.
            manual.append(finding["id"])
            continue
        matches.append(finding["id"])
    is_vulnerable = record["label"] == "vulnerable"
    relevant_static = [c for c in static if c["anchor"]["file_path"] == source_path
                       and record["cwe"] in {h["cwe"] for h in c["cwe_hypotheses"]}]
    if any(c["analysis_status"] == "incomplete" for c in candidates):
        verdict = "incomplete"
    elif is_vulnerable and matches:
        verdict = "tp"
    elif is_vulnerable and manual:
        verdict = "manual_review"
    elif is_vulnerable:
        verdict = "fn"
    elif relevant_static:
        verdict = "fp"
    else:
        verdict = "tn"
    ml_binary = None
    function = record.get("function")
    relevant_ml = [c for c in ml if c["anchor"]["file_path"] == source_path
                   and c["anchor"].get("symbol") == function]
    if (mode == "hybrid" and report["scan"].get("ml_status", {}).get("php") == "available"
            and function and function != "<top-level>"):
        # A method warning is a binary signal only; it cannot confirm this CWE or sink.
        ml_binary = (("tp" if is_vulnerable else "fp") if relevant_ml
                     else ("fn" if is_vulnerable else "tn"))
    return {
        "verdict": verdict, "matched_ids": sorted(set(matches)),
        "manual_review_ids": sorted(set(manual)),
        "unmatched_static_ids": sorted({c["id"] for c in static} - set(matches)),
        "ml_ids": sorted({c["id"] for c in ml}),
        "relevant_ml_ids": sorted({c["id"] for c in relevant_ml}),
        "ml_binary": ml_binary,
        "observed_candidates": candidates,
    }
