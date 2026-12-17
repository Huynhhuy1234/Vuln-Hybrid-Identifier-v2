"""Evidence-preserving finding deduplication."""

from __future__ import annotations

import json

from module_static.core.contracts import Finding


def _identity(finding: Finding) -> tuple[str, str, int, str, str]:
    """Group only signals with an identical location and known CWE."""
    anchor = finding.anchor
    cwe = finding.cwe_hypotheses[0]["cwe"] if finding.cwe_hypotheses else ""
    return (
        finding.language,
        anchor["file_path"],
        anchor["start_line"],
        anchor.get("symbol") or "",
        cwe,
    )


def fuse(findings: list[Finding]) -> list[Finding]:
    """Deduplicate exact static anchors while keeping each signal and evidence."""
    merged: dict[tuple[str, str, int, str, str], Finding] = {}
    for finding in findings:
        key = _identity(finding)
        if not key[-1] or finding.anchor["granularity"] != "sink":
            # A method-level ML result cannot prove that it matches a sink.
            key = (*key[:-1], json.dumps(finding.provenance, sort_keys=True))
        existing = merged.get(key)
        if existing is None:
            merged[key] = finding
            continue
        for attribute in ("signals", "evidence", "paths", "unresolved", "provenance"):
            target = getattr(existing, attribute)
            for item in getattr(finding, attribute):
                if item not in target:
                    target.append(item)
        if finding.analysis_status == "incomplete":
            existing.analysis_status = "incomplete"
        if finding.entry_context is not None and (
            existing.entry_context is None
            or (
                existing.entry_context.get("route") is None
                and finding.entry_context.get("route") is not None
            )
        ):
            existing.entry_context = finding.entry_context
    return [merged[key] for key in sorted(merged)]
