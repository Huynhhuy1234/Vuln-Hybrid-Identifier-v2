"""Sanitized Markdown evidence and proof-of-concept report."""

from __future__ import annotations

import html
import re

from module_verification.evidence.normalizer import sanitize_text
from module_verification.reporting.metrics import descriptive_counts
from module_verification.schemas.contracts import VerificationReport

_MARKDOWN_META = re.compile(r"([\\`*_{}\[\]()#+.!|>~-])")
_URL = re.compile(r"(?i)https?://[^\s)]+")


def _safe(value: str | None) -> str:
    """Remove control, secret and Markdown/HTML markup from untrusted labels."""
    if value is None:
        return "unknown"
    single_line = sanitize_text(
        _URL.sub("[redacted-url]", value.replace("\r", " ").replace("\n", " ")), 256
    )
    escaped_markdown = _MARKDOWN_META.sub(r"\\\1", single_line)
    return html.escape(escaped_markdown, quote=False)


def render_markdown(report: VerificationReport) -> str:
    """Render evidence references and limitations without request payloads or logs."""
    metrics = descriptive_counts(report)
    source = report.source
    versions = ", ".join(
        f"{_safe(name)}={_safe(version)}"
        for name, version in sorted(source.source_schema_versions.items())
    )
    hashes = ", ".join(
        f"{_safe(name)}={_safe(digest)}"
        for name, digest in sorted(source.input_file_sha256.items())
    )
    lines = [
        "# Module 4 verification report",
        "",
        f"Run: {_safe(report.verification_run_id)}",
        "",
        "This report correlates existing evidence. A completed HTTP request "
        "is not proof of a security violation.",
        "",
        "## Source provenance",
        "",
        f"Scan ID: {_safe(source.source_scan_id)}; "
        f"execution run ID: {_safe(source.source_execution_run_id)}; "
        f"lab ID: {_safe(source.lab_id)}; image ID: {_safe(source.image_id)}.",
        "",
        f"Execution mode: {_safe(source.execution_mode)}; "
        f"provenance class: {_safe(source.provenance_class)}.",
        "",
        "Source schema versions: " + (versions or "none"),
        "",
        "Input SHA-256: " + (hashes or "none"),
        "",
        "## Verdict counts",
        "",
        "| Verdict | Count |",
        "|---|---:|",
    ]
    for verdict, count in report.summary.model_dump().items():
        lines.append(f"| {_safe(verdict)} | {count} |")
    lines.extend(["", "## Findings", ""])
    for finding in report.findings:
        lines.extend(
            [
                f"### {_safe(finding.candidate_id)}",
                "",
                f"Plan: {_safe(finding.plan_id)}; CWE: {_safe(finding.cwe_id)}; "
                f"verdict: **{_safe(finding.verdict)}**; "
                f"evidence strength: {_safe(finding.evidence_strength)}.",
                "",
                f"Source: {_safe(finding.source_location)}",
                "",
                "Reason codes: " + (", ".join(map(_safe, finding.reason_codes)) or "none"),
                "",
                "Rationale: " + (" ".join(map(_safe, finding.rationale)) or "none"),
                "",
                "Tests: " + (", ".join(map(_safe, finding.test_ids)) or "none"),
                "",
                "Runtime evidence IDs: "
                + (", ".join(map(_safe, finding.supporting_evidence_ids)) or "none"),
                "",
                "Contradicting evidence IDs: "
                + (", ".join(map(_safe, finding.contradicting_evidence_ids)) or "none"),
                "",
                "Missing proof: " + (", ".join(map(_safe, finding.missing_requirements)) or "none"),
                "",
            ]
        )
        obs = finding.observation_summary
        if obs is not None:
            lines.extend(
                [
                    f"Observations: baseline_status={obs.baseline_status}, "
                    f"probe_status={obs.probe_status}, status_changed={obs.status_changed}, "
                    f"body_hash_changed={obs.body_hash_changed}, truncated={obs.truncated}.",
                    "",
                ]
            )
    lines.extend(["## Descriptive counts", ""])
    for name, values in metrics.items():
        lines.append(
            f"{_safe(name)}: " + (", ".join(f"{_safe(k)}={v}" for k, v in values.items()) or "none")
        )
        lines.append("")
    lines.extend(["## Limitations", ""])
    lines.extend(f"- {_safe(item)}" for item in report.limitations)
    return "\n".join(lines) + "\n"
