"""Reproducible Stage 3 comparison script for Mock vs Gemini live Docker runs.

Uses Python standard library only. Reads Module 1-4 JSON artifacts from
`outputs/exp_s2_live_mock`, `outputs/exp_s2_live_lite`, and `outputs/exp_s2_live_g3`
and writes a structured Markdown comparison report to
`test_wordpress/stage3_evaluation/llm_comparison.md`.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT_MD = Path(__file__).resolve().parent / "llm_comparison.md"
CWE_ORDER = ("CWE-89", "CWE-79", "CWE-22", "CWE-78")

DEFAULT_RUNS = (
    ("Mock Baseline", REPO_ROOT / "outputs" / "exp_s2_live_mock"),
    ("Gemini 3.5 Flash Lite", REPO_ROOT / "outputs" / "exp_s2_live_lite"),
    ("Gemini 3 / 3.8 Flash", REPO_ROOT / "outputs" / "exp_s2_live_g3"),
)


def _load_json(path: Path) -> dict[str, Any] | None:
    """Load a JSON file if it exists, otherwise return None."""
    if not path.is_file():
        return None
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    return data if isinstance(data, dict) else None


def _md_escape(text: str) -> str:
    """Escape pipe characters and newlines for Markdown table cells."""
    return " ".join(str(text).split()).replace("|", "\\|")


def _detect_weak_signals(
    cwe: str,
    records: list[dict[str, Any]],
    evidence_map: dict[str, dict[str, Any]],
) -> list[str]:
    """Summarize observable runtime/log weak signals from M3 records and evidence."""
    signals: list[str] = []
    baseline_rec = next((r for r in records if r.get("role") == "baseline"), None)
    probe_rec = next((r for r in records if r.get("role") == "probe"), None)

    if baseline_rec and probe_rec:
        b_resp = baseline_rec.get("response") or {}
        p_resp = probe_rec.get("response") or {}
        if b_resp.get("body_sha256") and p_resp.get("body_sha256"):
            if b_resp["body_sha256"] != p_resp["body_sha256"]:
                signals.append("body_hash_changed")
        b_exc = str(b_resp.get("excerpt") or "")
        p_exc = str(p_resp.get("excerpt") or "")
        if cwe == "CWE-79" and 'value="">">' in p_exc:
            signals.append("html_attribute_breakout")
        if cwe == "CWE-78" and p_exc and p_exc != b_exc and "\\n" in p_exc:
            signals.append("command_output_appended")
        if cwe == "CWE-22" and b_exc != p_exc and "Bookstore sample preview" in b_exc:
            signals.append("valid_baseline_file_read")

    baseline_log = ""
    if baseline_rec:
        baseline_log = "\n".join(
            str((evidence_map.get(ev_id) or {}).get("excerpt") or "")
            for ev_id in baseline_rec.get("evidence_ids") or []
        )

    for rec in records:
        if rec.get("role") != "probe":
            continue
        for ev_id in rec.get("evidence_ids") or []:
            ev = evidence_map.get(ev_id) or {}
            excerpt = str(ev.get("excerpt") or "")
            delta = excerpt[len(baseline_log) :] if baseline_log and excerpt.startswith(baseline_log) else excerpt
            if cwe == "CWE-89" and (
                "WP_SQLite_DB->print_error" in delta or "SQLite_DB->query" in delta
            ):
                if "db_error_stacktrace_in_log" not in signals:
                    signals.append("db_error_stacktrace_in_log")
            if cwe == "CWE-22" and "file_get_contents(" in delta and "Failed to open stream" in delta:
                if "php_file_warning_in_log" not in signals:
                    signals.append("php_file_warning_in_log")
    return signals


def _extract_run(label: str, run_dir: Path) -> dict[str, Any]:
    """Load and normalize M1-M4 artifacts for a single pipeline run directory."""
    candidates_doc = _load_json(run_dir / "candidates.json") or {}
    plans_doc = _load_json(run_dir / "test_plans.json") or {}
    trace_doc = _load_json(run_dir / "execution_trace.json") or {}
    report_doc = _load_json(run_dir / "verified_report.json")

    candidates_by_id: dict[str, dict[str, Any]] = {
        c["id"]: c for c in candidates_doc.get("candidates", []) if isinstance(c, dict)
    }
    plans_by_cand: dict[str, dict[str, Any]] = {
        p["candidate_id"]: p for p in plans_doc.get("plans", []) if isinstance(p, dict)
    }
    records_by_cand: dict[str, list[dict[str, Any]]] = {}
    for rec in trace_doc.get("records", []):
        if isinstance(rec, dict) and rec.get("candidate_id"):
            records_by_cand.setdefault(rec["candidate_id"], []).append(rec)
    evidence_map: dict[str, dict[str, Any]] = {
        e["evidence_id"]: e
        for e in trace_doc.get("evidence", [])
        if isinstance(e, dict) and e.get("evidence_id")
    }
    findings_by_cand: dict[str, dict[str, Any]] = {}
    if report_doc:
        for f in report_doc.get("findings", []):
            if isinstance(f, dict) and f.get("candidate_id"):
                findings_by_cand[f["candidate_id"]] = f

    plans = plans_doc.get("plans", [])
    provider = plans[0].get("provider", "unknown") if plans else "unknown"
    model_id = plans[0].get("model_id", "unknown") if plans else "unknown"

    readiness_counts = Counter(p.get("readiness", "unknown") for p in plans)
    m3_counts = Counter(r.get("status", "unknown") for r in trace_doc.get("records", []))
    m4_summary = report_doc.get("summary") if report_doc else None

    endpoints: dict[str, dict[str, Any]] = {}
    for cand_id, cand in candidates_by_id.items():
        cwe = (cand.get("cwe_hypotheses") or [{}])[0].get("cwe", "UNKNOWN")
        entry = cand.get("entry_context") or {}
        plan = plans_by_cand.get(cand_id) or {}
        recs = records_by_cand.get(cand_id, [])
        finding = findings_by_cand.get(cand_id)

        baseline_input: dict[str, Any] | None = None
        probe_input: dict[str, Any] | None = None
        for tc in plan.get("test_cases") or []:
            if tc.get("kind") == "baseline":
                baseline_input = tc.get("input")
            elif tc.get("kind") == "security_probe":
                probe_input = tc.get("input")

        http_statuses: list[str] = []
        truncated_flags: list[bool] = []
        excerpts: dict[str, str] = {}
        for r in recs:
            role = r.get("role") or r.get("status")
            resp = r.get("response")
            if isinstance(resp, dict):
                http_statuses.append(f"{role}:{resp.get('status_code')}")
                truncated_flags.append(bool(resp.get("truncated")))
                excerpts[str(role)] = str(resp.get("excerpt") or "")

        weak_signals = _detect_weak_signals(cwe, recs, evidence_map)
        m4_truncated = (
            (finding.get("observation_summary") or {}).get("truncated")
            if isinstance(finding, dict)
            else None
        )

        endpoints[cwe] = {
            "candidate_id": cand_id,
            "method": entry.get("method"),
            "route": entry.get("route"),
            "parameter": entry.get("parameter"),
            "readiness": plan.get("readiness", "missing"),
            "diagnostics": plan.get("diagnostics") or [],
            "num_test_cases": len(plan.get("test_cases") or []),
            "baseline_input": baseline_input,
            "probe_input": probe_input,
            "m3_statuses": [r.get("status", "unknown") for r in recs],
            "http_statuses": http_statuses,
            "m3_response_truncated": any(truncated_flags),
            "m4_capture_truncated": m4_truncated,
            "excerpts": excerpts,
            "weak_signals": weak_signals,
            "m4_verdict": finding.get("verdict") if finding else "m4_error_no_runtime_metadata",
            "m4_reason_codes": finding.get("reason_codes") if finding else ["no_runtime_metadata"],
        }

    return {
        "label": label,
        "run_dir": str(run_dir),
        "provider": provider,
        "model_id": model_id,
        "readiness_counts": dict(readiness_counts),
        "m3_counts": dict(m3_counts),
        "m4_summary": m4_summary,
        "endpoints": endpoints,
    }


def _render_markdown(runs: list[dict[str, Any]]) -> str:
    """Render the multi-run Stage 3 comparison report in Markdown."""
    lines: list[str] = [
        "# Stage 3 Live LLM Comparison — Bookstore Lab (`wp-mini-lab`)",
        "",
        "Automated comparison generated by `test_wordpress/stage3_evaluation/compare_llm_runs.py`.",
        "",
        "## 1. High-Level Summary",
        "",
        "| Run | Provider / Model | M2 Readiness (`ready` / `needs_context` / `unsupported`) | M3 Records (`completed` / `skipped` / `failed` / `blocked`) | M4 Verdicts (`verified` / `inconclusive` / `not_reproduced` / `not_tested` / `error`) |",
        "| --- | --- | --- | --- | --- |",
    ]

    for run in runs:
        rc = run["readiness_counts"]
        m2_str = f"{rc.get('ready', 0)} / {rc.get('needs_context', 0)} / {rc.get('unsupported', 0)}"
        mc = run["m3_counts"]
        m3_str = (
            f"{mc.get('completed', 0)} / {mc.get('skipped', 0)} / "
            f"{mc.get('failed', 0)} / {mc.get('blocked', 0)}"
        )
        m4 = run["m4_summary"]
        if m4 is None:
            m4_str = "N/A (`InputError: docker mode lacks runtime metadata`)"
        else:
            m4_str = (
                f"{m4.get('verified', 0)} / {m4.get('inconclusive', 0)} / "
                f"{m4.get('not_reproduced', 0)} / {m4.get('not_tested', 0)} / {m4.get('error', 0)}"
            )
        lines.append(
            f"| {run['label']} | `{run['provider']}` / `{run['model_id']}` | {m2_str} | {m3_str} | {m4_str} |"
        )

    lines.extend(["", "## 2. Per-Endpoint Comparison (`CWE-89`, `CWE-79`, `CWE-22`, `CWE-78`)", ""])

    for cwe in CWE_ORDER:
        sample_ep = next(
            (r["endpoints"][cwe] for r in runs if cwe in r["endpoints"]),
            None,
        )
        if not sample_ep:
            continue
        lines.extend(
            [
                f"### {cwe} — `{sample_ep['method']} {sample_ep['route']}` (param: `{sample_ep['parameter']}`)",
                "",
                "| Run (`model_id`) | M2 Readiness & Cases | Baseline / Security Probe Payloads | M3 Status & HTTP | Weak Signals & Excerpts | M4 Verdict & Reasons |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for run in runs:
            ep = run["endpoints"].get(cwe)
            if not ep:
                continue
            m2_cell = f"`{ep['readiness']}` ({ep['num_test_cases']} cases)"
            if ep["diagnostics"]:
                diag_short = _md_escape("; ".join(ep["diagnostics"]))
                if len(diag_short) > 140:
                    diag_short = diag_short[:137] + "..."
                m2_cell += f"<br>Diag: {diag_short}"

            if ep["baseline_input"] is not None or ep["probe_input"] is not None:
                payload_cell = (
                    f"Base: `{_md_escape(json.dumps(ep['baseline_input'], ensure_ascii=False))}`"
                    f"<br>Probe: `{_md_escape(json.dumps(ep['probe_input'], ensure_ascii=False))}`"
                )
            else:
                payload_cell = "*(none)*"

            status_summary = ", ".join(ep["m3_statuses"]) or "none"
            http_summary = ", ".join(ep["http_statuses"]) if ep["http_statuses"] else "N/A"
            trunc_str = (
                f"resp_trunc={ep['m3_response_truncated']}, m4_trunc={ep['m4_capture_truncated']}"
            )
            m3_cell = f"{status_summary}<br>HTTP: {http_summary}<br>{trunc_str}"

            sig_parts: list[str] = []
            if ep["weak_signals"]:
                sig_parts.append("Signals: `" + "`, `".join(ep["weak_signals"]) + "`")
            if ep["excerpts"]:
                for role, exc in ep["excerpts"].items():
                    short_exc = _md_escape(exc)
                    if len(short_exc) > 70:
                        short_exc = short_exc[:67] + "..."
                    sig_parts.append(f"{role}: `{short_exc}`")
            sig_cell = "<br>".join(sig_parts) if sig_parts else "*(none)*"

            m4_reasons = ", ".join(f"`{rc}`" for rc in (ep["m4_reason_codes"] or []))
            m4_cell = f"`{ep['m4_verdict']}`<br>{m4_reasons}"

            lines.append(
                f"| {run['label']} (`{run['model_id']}`) | {m2_cell} | {payload_cell} | {m3_cell} | {sig_cell} | {m4_cell} |"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description="Compare Stage 3 live LLM runs.")
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUT_MD,
        help="Destination Markdown report path.",
    )
    args = parser.parse_args()

    runs = [_extract_run(label, path) for label, path in DEFAULT_RUNS]
    markdown = _render_markdown(runs)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(markdown, encoding="utf-8")
    print(f"Wrote comparison report to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
