"""Evaluation policy tests for labels, matching, manifests, and metrics."""

from pathlib import Path

import pytest

from module1_testing.runners.finding_matcher import classify
from module1_testing.runners.ground_truth import safe_relative, validate_record
from module1_testing.runners.manifest_loader import FIELDS, load_sard
from module1_testing.runners.metrics import calculate


def _record(label="vulnerable"):
    """Provide one verified sink-level PHP label."""
    return {"id": "example", "suite": "synthetic", "cwe": "CWE-79",
            "label": label, "source_path": "test.php", "function": None,
            "location": {"file_path": "test.php", "start_line": 2, "end_line": 2}
            if label == "vulnerable" else None, "granularity": "sink",
            "ground_truth_source": "designed fixture", "notes": "controlled example"}


def _report(candidates=None, ml_status="disabled"):
    """Provide a minimal already-validated Candidate-shaped report for matching."""
    return {"candidates": candidates or [], "scan": {"ml_status": {"php": ml_status}}}


def _candidate(kind="static", cwe="CWE-79", line=2):
    """Provide one anchored candidate with a distinct backend signal."""
    return {"id": f"CAND-{kind}-{line}", "language": "php",
            "anchor": {"file_path": "test.php", "start_line": line,
                       "end_line": line, "granularity": "sink" if kind == "static" else "method"},
            "cwe_hypotheses": [{"cwe": cwe}] if kind == "static" else [],
            "signals": [{"kind": kind}], "analysis_status": "suspected"}


def test_safe_relative_rejects_parent_traversal() -> None:
    """A dataset path cannot escape its registration root."""
    with pytest.raises(ValueError, match="Unsafe"):
        safe_relative("../outside.php")


def test_safe_relative_accepts_nested_php_path() -> None:
    """A nested project-local PHP path is valid."""
    assert safe_relative("case/file.php") == Path("case/file.php")


def test_safe_record_rejects_vulnerable_location() -> None:
    """Safe labels cannot claim a vulnerable sink location."""
    record = _record("safe")
    record["location"] = {"file_path": "test.php"}
    with pytest.raises(ValueError, match="Safe cases"):
        validate_record(record, "synthetic")


def test_vulnerable_record_requires_location() -> None:
    """A vulnerable label needs a location for accountable matching."""
    record = _record()
    record["location"] = None
    with pytest.raises(ValueError, match="require a location"):
        validate_record(record, "synthetic")


def test_matching_sast_sink_is_true_positive() -> None:
    """A correct CWE, file, and line constitutes a localized TP."""
    assert classify(_record(), _report([_candidate()]), "sast-only")["verdict"] == "tp"


def test_wrong_line_is_false_negative() -> None:
    """A same-file warning at another line cannot confirm the declared sink."""
    assert classify(_record(), _report([_candidate(line=8)]), "sast-only")["verdict"] == "fn"


def test_safe_static_warning_is_false_positive() -> None:
    """A warning on a safe isolated fixture must be counted as an FP."""
    assert classify(_record("safe"), _report([_candidate()]), "sast-only")["verdict"] == "fp"


def test_ml_method_warning_does_not_confirm_cwe() -> None:
    """Binary ML warning can be positive without proving CWE-79 localization."""
    record = _record()
    record["function"] = "demo"
    candidate = _candidate(kind="ml")
    candidate["anchor"]["symbol"] = "demo"
    result = classify(record, _report([candidate], "available"), "hybrid")
    assert result["verdict"] == "fn" and result["ml_binary"] == "tp"


def test_missing_ml_status_is_not_negative() -> None:
    """Unavailable inference must not be recorded as an ML FN."""
    assert classify(_record(), _report([], "missing_model"), "hybrid")["ml_binary"] is None


def test_one_class_precision_is_unavailable() -> None:
    """A vulnerable-only subset cannot establish precision or FPR."""
    metrics = calculate([{"verdict": "tp"}, {"verdict": "fn"}])
    assert metrics["precision"] is None and metrics["false_positive_rate"] is None


def test_mixed_confusion_matrix_counts_cases() -> None:
    """Each scored testcase contributes exactly one confusion-matrix count."""
    metrics = calculate([{"verdict": verdict} for verdict in ("tp", "fp", "fn", "tn")])
    assert (metrics["tp"], metrics["fp"], metrics["fn"], metrics["tn"]) == (1, 1, 1, 1)


def test_empty_sard_manifest_has_no_registered_cases(tmp_path: Path) -> None:
    """A header-only manifest must return zero cases, never invented metrics."""
    manifest = tmp_path / "manifest.csv"
    manifest.write_text(",".join(FIELDS) + "\n", encoding="utf-8")
    assert load_sard(manifest, tmp_path) == []
