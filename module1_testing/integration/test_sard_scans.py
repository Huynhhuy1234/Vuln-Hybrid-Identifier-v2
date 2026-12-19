"""Owner-populated SARD manifest evaluation adapter; empty data skips clearly."""

from pathlib import Path

import pytest

from module1_testing.runners.finding_matcher import classify
from module1_testing.runners.ground_truth import ROOT
from module1_testing.runners.manifest_loader import load_sard
from module1_testing.runners.result_parser import report_state
from module1_testing.runners.scan_runner import scan


def test_registered_sard_cases(tmp_path: Path) -> None:
    """Scan each registered case after the owner adds verified labels and PHP.

    Expected:
        A header-only manifest yields an informational skip, never metrics.
        Each populated case must agree with its explicit label and sink location.
    """
    root = ROOT / "sard" / "samples"
    records = load_sard(ROOT / "sard" / "manifest.csv", root)
    if not records:
        pytest.skip("not_evaluated: no SARD cases registered")
    for record in records:
        project = root / record["project_path"]
        result = scan(project, tmp_path / record["id"] / "candidate.json", "sast-only",
                      "v1", ROOT.parent / "models")
        assert result["returncode"] == 0, result["stderr"]
        assert report_state(result["report"], "sast-only") == "complete"
        actual = classify(record, result["report"], "sast-only")
        assert actual["verdict"] == ("tp" if record["label"] == "vulnerable" else "tn"), actual
