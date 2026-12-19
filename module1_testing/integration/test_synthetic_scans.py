"""Optional end-to-end synthetic PHP scans; pytest runs these only on request."""

import os
from pathlib import Path

import pytest

from module1_testing.runners.finding_matcher import classify
from module1_testing.runners.ground_truth import ROOT, load_records
from module1_testing.runners.result_parser import report_state
from module1_testing.runners.scan_runner import scan


@pytest.mark.parametrize("record", load_records("synthetic"), ids=lambda row: row["id"])
def test_synthetic_ground_truth_detection(record: dict, tmp_path: Path) -> None:
    """Scan one isolated fixture and compare SAST localization with its label.

    Expected:
        Vulnerable cases match their declared sink; safe cases have no static
        finding. A failure may reveal a genuine unsupported detector capability.
    """
    project = ROOT / "synthetic" / record["project_path"]
    result = scan(project, tmp_path / "candidate.json", "sast-only", "v1", ROOT.parent / "models")
    assert result["returncode"] == 0, result["stderr"]
    report = result["report"]
    assert report_state(report, "sast-only") == "complete", report["diagnostics"]
    actual = classify(record, report, "sast-only")
    assert actual["verdict"] == ("tp" if record["label"] == "vulnerable" else "tn"), actual


def test_trusted_model_hybrid_status_is_available(tmp_path: Path) -> None:
    """Opt-in integration verifies actual model loading without assuming predictions.

    Expected:
        With explicitly trusted local artifacts, the PHP ML status is available.
        This checks the loading interface, not detector quality or a specific CWE.
    """
    if os.environ.get("MODULE1_TRUSTED_MODEL_ROOT") is None:
        pytest.skip("Set MODULE1_TRUSTED_MODEL_ROOT for trusted-artifact integration")
    root = Path(os.environ["MODULE1_TRUSTED_MODEL_ROOT"])
    version = os.environ.get("MODULE1_PHP_MODEL_VERSION", "v1")
    project = ROOT / "synthetic" / "CWE-79" / "syn_xss_direct"
    result = scan(project, tmp_path / "hybrid.json", "hybrid", version, root)
    assert result["returncode"] == 0, result["stderr"]
    assert result["report"]["scan"]["ml_status"]["php"] == "available"
