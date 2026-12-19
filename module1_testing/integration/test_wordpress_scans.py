"""Offline static scans of isolated, unexecuted WordPress mini-plugins."""

from pathlib import Path

import pytest

from module1_testing.runners.finding_matcher import classify
from module1_testing.runners.ground_truth import ROOT, load_records
from module1_testing.runners.result_parser import report_state
from module1_testing.runners.scan_runner import scan


@pytest.mark.parametrize("record", load_records("wordpress"), ids=lambda row: row["id"])
def test_wordpress_ground_truth_detection(record: dict, tmp_path: Path) -> None:
    """Compare one plugin scan with its manually designed security label.

    Expected:
        Each vulnerable sink is localized and each safe counterpart is clean.
        WordPress APIs are only partly modeled, so assertion failures are
        legitimate detection limitations rather than reasons to change labels.
    """
    project = ROOT / "wordpress" / record["project_path"]
    result = scan(project, tmp_path / "candidate.json", "sast-only", "v1", ROOT.parent / "models")
    assert result["returncode"] == 0, result["stderr"]
    assert report_state(result["report"], "sast-only") == "complete", (
        result["report"]["diagnostics"]
    )
    actual = classify(record, result["report"], "sast-only")
    assert actual["verdict"] == ("tp" if record["label"] == "vulnerable" else "tn"), actual
