"""Sanitized and atomic report output tests."""

import json
from pathlib import Path

import pytest

import module_verification.reporting.json_reporter as json_reporter
from module_verification.reporting.json_reporter import ReportWriteError, write_reports
from module_verification.reporting.markdown_reporter import render_markdown
from module_verification.schemas.contracts import ObservationSummary, VerifiedFinding

from .test_contracts import _report


def test_markdown_escapes_redacts_and_renders_provenance() -> None:
    """Hostile labels are escaped without corrupting apostrophes, and provenance is included."""
    report = _report()
    report.limitations = ["Module 3's trace has no live browser oracle."]
    report.findings[0] = VerifiedFinding(
        candidate_id="[c](https://bad.example)",
        verdict="not_tested",
        evidence_strength="none",
        source_location="a.php?token=private <script>",
        observation_summary=ObservationSummary(
            baseline_status=200,
            probe_status=500,
            status_changed=True,
            body_hash_changed=True,
            truncated=False,
        ),
    )
    rendered = render_markdown(report)
    assert "https://bad.example" not in rendered
    assert "private" not in rendered
    assert "<script>" not in rendered
    assert "&\\#x27;" not in rendered
    assert "Module 3's trace" in rendered
    assert "## Source provenance" in rendered
    assert "Scan ID: scan" in rendered
    assert "Input SHA\\-256:" in rendered or "Input SHA-256:" in rendered
    assert "Observations: baseline_status=200" in rendered


def test_atomic_validation_and_destination_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject collisions, directories, identical paths, symlinks and Windows junctions."""
    report = _report()
    json_path, markdown_path = tmp_path / "report.json", tmp_path / "report.md"
    write_reports(report, json_path, markdown_path)
    assert json.loads(json_path.read_text(encoding="utf-8"))["schema_version"] == "1.0"
    original = markdown_path.read_text(encoding="utf-8")
    with pytest.raises(ReportWriteError, match="overwrite"):
        write_reports(report, json_path, markdown_path, input_paths=(json_path,))
    assert markdown_path.read_text(encoding="utf-8") == original
    with pytest.raises(ReportWriteError, match="identical"):
        write_reports(report, json_path, json_path)
    subdir = tmp_path / "existing_dir"
    subdir.mkdir()
    with pytest.raises(ReportWriteError, match="not a file"):
        write_reports(report, subdir, markdown_path)
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == json_path)
    with pytest.raises(ReportWriteError, match="symlink"):
        write_reports(report, json_path, markdown_path)
    monkeypatch.undo()
    monkeypatch.setattr(Path, "is_junction", lambda self: self == tmp_path)
    with pytest.raises(ReportWriteError, match="symlink"):
        write_reports(report, json_path, markdown_path)


def test_second_stage_failure_cleans_first_temp_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If staging the second output fails, the first temporary file is removed."""
    report = _report()
    json_path, markdown_path = tmp_path / "report.json", tmp_path / "report.md"
    original_stage = json_reporter._stage
    calls = 0

    def fail_second_stage(path: Path, content: str) -> Path:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("synthetic stage failure")
        return original_stage(path, content)

    monkeypatch.setattr(json_reporter, "_stage", fail_second_stage)
    with pytest.raises(OSError, match="synthetic stage failure"):
        write_reports(report, json_path, markdown_path)
    assert list(tmp_path.glob(".*")) == []
    assert not json_path.exists() and not markdown_path.exists()


def test_second_write_failure_rolls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A handled replacement failure restores both prior report files."""
    report = _report()
    json_path, markdown_path = tmp_path / "report.json", tmp_path / "report.md"
    json_path.write_text("old json", encoding="utf-8")
    markdown_path.write_text("old markdown", encoding="utf-8")
    original_replace = json_reporter.os.replace
    calls = 0

    def fail_second(source: Path, target: Path) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("synthetic second replacement failure")
        original_replace(source, target)

    monkeypatch.setattr(json_reporter.os, "replace", fail_second)
    with pytest.raises(OSError, match="synthetic"):
        write_reports(report, json_path, markdown_path)
    assert json_path.read_text(encoding="utf-8") == "old json"
    assert markdown_path.read_text(encoding="utf-8") == "old markdown"
