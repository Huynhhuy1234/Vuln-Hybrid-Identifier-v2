"""End-to-end project discovery, fallback, and CLI tests."""

from __future__ import annotations

import json
from pathlib import Path

from main import main
from module_static.orchestrator import scan_project

FIXTURES = Path(__file__).parent / "fixtures"


def test_mixed_project_sast_only(tmp_path: Path) -> None:
    """One scan covers nested Java and PHP files with stable output."""
    for language, extension in (("java", ".java"), ("php", ".php")):
        destination = tmp_path / language
        destination.mkdir()
        for original in (FIXTURES / language).glob(f"*{extension}"):
            (destination / original.name).write_bytes(original.read_bytes())
    first = scan_project(tmp_path, sast_only=True)
    second = scan_project(tmp_path, sast_only=True)
    assert first == second
    assert first["scan"]["coverage"]["discovery"]["discovered"] == {"java": 3, "php": 3}
    assert first["scan"]["coverage"]["evaluation"] == "not_evaluated"
    assert {item["language"] for item in first["candidates"]} == {"java", "php"}
    assert len(first["capabilities"]) >= 16
    assert all(
        item["level"] == "unsupported"
        for item in first["capabilities"]
        if item["backend_id"].endswith("-ml")
    )
    assert all(item["fused_score"] is None for item in first["candidates"])


def test_missing_model_falls_back_to_sast(tmp_path: Path) -> None:
    """A missing model produces diagnostics while retaining static findings."""
    root = FIXTURES / "php"
    report = scan_project(root, models_root=tmp_path / "missing")
    assert report["candidates"]
    assert any(item["stage"] == "ml" for item in report["diagnostics"])
    assert report["scan"]["ml_status"]["php"] == "missing_model"


def test_empty_project_and_cli(tmp_path: Path) -> None:
    """Empty project and CLI export return a valid envelope."""
    output = tmp_path / "output.json"
    assert main(["scan", "--project", str(tmp_path), "--output", str(output), "--sast-only"]) == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["candidates"] == []
    assert report["schema_version"] == "2.0"


def test_malformed_file_has_diagnostic(tmp_path: Path) -> None:
    """A parse failure is visible in coverage diagnostics."""
    (tmp_path / "broken.php").write_bytes(b"<?php function (")
    report = scan_project(tmp_path, sast_only=True)
    assert any(item["stage"] == "parse" for item in report["diagnostics"])


def test_file_limit_reports_omission(tmp_path: Path) -> None:
    """Discovery reports a resource cap instead of silently truncating."""
    for index in range(3):
        (tmp_path / f"File{index}.java").write_text("class A {}", encoding="utf-8")
    report = scan_project(tmp_path, max_files=1, sast_only=True)
    assert report["scan"]["status"] == "completed_with_limits"
    assert any("File count limit" in item["reason"] for item in report["diagnostics"])


def test_encoding_and_ignore_coverage(tmp_path: Path) -> None:
    """Unreadable UTF-8 and excluded files remain visible in coverage."""
    (tmp_path / "bad.php").write_bytes(b"\xff\xfe")
    (tmp_path / "skip.php").write_text("<?php echo 'safe';", encoding="utf-8")
    report = scan_project(tmp_path, sast_only=True, ignored=("skip.php",))
    assert any(item["stage"] == "parse" for item in report["diagnostics"])
    excluded = report["scan"]["coverage"]["discovery"]["excluded"]
    assert {item["path"] for item in excluded} == {"skip.php"}


def test_total_byte_limit_reports_omission(tmp_path: Path) -> None:
    """A cumulative byte cap stops discovery with a diagnostic."""
    (tmp_path / "large.java").write_text("class Large {}", encoding="utf-8")
    report = scan_project(tmp_path, sast_only=True, max_total_bytes=3)
    assert any("Total source byte limit" in item["reason"] for item in report["diagnostics"])
