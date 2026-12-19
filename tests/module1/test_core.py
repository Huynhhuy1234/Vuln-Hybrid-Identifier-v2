"""Candidate contract and fusion tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from module_static.core.contracts import Finding
from module_static.core.exporter import make_envelope


def _finding(path: str = "src/Db.php") -> Finding:
    """Create a small evidence-backed finding."""
    return Finding(
        language="php",
        anchor={"file_path": path, "start_line": 10, "end_line": 10, "granularity": "sink"},
        cwe_hypotheses=[{"cwe": "CWE-89", "score": None, "score_type": None}],
        signals=[{"backend_id": "php-static", "kind": "static", "score": None}],
        evidence=[{"kind": "source", "file_path": "src/Input.php", "line": 2}],
        paths=[{"steps": [], "complete": False}],
        provenance=[{"backend_id": "php-static", "backend_version": "0.1.0"}],
    )


def test_incomplete_path_and_deterministic_id() -> None:
    """An unproved path stays incomplete regardless of insertion order."""
    first = make_envelope("demo", [_finding()], [], [])
    second = make_envelope("demo", [_finding(), _finding()], [], [])
    assert first["candidates"][0]["analysis_status"] == "incomplete"
    assert first["candidates"][0]["id"] == second["candidates"][0]["id"]
    assert len(second["candidates"]) == 1
    assert first["candidates"][0]["fused_score"] is None


def test_reject_escaping_path() -> None:
    """An exporter must not leak a path outside the project."""
    with pytest.raises(ValueError, match="Unsafe"):
        make_envelope("demo", [_finding("../secret.php")], [], [])


def test_reject_nested_ntfs_ads_path() -> None:
    """Nested Windows NTFS Alternate Data Streams must be rejected."""
    with pytest.raises(ValueError, match="Unsafe"):
        make_envelope("demo", [_finding("dir/file.php:ads")], [], [])


def test_scanner_skips_windows_junction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows NTFS directory junctions are skipped and recorded in exclusions."""
    from module_static.scanner import discover

    (tmp_path / "ok.php").write_text("<?php echo 1;", encoding="utf-8")
    junction_dir = tmp_path / "linked_dir"
    junction_dir.mkdir()
    (junction_dir / "hidden.php").write_text("<?php echo $_GET['x'];", encoding="utf-8")

    monkeypatch.setattr(
        "module_static.scanner._is_junction",
        lambda path: path.name == "linked_dir",
    )
    inventory = discover(tmp_path)
    discovered = [p.name for p in inventory.files["php"]]
    assert discovered == ["ok.php"]
    assert {"path": "linked_dir", "reason": "junction"} in inventory.excluded


def test_orchestrator_timeout_during_analysis(tmp_path: Path) -> None:
    """Exceeded scan timeout during indexing/analysis emits a timeout diagnostic."""
    from module_static.orchestrator import scan_project

    (tmp_path / "app.php").write_text("<?php echo $_GET['x'];", encoding="utf-8")
    envelope = scan_project(tmp_path, sast_only=True, timeout_seconds=-1.0)
    assert any("timeout" in item["reason"].lower() for item in envelope["diagnostics"])
