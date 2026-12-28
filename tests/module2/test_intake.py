"""Candidate loading, redaction, path safety, and bounded context tests."""

import json
from pathlib import Path

import pytest

from module_ai_agent.input.intake import (
    SourceReader,
    build_context,
    load_candidates,
    redact_data,
    redact_text,
    relative_path,
)
from module_ai_agent.schemas import CandidateEnvelope
from tests.module2.test_contracts import _envelope


def test_load_and_excerpt(tmp_path: Path) -> None:
    """Load static evidence and preserve incomplete-path limits."""
    report = _envelope()
    input_file = tmp_path / "candidates.json"
    input_file.write_text(json.dumps(report), encoding="utf-8")
    (tmp_path / "a.php").write_text("<?php\n$password = 'hidden';\necho 'ok';", encoding="utf-8")
    context = build_context(load_candidates(input_file).candidates[0], SourceReader(tmp_path))
    assert context.evidence[0].evidence_id == "ev-001"
    assert "incomplete" in context.limitations[0]
    assert "[redacted]" in context.excerpts[0]["text"]


def test_load_candidates_handles_utf8_bom(tmp_path: Path) -> None:
    """Windows PowerShell UTF-8 BOM files load cleanly."""
    input_file = tmp_path / "bom_candidates.json"
    input_file.write_text(json.dumps(_envelope()), encoding="utf-8-sig")
    assert load_candidates(input_file).schema_version == "2.0"


def test_ml_only_and_missing_file(tmp_path: Path) -> None:
    """Accept an ML-only method without fabricating source or CWE."""
    report = _envelope()
    item = report["candidates"][0]
    item["anchor"]["granularity"] = "method"
    item["signals"][0]["kind"] = "ml"
    item["cwe_hypotheses"] = []
    item["evidence"] = []
    item["paths"] = []
    input_file = tmp_path / "candidates.json"
    input_file.write_text(json.dumps(report), encoding="utf-8")
    context = build_context(load_candidates(input_file).candidates[0], SourceReader(tmp_path))
    assert context.evidence == ()
    assert context.limitations[0].startswith("source unavailable")
    assert context.has_essential_source_error is True


@pytest.mark.parametrize(
    "path",
    [
        "",
        ".",
        "./",
        ".\\",
        "../a.php",
        "/tmp/a.php",
        "C:/a.php",
        "sub/a.php:secret:$DATA",
        "\\\\host\\a.php",
        "a.php\x00.txt",
    ],
)
def test_reject_traversal_and_windows_edge_paths(path: str) -> None:
    """Refuse empty, dot, absolute, drive, ADS, null-byte, and traversal paths."""
    with pytest.raises(ValueError, match="unsafe"):
        relative_path(path)


def test_oversized_source(tmp_path: Path) -> None:
    """Source size cap applies before decoding."""
    (tmp_path / "big.php").write_text("x" * 100, encoding="utf-8")
    with pytest.raises(ValueError, match="exceeds"):
        SourceReader(tmp_path, max_bytes=10).excerpt("big.php", 1)


def test_symlink_escape(tmp_path: Path) -> None:
    """A symlink cannot leave the authorized source root."""
    root = tmp_path / "root"
    root.mkdir()
    external = tmp_path / "outside.php"
    external.write_text("secret", encoding="utf-8")
    try:
        (root / "link.php").symlink_to(external)
    except OSError:
        pytest.skip("symlink privilege unavailable")
    with pytest.raises(ValueError, match="escapes"):
        SourceReader(root).excerpt("link.php", 1)


def test_expanded_secret_redaction() -> None:
    """Redact PHP/JSON secrets, calls, tokens, URIs, prefixes, and PEM blocks."""
    samples = [
        "'password' => 'hunter2'",
        '"api_key": "live-key-123"',
        "$_ENV['OPENAI_API_KEY'] = 'sk-proj-1234567890abcdef123456'",
        "define('DB_PASSWORD', 's3cr3t');",
        'props.setProperty("password", "javaSecret");',
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "mysql://admin:SuperPass@db.internal:3306/app",
        "const key = 'AIzaSyDummyKeyValue1234567890abcd';",
        "const gh = 'ghp_1234567890abcdefghij1234567890';",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
    ]
    for sample in samples:
        assert redact_text(sample) == "[redacted]"
    nested = redact_data({"paths": [{"expr": "mysql://u:p@host/db"}], "ok": "echo $x;"})
    assert nested == {"paths": [{"expr": "[redacted]"}], "ok": "echo $x;"}


def test_context_budget_merges_lines_and_prioritizes_essential_files(tmp_path: Path) -> None:
    """Distinct files are counted for max_files and essential files are read first."""
    for name in ("a.php", "b.php", "c.php", "d.php", "z_sink.php"):
        (tmp_path / name).write_text("<?php\nline2;\nline3;\nline4;\nline5;", encoding="utf-8")
    report = _envelope()
    item = report["candidates"][0]
    item["anchor"] = {
        "file_path": "z_sink.php",
        "start_line": 2,
        "end_line": 2,
        "granularity": "sink",
    }
    item["evidence"] = [
        {"kind": "source", "file_path": "a.php", "line": 2},
        {"kind": "propagation", "file_path": "b.php", "line": 2},
        {"kind": "propagation", "file_path": "c.php", "line": 2},
        {"kind": "propagation", "file_path": "d.php", "line": 2},
        {"kind": "sink", "file_path": "z_sink.php", "line": 4},
    ]
    candidate = CandidateEnvelope.model_validate(report).candidates[0]
    context = build_context(candidate, SourceReader(tmp_path), max_files=4)
    excerpt_files = {entry["file_path"] for entry in context.excerpts}
    assert {"a.php", "z_sink.php"}.issubset(excerpt_files)
    assert len(excerpt_files) == 4
    assert context.has_essential_source_error is False
    assert "source file count limit reached" in context.limitations


def test_schema_loading_is_independent_of_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Moved intake module still finds Module 1's schema from another CWD."""
    source = tmp_path / "candidates.json"
    source.write_text(json.dumps(_envelope()), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert load_candidates(source).schema_version == "2.0"


def test_branch_guarded_static_candidate_uses_specific_limitation(tmp_path: Path) -> None:
    """Branch-guarded static candidates report branch reachability, not unresolved semantics."""
    (tmp_path / "a.php").write_text("<?php\nif ($ok) { echo $x; }\n", encoding="utf-8")
    report = _envelope()
    item = report["candidates"][0]
    item["analysis_status"] = "incomplete"
    item["paths"] = [{"steps": [{"file_path": "a.php", "line": 2}], "complete": False}]
    item["unresolved"] = [{"reason": "conditional_branch_guard", "file_path": "a.php", "line": 2}]
    item["entry_context"] = {
        "entry_type": "http",
        "method": "GET",
        "route": "/demo",
        "parameter": "x",
        "basis": "fixture",
    }
    candidate = CandidateEnvelope.model_validate(report).candidates[0]
    context = build_context(candidate, SourceReader(tmp_path))
    assert any("conditional-branch-guarded" in item for item in context.limitations)
    assert "Module 1 has unresolved semantics" not in context.limitations
