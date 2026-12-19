"""Temporary third-language and invalid-plugin discovery checks."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from textwrap import dedent

import pytest

import module_static.languages as languages
from main import main
from module_static.core.contracts import AnalysisResult
from module_static.orchestrator import scan_project
from module_static.registry import LanguageRegistry, PluginError
from module_static.scanner import discover

ROOT = Path(__file__).parents[2]
CORE_FILES = (
    "main.py",
    "module_static/scanner.py",
    "module_static/orchestrator.py",
    "module_static/registry.py",
    "module_static/languages/index.py",
    "module_static/languages/taint.py",
    "module_static/ml/predictor.py",
    "module_static/core/contracts.py",
    "module_static/core/fusion.py",
    "module_static/core/exporter.py",
)


def _hash_core() -> dict[str, str]:
    """Fingerprint the source files that extension must leave untouched."""
    return {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in CORE_FILES}


def _install_plugin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Install a synthetic package on the language package search path."""
    package = tmp_path / "dummy_language"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "plugin.py").write_text(
        dedent("""
            from pathlib import Path
            from module_static.core.contracts import AnalysisResult, Capability, Finding
            from module_static.languages.index import ProjectIndex

            class DummyPlugin:
                language_id = "dummy_language"
                version = "1.0"
                extensions = (".dummy",)
                ml_enabled = False

                def build_index(self, root: Path, files: list[Path]) -> ProjectIndex:
                    view = ProjectIndex(language=self.language_id)
                    view.metadata["paths"] = [p.relative_to(root).as_posix() for p in files]
                    return view

                def analyze(self, view: ProjectIndex) -> AnalysisResult:
                    result = AnalysisResult()
                    for path in view.metadata["paths"]:
                        result.findings.append(Finding(
                            language=self.language_id,
                            anchor={"file_path": path, "start_line": 1,
                                    "end_line": 1, "granularity": "sink"},
                            cwe_hypotheses=[{"cwe": "CWE-79", "score": None,
                                             "score_type": None}],
                            signals=[{"backend_id": "dummy-static", "kind": "static",
                                      "score": None}],
                            evidence=[{"file_path": path, "kind": "source", "line": 1}],
                            provenance=[{"backend_id": "dummy-static",
                                         "backend_version": "1.0", "rule_id": "synthetic",
                                         "model_id": None}],
                        ))
                    return result

                def capabilities(self) -> list[Capability]:
                    return [Capability(self.language_id, "dummy-static", "CWE-79",
                                       "experimental")]

            def create_plugin() -> DummyPlugin:
                return DummyPlugin()
        """),
        encoding="utf-8",
    )
    monkeypatch.setattr(languages, "__path__", [str(tmp_path), *languages.__path__])


def test_third_language_without_core_edits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Discover and execute a new SAST-only plugin beside Java and PHP."""
    before = _hash_core()
    _install_plugin(tmp_path / "packages", monkeypatch)
    registry = LanguageRegistry.discover()
    assert registry.errors == []
    assert set(registry.list_languages()) == {"java", "php", "dummy_language"}
    assert registry.resolve_extension(".DUMMY").language_id == "dummy_language"
    project = tmp_path / "project"
    project.mkdir()
    (project / "sample.dummy").write_text("synthetic", encoding="utf-8")
    fixtures = ROOT / "tests" / "module1" / "fixtures"
    for language, extension in (("java", ".java"), ("php", ".php")):
        for source in (fixtures / language).glob(f"*{extension}"):
            (project / source.name).write_bytes(source.read_bytes())
    inventory = discover(project, registry=registry)
    assert {key: len(value) for key, value in inventory.files.items()} == {
        "dummy_language": 1,
        "java": 3,
        "php": 3,
    }
    report = scan_project(project, models_root=tmp_path / "absent")
    assert {item["language"] for item in report["candidates"]} == {"dummy_language", "java", "php"}
    assert report["scan"]["ml_status"]["dummy_language"] == "disabled"
    dummy = next(item for item in report["candidates"] if item["language"] == "dummy_language")
    assert dummy["provenance"][0]["rule_id"] == "synthetic"
    output = tmp_path / "candidates.json"
    assert main(["scan", "--project", str(project), "--output", str(output), "--sast-only"]) == 0
    exported = json.loads(output.read_text(encoding="utf-8"))
    assert any(item["language"] == "dummy_language" for item in exported["candidates"])
    assert main(["languages", "list"]) == 0
    assert "dummy_language" in capsys.readouterr().out
    assert _hash_core() == before


def test_invalid_registration_and_import_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Invalid metadata, methods, collisions, and imports report errors."""
    registry = LanguageRegistry.discover()

    class Plugin:
        language_id = "one"
        version = "1.0"
        extensions = (".one",)

        def build_index(self, root: Path, files: list[Path]) -> object:
            return None

        def analyze(self, view: object) -> AnalysisResult:
            return AnalysisResult()

        def capabilities(self) -> list[object]:
            return []

    registry.register(Plugin())
    duplicate = Plugin()
    duplicate.extensions = (".two",)
    with pytest.raises(PluginError, match="duplicate language_id"):
        registry.register(duplicate)
    conflict = Plugin()
    conflict.language_id = "two"
    with pytest.raises(PluginError, match="conflicts"):
        registry.register(conflict)
    missing = Plugin()
    missing.language_id = "missing"
    missing.analyze = None
    with pytest.raises(PluginError, match="missing required method"):
        registry.register(missing)
    invalid = Plugin()
    invalid.language_id = "../invalid"
    with pytest.raises(PluginError, match="invalid language_id"):
        registry.register(invalid)
    broken = tmp_path / "broken_optional"
    broken.mkdir()
    (broken / "__init__.py").write_text("", encoding="utf-8")
    (broken / "plugin.py").write_text("raise ImportError('dependency missing')", encoding="utf-8")
    conflict_package = tmp_path / "a_conflict"
    conflict_package.mkdir()
    (conflict_package / "__init__.py").write_text("", encoding="utf-8")
    (conflict_package / "plugin.py").write_text(
        dedent("""
            from module_static.core.contracts import AnalysisResult

            class Plugin:
                language_id = "a_conflict"
                version = "1.0"
                extensions = (".java",)
                ml_enabled = False

                def build_index(self, root, files):
                    return None

                def analyze(self, view):
                    return AnalysisResult()

                def capabilities(self):
                    return []

            def create_plugin():
                return Plugin()
        """),
        encoding="utf-8",
    )
    monkeypatch.setattr(languages, "__path__", [str(tmp_path), *languages.__path__])
    discovered = LanguageRegistry.discover()
    assert {"java", "php"}.issubset(discovered.plugins)
    assert any("dependency missing" in error for error in discovered.errors)
    assert any("reserved for 'java'" in error for error in discovered.errors)
    assert discovered.resolve_extension(".java").language_id == "java"


def test_invalid_finding_does_not_discard_other_languages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A plugin with malformed output yields a diagnostic and isolated failure."""
    package = tmp_path / "bad_output"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "plugin.py").write_text(
        dedent("""
            from module_static.core.contracts import AnalysisResult, Finding
            from module_static.languages.index import ProjectIndex

            class Plugin:
                language_id = "bad_output"
                version = "1.0"
                extensions = (".bad",)
                ml_enabled = False

                def build_index(self, root, files):
                    return ProjectIndex(language=self.language_id)

                def analyze(self, view):
                    return AnalysisResult(findings=[Finding(
                        language=self.language_id, anchor={"file_path": "bad.bad"}
                    )])

                def capabilities(self):
                    return []

            def create_plugin():
                return Plugin()
        """),
        encoding="utf-8",
    )
    monkeypatch.setattr(languages, "__path__", [str(tmp_path), *languages.__path__])
    project = tmp_path / "project"
    project.mkdir()
    (project / "bad.bad").write_text("synthetic", encoding="utf-8")
    fixtures = ROOT / "tests" / "module1" / "fixtures"
    for language, extension in (("java", ".java"), ("php", ".php")):
        for source in (fixtures / language).glob(f"*{extension}"):
            (project / source.name).write_bytes(source.read_bytes())
    report = scan_project(project, sast_only=True)
    assert {item["language"] for item in report["candidates"]} == {"java", "php"}
    assert report["scan"]["ml_status"]["bad_output"] == "analysis_failed"
    assert any(
        item["stage"] == "plugin" and item["language"] == "bad_output"
        for item in report["diagnostics"]
    )
