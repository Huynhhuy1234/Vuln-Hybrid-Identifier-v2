"""Verify Module 1 SAST + ML extensibility for a 3rd language with a custom ML algorithm."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from module_static.core.contracts import AnalysisResult, Capability, Finding
from module_static.orchestrator import scan_project
from module_static.registry import LanguageRegistry


@dataclass
class _MockFile:
    relative_path: str
    text: str


@dataclass
class _MockView:
    language: str
    files: list[_MockFile]
    diagnostics: list[Any]
    functions: dict[str, list[Any]]


class _CustomMlThirdLanguagePlugin:
    """A 3rd language plugin (e.g. Python) using its own non-sklearn ML backend via predict_ml()."""

    language_id = "pydemo"
    version = "0.1.0"
    extensions = (".pydemo",)
    ml_enabled = True
    default_model_version = "gnn_v1"

    def build_index(
        self, root: Path, files: list[Path], *, deadline: float | None = None
    ) -> _MockView:
        _ = deadline
        indexed = [
            _MockFile(
                relative_path=f.relative_to(root).as_posix(),
                text=f.read_text(encoding="utf-8"),
            )
            for f in files
        ]
        return _MockView(language=self.language_id, files=indexed, diagnostics=[], functions={})

    def analyze(self, view: _MockView, *, deadline: float | None = None) -> AnalysisResult:
        _ = deadline
        findings: list[Finding] = []
        for item in view.files:
            for idx, line in enumerate(item.text.splitlines(), 1):
                if "eval(" in line:
                    findings.append(
                        Finding(
                            language=self.language_id,
                            anchor={
                                "file_path": item.relative_path,
                                "start_line": idx,
                                "end_line": idx,
                                "symbol": "<top-level>",
                                "granularity": "sink",
                            },
                            cwe_hypotheses=[{"cwe": "CWE-94", "score": None, "score_type": None}],
                            analysis_status="suspected",
                            signals=[
                                {
                                    "backend_id": "pydemo-static",
                                    "kind": "static",
                                    "score": None,
                                    "score_type": None,
                                    "calibrated": False,
                                }
                            ],
                            provenance=[
                                {
                                    "backend_id": "pydemo-static",
                                    "backend_version": self.version,
                                    "rule_id": "pydemo-cwe-94",
                                    "model_id": None,
                                }
                            ],
                        )
                    )
        return AnalysisResult(findings=findings)

    def predict_ml(
        self, view: _MockView, models_root: Path, model_version: str
    ) -> AnalysisResult:
        """Load a custom JSON weight artifact (non-sklearn/non-joblib) and score files."""
        cfg_path = models_root / self.language_id / model_version / "custom_weights.json"
        weights = json.loads(cfg_path.read_text(encoding="utf-8"))
        threshold = float(weights["threshold"])
        findings: list[Finding] = []
        for item in view.files:
            for idx, line in enumerate(item.text.splitlines(), 1):
                score = sum(
                    float(w) for token, w in weights["tokens"].items() if token in line
                )
                if score >= threshold:
                    findings.append(
                        Finding(
                            language=self.language_id,
                            anchor={
                                "file_path": item.relative_path,
                                "start_line": idx,
                                "end_line": idx,
                                "symbol": f"line_{idx}",
                                "granularity": "method",
                            },
                            cwe_hypotheses=[],
                            analysis_status="suspected",
                            signals=[
                                {
                                    "backend_id": "pydemo-ml",
                                    "kind": "ml",
                                    "score": min(1.0, score),
                                    "score_type": "custom_gnn_prob",
                                    "calibrated": False,
                                }
                            ],
                            provenance=[
                                {
                                    "backend_id": "pydemo-ml",
                                    "backend_version": self.version,
                                    "rule_id": None,
                                    "model_id": f"{self.language_id}-{model_version}",
                                }
                            ],
                        )
                    )
        return AnalysisResult(findings=findings)

    def capabilities(self) -> list[Capability]:
        return [
            Capability(self.language_id, "pydemo-static", "CWE-94", "partial", ()),
            Capability(self.language_id, "pydemo-ml", "CWE-94", "experimental", ()),
        ]


def test_third_language_registers_and_runs_custom_ml_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 3rd language can plug in a completely custom ML algorithm without touching core files."""
    # Stage a custom non-sklearn model artifact
    models_root = tmp_path / "models"
    model_dir = models_root / "pydemo" / "gnn_v1"
    model_dir.mkdir(parents=True)
    (model_dir / "custom_weights.json").write_text(
        json.dumps({"threshold": 0.7, "tokens": {"pickle.loads": 0.9, "subprocess": 0.8}}),
        encoding="utf-8",
    )

    # Stage a target project with 3rd-language source
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    (project_dir / "app.pydemo").write_text(
        "eval(user_input)\n"
        "pickle.loads(raw_bytes)\n"
        "subprocess.run(cmd)\n",
        encoding="utf-8",
    )

    plugin = _CustomMlThirdLanguagePlugin()
    registry = LanguageRegistry()
    registry.register(plugin, origin="test.pydemo")
    monkeypatch.setattr(LanguageRegistry, "discover", classmethod(lambda cls: registry))

    # Full hybrid scan with max_ml_candidates=1 proves capping + custom predict_ml + schema validation
    envelope = scan_project(
        project_dir,
        models_root=models_root,
        max_ml_candidates=1,
    )
    assert envelope["scan"]["ml_status"]["pydemo"] == "available"
    sast = [c for c in envelope["candidates"] if c["signals"][0]["kind"] == "static"]
    ml = [c for c in envelope["candidates"] if c["signals"][0]["kind"] == "ml"]
    assert len(sast) == 1
    assert sast[0]["cwe_hypotheses"][0]["cwe"] == "CWE-94"
    assert len(ml) == 1
    assert ml[0]["provenance"][0]["model_id"] == "pydemo-gnn_v1"
    assert ml[0]["signals"][0]["score"] == 0.9

    # sast_only=True disables custom ML cleanly
    sast_only_env = scan_project(project_dir, models_root=models_root, sast_only=True)
    assert sast_only_env["scan"]["ml_status"]["pydemo"] == "disabled"
    assert len(sast_only_env["candidates"]) == 1
