"""Trusted, version-checked artifact loading and method-level inference."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import sklearn

from module_static.core.contracts import AnalysisResult, Diagnostic, Finding
from module_static.languages.index import ProjectIndex, node_text
from module_static.ml.features.ast_ngrams import (
    FEATURE_SCHEMA_VERSION,
    FEATURE_SCHEMA_VERSION_V4,
    SUPPORTED_FEATURE_SCHEMAS,
    extract_features_for_schema,
)


@dataclass
class ModelBundle:
    """A vetted model, vectorizer, and compatibility metadata."""

    model: Any
    vectorizer: Any
    metadata: dict[str, Any]


def load_model(
    models_root: Path, language: str, version: str, *, allow_synthetic: bool = False
) -> ModelBundle:
    """Load artifacts only from a configured local models directory."""
    if not re.fullmatch(r"[a-z][a-z0-9_]*", language) or not version.isidentifier():
        raise ValueError("Invalid language or model version")
    root = models_root.resolve(strict=True)
    directory = (root / language / version).resolve(strict=True)
    if not directory.is_relative_to(root):
        raise ValueError("Model path escapes trusted models directory")
    metadata = json.loads((directory / "metadata.json").read_text(encoding="utf-8"))
    if metadata.get("language") != language:
        raise ValueError("Model language mismatch")
    if metadata.get("artifact_version") != version:
        raise ValueError("Model artifact version mismatch")
    if metadata.get("feature_schema_version") not in SUPPORTED_FEATURE_SCHEMAS:
        raise ValueError("Incompatible feature schema")
    if metadata.get("preprocessing") != {"ngrams": [1, 2, 3], "lowercase": False}:
        raise ValueError("Incompatible preprocessing configuration")
    if metadata.get("sklearn_version", "").split(".")[:2] != sklearn.__version__.split(".")[:2]:
        raise ValueError("Incompatible scikit-learn version")
    if metadata.get("synthetic_test_only") and not allow_synthetic:
        raise ValueError("Synthetic test artifact cannot be used for runtime inference")
    # joblib uses pickle. Only operators' locally produced artifacts belong here.
    artifacts = [directory / "model.joblib", directory / "vectorizer.joblib"]
    for artifact in artifacts:
        if artifact.is_symlink() or not artifact.resolve(strict=True).is_relative_to(root):
            raise ValueError("Model artifact leaves trusted models directory")
    model = joblib.load(artifacts[0])
    vectorizer = joblib.load(artifacts[1])
    if model.n_features_in_ != metadata.get("feature_count") or len(
        vectorizer.vocabulary_
    ) != metadata.get("feature_count"):
        raise ValueError("Model/vectorizer feature count mismatch")
    return ModelBundle(model, vectorizer, metadata)


def predict_project(
    view: ProjectIndex, bundle: ModelBundle, *, plugin: Any = None
) -> AnalysisResult:
    """Classify each indexed method (or plugin-provided sink slices) without fabricating CWEs."""
    result = AnalysisResult()
    visited: set[tuple[str, str]] = set()
    threshold = float(bundle.metadata["threshold"])
    schema_version = str(bundle.metadata.get("feature_schema_version") or FEATURE_SCHEMA_VERSION)
    if plugin is None:
        from module_static.registry import LanguageRegistry

        registry = LanguageRegistry.discover()
        plugin = registry.plugins.get(view.language)
    slice_extractor = getattr(plugin, "extract_ml_slices", None) if plugin is not None else None
    feature_extractor = getattr(plugin, "extract_ml_features", None) if plugin is not None else None

    def _extract(src: str) -> str:
        if callable(feature_extractor):
            return str(feature_extractor(src, schema_version))
        return extract_features_for_schema(src, view.language, schema_version)

    for definitions in view.functions.values():
        for function in definitions:
            key = (function.file.relative_path, function.symbol)
            if key in visited:
                continue
            visited.add(key)
            method = function.body.parent or function.body
            method_source = node_text(method, function.file.source)
            if schema_version == FEATURE_SCHEMA_VERSION_V4 and callable(slice_extractor):
                slices = slice_extractor(method_source, base_line=method.start_point.row + 1)
                if not slices:
                    continue
                best_prob = -1.0
                best_slice = None
                for item in slices:
                    features = _extract(item.source)
                    vector = bundle.vectorizer.transform([features])
                    prob = float(bundle.model.predict_proba(vector)[0][1])
                    if prob > best_prob:
                        best_prob = prob
                        best_slice = item
                if best_slice is None or best_prob < threshold:
                    continue
                result.findings.append(
                    Finding(
                        language=view.language,
                        anchor={
                            "file_path": function.file.relative_path,
                            "start_line": best_slice.sink_line,
                            "end_line": best_slice.sink_end_line,
                            "symbol": function.symbol,
                            "granularity": "method",
                        },
                        cwe_hypotheses=[],
                        analysis_status="suspected",
                        signals=[
                            {
                                "backend_id": f"{view.language}-ml",
                                "kind": "ml",
                                "score": best_prob,
                                "score_type": "model_probability",
                                "calibrated": False,
                            }
                        ],
                        evidence=[
                            {
                                "kind": "ml_sink_slice",
                                "file_path": function.file.relative_path,
                                "line": best_slice.sink_line,
                                "expression": best_slice.sink_expression,
                            }
                        ],
                        provenance=[
                            {
                                "backend_id": f"{view.language}-ml",
                                "backend_version": "0.1.0",
                                "rule_id": None,
                                "model_id": bundle.metadata["model_id"],
                            }
                        ],
                    )
                )
                continue
            features = _extract(method_source)
            vector = bundle.vectorizer.transform([features])
            probability = float(bundle.model.predict_proba(vector)[0][1])
            if probability < threshold:
                continue
            result.findings.append(
                Finding(
                    language=view.language,
                    anchor={
                        "file_path": function.file.relative_path,
                        "start_line": method.start_point.row + 1,
                        "end_line": method.end_point.row + 1,
                        "symbol": function.symbol,
                        "granularity": "method",
                    },
                    cwe_hypotheses=[],
                    analysis_status="suspected",
                    signals=[
                        {
                            "backend_id": f"{view.language}-ml",
                            "kind": "ml",
                            "score": probability,
                            "score_type": "model_probability",
                            "calibrated": False,
                        }
                    ],
                    provenance=[
                        {
                            "backend_id": f"{view.language}-ml",
                            "backend_version": "0.1.0",
                            "rule_id": None,
                            "model_id": bundle.metadata["model_id"],
                        }
                    ],
                )
            )
    result.findings.sort(
        key=lambda item: (
            -(float(item.signals[0].get("score") or 0.0) if item.signals else 0.0),
            str(item.anchor.get("file_path") or ""),
            int(item.anchor.get("start_line") or 0),
        )
    )
    return result


def unavailable_diagnostic(language: str, reason: str) -> Diagnostic:
    """Describe unavailable inference without failing the static backend."""
    return Diagnostic("ml", reason, "warning", language, impact="SAST-only scan")
