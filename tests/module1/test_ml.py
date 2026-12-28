"""Synthetic, temporary ML pipeline checks; no production model is created."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from module_static.languages.index import build_index
from module_static.ml.features.ast_ngrams import extract_features
from module_static.ml.predictor import load_model, predict_project
from training.common.dataset_loader import Sample, load_samples
from training.common.pipeline import train_and_export


@pytest.mark.parametrize("language", ["java", "php"])
def test_synthetic_training_and_runtime_parity(tmp_path: Path, language: str) -> None:
    """Both languages can train, serialize, reload, and predict a method."""
    samples = []
    for project in range(8):
        for label in (0, 1):
            if language == "java":
                source = (
                    f"void f{project}{label}() {{ "
                    + ("Runtime.getRuntime().exec(input);" if label else "int x = 1;")
                    + " }"
                )
            else:
                source = (
                    f"function f{project}{label}() {{ "
                    + ("system($input);" if label else "$x = 1;")
                    + " }"
                )
            samples.append(
                Sample(
                    f"s{project}{label}",
                    language,
                    f"p{project}",
                    "sample",
                    "f",
                    label,
                    source,
                    "synthetic test",
                )
            )
    root = tmp_path / "models"
    output = root / language / "v1"
    report = train_and_export(samples, output, synthetic=True)
    assert report["synthetic_test_only"] is True
    assert not (set(report["split"]["train_projects"]) & set(report["split"]["test_projects"]))
    with pytest.raises(ValueError, match="Synthetic"):
        load_model(root, language, "v1")
    bundle = load_model(root, language, "v1", allow_synthetic=True)
    metadata_path = output / "metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["feature_schema_version"] = "incompatible"
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    with pytest.raises(ValueError, match="feature schema"):
        load_model(root, language, "v1", allow_synthetic=True)
    metadata["feature_schema_version"] = bundle.metadata["feature_schema_version"]
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    extension = ".java" if language == "java" else ".php"
    content = (
        f"class Sample {{ {samples[1].source} }}"
        if language == "java"
        else f"<?php {samples[1].source}"
    )
    source_file = tmp_path / f"sample{extension}"
    source_file.write_text(content, encoding="utf-8")
    view = build_index(tmp_path, [source_file], language)
    bundle.metadata["threshold"] = 0.0
    findings = predict_project(view, bundle).findings
    expected = float(
        bundle.model.predict_proba(
            bundle.vectorizer.transform([extract_features(samples[1].source, language)])
        )[0][1]
    )
    assert len(findings) == 1
    assert findings[0].signals[0]["score"] == pytest.approx(expected)
    assert findings[0].anchor["granularity"] == "method"
    assert findings[0].paths == []


def test_dataset_adapter_and_incompatible_model(tmp_path: Path) -> None:
    """JSON manifests validate labels and model schema versions."""
    manifest = tmp_path / "manifest.json"
    record = {
        "sample_id": "one",
        "language": "php",
        "project_id": "p1",
        "file_path": "a.php",
        "symbol": "f",
        "label": 1,
        "source": "function f() {}",
        "label_source": "test",
    }
    manifest.write_text(json.dumps({"samples": [record]}), encoding="utf-8")
    assert load_samples(tmp_path, "php")[0].label == 1
    record["label"] = 2
    manifest.write_text(json.dumps({"samples": [record]}), encoding="utf-8")
    with pytest.raises(ValueError, match="Binary label"):
        load_samples(tmp_path, "php")


def test_jsonl_and_csv_adapters(tmp_path: Path) -> None:
    """Both tabular adapters use the same strict manifest validation."""
    record = {
        "sample_id": "one",
        "language": "java",
        "project_id": "p1",
        "file_path": "A.java",
        "symbol": "f",
        "label": 0,
        "source": "void f() {}",
        "label_source": "synthetic",
    }
    jsonl = tmp_path / "samples.jsonl"
    jsonl.write_text(json.dumps(record) + "\n", encoding="utf-8")
    assert load_samples(jsonl, "java")[0].sample_id == "one"
    csv_path = tmp_path / "samples.csv"
    csv_path.write_text(
        ",".join(record) + "\n" + ",".join(str(value) for value in record.values()) + "\n",
        encoding="utf-8",
    )
    assert load_samples(csv_path, "java")[0].label == 0
