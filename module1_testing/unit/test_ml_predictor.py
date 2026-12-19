"""PHP model loading and method-level prediction tests using trusted stubs."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import sklearn

from module_static.languages.php.plugin import PhpPlugin
from module_static.ml import predictor
from module_static.ml.features.ast_ngrams import FEATURE_SCHEMA_VERSION


class StubModel:
    """A deterministic binary model with no deserialization."""

    n_features_in_ = 1

    def __init__(self, probability: float = 0.8) -> None:
        self.probability = probability

    def predict_proba(self, vector):
        """Return one configured positive-class probability."""
        return [[1 - self.probability, self.probability]]


class StubVectorizer:
    """A minimal one-feature vectorizer."""

    vocabulary_ = {"node": 0}

    def transform(self, texts):
        """Record a single feature document."""
        return texts


def _metadata(version: str = "v1") -> dict:
    """Create compatible local test metadata."""
    return {"language": "php", "artifact_version": version,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "preprocessing": {"ngrams": [1, 2, 3], "lowercase": False},
            "sklearn_version": sklearn.__version__, "feature_count": 1,
            "threshold": 0.5, "model_id": "stub"}


def _model_dir(tmp_path: Path, metadata: dict) -> Path:
    """Write metadata and inert artifact bytes for mocked loading."""
    folder = tmp_path / "models" / "php" / metadata["artifact_version"]
    folder.mkdir(parents=True)
    (folder / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
    (folder / "model.joblib").write_bytes(b"stub")
    (folder / "vectorizer.joblib").write_bytes(b"stub")
    return folder.parents[1]


def _mock_loader(monkeypatch) -> None:
    """Prevent any pickle loading in the unit suite."""
    monkeypatch.setattr(predictor.joblib, "load", lambda path: StubModel()
                        if Path(path).name == "model.joblib" else StubVectorizer())


def test_invalid_model_version_is_rejected(tmp_path: Path) -> None:
    """A path-like version must fail before artifact access."""
    with pytest.raises(ValueError, match="Invalid language"):
        predictor.load_model(tmp_path, "php", "../v1")


def test_missing_model_directory_is_reported(tmp_path: Path) -> None:
    """An absent configured version must raise FileNotFoundError."""
    tmp_path.joinpath("models").mkdir()
    with pytest.raises(FileNotFoundError):
        predictor.load_model(tmp_path / "models", "php", "v1")


def test_metadata_language_mismatch_is_rejected(tmp_path: Path) -> None:
    """A Java-labeled artifact cannot be loaded as PHP."""
    metadata = _metadata()
    metadata["language"] = "java"
    with pytest.raises(ValueError, match="language mismatch"):
        predictor.load_model(_model_dir(tmp_path, metadata), "php", "v1")


def test_metadata_version_mismatch_is_rejected(tmp_path: Path) -> None:
    """Selected version must agree with embedded artifact metadata."""
    metadata = _metadata()
    root = _model_dir(tmp_path, metadata)
    metadata["artifact_version"] = "v2"
    (root / "php" / "v1" / "metadata.json").write_text(json.dumps(metadata), encoding="utf-8")
    with pytest.raises(ValueError, match="version mismatch"):
        predictor.load_model(root, "php", "v1")


def test_feature_schema_mismatch_is_rejected(tmp_path: Path) -> None:
    """An incompatible AST feature schema must fail before deserialization."""
    metadata = _metadata()
    metadata["feature_schema_version"] = "other"
    with pytest.raises(ValueError, match="feature schema"):
        predictor.load_model(_model_dir(tmp_path, metadata), "php", "v1")


def test_preprocessing_mismatch_is_rejected(tmp_path: Path) -> None:
    """Changed n-gram preprocessing must reject an incompatible bundle."""
    metadata = _metadata()
    metadata["preprocessing"]["lowercase"] = True
    with pytest.raises(ValueError, match="preprocessing"):
        predictor.load_model(_model_dir(tmp_path, metadata), "php", "v1")


def test_mocked_artifact_loading_returns_bundle(tmp_path: Path, monkeypatch) -> None:
    """A compatible metadata file must load both stub interfaces."""
    _mock_loader(monkeypatch)
    bundle = predictor.load_model(_model_dir(tmp_path, _metadata()), "php", "v1")
    assert isinstance(bundle.model, StubModel)
    assert isinstance(bundle.vectorizer, StubVectorizer)


def test_synthetic_artifact_requires_opt_in(tmp_path: Path) -> None:
    """Test-only metadata must be rejected by normal runtime loading."""
    metadata = _metadata()
    metadata["synthetic_test_only"] = True
    with pytest.raises(ValueError, match="Synthetic test artifact"):
        predictor.load_model(_model_dir(tmp_path, metadata), "php", "v1")


def test_feature_count_mismatch_is_rejected(tmp_path: Path, monkeypatch) -> None:
    """Model width and metadata must agree before prediction."""
    _mock_loader(monkeypatch)
    metadata = _metadata()
    metadata["feature_count"] = 2
    with pytest.raises(ValueError, match="feature count mismatch"):
        predictor.load_model(_model_dir(tmp_path, metadata), "php", "v1")


def test_high_probability_becomes_method_warning(php_project, monkeypatch) -> None:
    """An above-threshold method prediction must have no invented CWE or sink."""
    root, path = php_project("<?php function demo() { return 1; }")
    view = PhpPlugin().build_index(root, [path])
    monkeypatch.setattr(predictor, "extract_features", lambda source, language: "node")
    result = predictor.predict_project(view, predictor.ModelBundle(
        StubModel(0.8), StubVectorizer(), _metadata()))
    assert len(result.findings) == 1
    assert result.findings[0].anchor["granularity"] == "method"
    assert result.findings[0].cwe_hypotheses == []


def test_below_threshold_is_not_emitted(php_project, monkeypatch) -> None:
    """A low model probability must not become a warning."""
    root, path = php_project("<?php function demo() { return 1; }")
    view = PhpPlugin().build_index(root, [path])
    monkeypatch.setattr(predictor, "extract_features", lambda source, language: "node")
    result = predictor.predict_project(view, predictor.ModelBundle(
        StubModel(0.1), StubVectorizer(), _metadata()))
    assert result.findings == []


def test_unavailable_diagnostic_states_sast_fallback() -> None:
    """Missing ML must be represented as an explicit diagnostic."""
    diagnostic = predictor.unavailable_diagnostic("php", "missing_model")
    assert diagnostic.stage == "ml" and diagnostic.impact == "SAST-only scan"
