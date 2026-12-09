"""Offline grouped splitting, tuning, evaluation, and artifact export."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GridSearchCV, GroupKFold, GroupShuffleSplit

from module_static.ml.features.ast_ngrams import FEATURE_SCHEMA_VERSION, extract_features
from training.common.dataset_loader import Sample


def _split(samples: list[Sample], seed: int) -> tuple[list[int], list[int], list[int]]:
    """Keep entire projects in exactly one train, validation, or test split."""
    groups = [sample.project_id for sample in samples]
    if len(set(groups)) < 3:
        raise ValueError("At least three project groups are required for held-out evaluation")
    indexes = np.arange(len(samples))
    first = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=seed)
    train_val, test = next(first.split(indexes, groups=groups))
    remaining = [groups[index] for index in train_val]
    second = GroupShuffleSplit(n_splits=1, test_size=0.33, random_state=seed + 1)
    train_sub, val_sub = next(second.split(train_val, groups=remaining))
    return train_val[train_sub].tolist(), train_val[val_sub].tolist(), test.tolist()


def _metrics(
    labels: list[int], predictions: list[int], probabilities: list[float] | None = None
) -> dict[str, Any]:
    """Compute binary classification metrics with explicit zero division."""
    return {
        "precision": float(precision_score(labels, predictions, zero_division=0)),
        "recall": float(recall_score(labels, predictions, zero_division=0)),
        "f1": float(f1_score(labels, predictions, zero_division=0)),
        "f1_micro": float(f1_score(labels, predictions, average="micro", zero_division=0)),
        "f1_macro": float(f1_score(labels, predictions, average="macro", zero_division=0)),
        "mcc": float(matthews_corrcoef(labels, predictions)),
        "confusion_matrix": confusion_matrix(labels, predictions, labels=[0, 1]).tolist(),
        "support": {"negative": labels.count(0), "positive": labels.count(1)},
        "pr_auc": (
            float(average_precision_score(labels, probabilities))
            if probabilities is not None and len(set(labels)) == 2
            else None
        ),
    }


def train_and_export(
    samples: list[Sample],
    output_dir: Path,
    *,
    seed: int = 42,
    tune: bool = False,
    synthetic: bool = False,
) -> dict[str, Any]:
    """Train a language-specific baseline and write versioned artifacts."""
    languages = {sample.language for sample in samples}
    if len(languages) != 1:
        raise ValueError("Training samples must have one language")
    synthetic = synthetic or any("synthetic" in sample.label_source.lower() for sample in samples)
    train, validation, test = _split(samples, seed)
    labels = [sample.label for sample in samples]
    if len({labels[index] for index in train}) != 2:
        raise ValueError("Training split must contain both labels")
    features = [extract_features(sample.source, sample.language) for sample in samples]
    vectorizer = CountVectorizer(token_pattern=r"[^ ]+", lowercase=False)
    train_vectors = vectorizer.fit_transform([features[index] for index in train])
    model = RandomForestClassifier(n_estimators=100, random_state=seed, n_jobs=1)
    started = time.perf_counter()
    if tune:
        train_groups = [samples[index].project_id for index in train]
        if len(set(train_groups)) < 3:
            raise ValueError("Tuning requires at least three training project groups")
        search = GridSearchCV(
            model,
            {"n_estimators": [50, 100], "max_depth": [None, 8]},
            cv=GroupKFold(n_splits=3),
            scoring="f1",
        )
        search.fit(train_vectors, [labels[index] for index in train], groups=train_groups)
        model = search.best_estimator_
    else:
        model.fit(train_vectors, [labels[index] for index in train])
    training_seconds = time.perf_counter() - started

    def evaluate(indexes: list[int]) -> dict[str, Any]:
        """Evaluate a held-out split using a training-fitted vectorizer."""
        vectors = vectorizer.transform([features[index] for index in indexes])
        started_inference = time.perf_counter()
        probabilities = model.predict_proba(vectors)[:, 1].tolist()
        predictions = [int(value >= 0.5) for value in probabilities]
        result = _metrics([labels[index] for index in indexes], predictions, probabilities)
        result["inference_seconds"] = time.perf_counter() - started_inference
        return result

    report = {
        "synthetic_test_only": synthetic,
        "split": {
            "train_projects": sorted({samples[index].project_id for index in train}),
            "validation_projects": sorted({samples[index].project_id for index in validation}),
            "test_projects": sorted({samples[index].project_id for index in test}),
        },
        "validation": evaluate(validation),
        "test": evaluate(test),
        "training_seconds": training_seconds,
    }
    output_dir.mkdir(parents=True, exist_ok=False)
    language = next(iter(languages))
    metadata = {
        "model_id": f"{language}-{output_dir.name}",
        "artifact_version": output_dir.name,
        "language": language,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "preprocessing": {"ngrams": [1, 2, 3], "lowercase": False},
        "sklearn_version": sklearn.__version__,
        "threshold": 0.5,
        "synthetic_test_only": synthetic,
        "seed": seed,
        "feature_count": len(vectorizer.vocabulary_),
    }
    joblib.dump(model, output_dir / "model.joblib")
    joblib.dump(vectorizer, output_dir / "vectorizer.joblib")
    (output_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    (output_dir / "evaluation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report
