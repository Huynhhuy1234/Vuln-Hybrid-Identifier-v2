"""Bounded, reproducible file-level benchmark training experiment."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.model_selection import GroupShuffleSplit

from module_static.ml.features.ast_ngrams import (
    FEATURE_SCHEMA_VERSION,
    extract_features_with_status,
)
from training.common.benchmarks import BenchmarkRow, load_benchmark
from training.common.pipeline import _metrics

SEED = 42
CONFIGURATIONS: tuple[dict[str, Any], ...] = (
    {
        "n_estimators": 40,
        "max_depth": 12,
        "min_samples_split": 4,
        "min_samples_leaf": 2,
        "max_features": "sqrt",
        "class_weight": None,
    },
    {
        "n_estimators": 64,
        "max_depth": 18,
        "min_samples_split": 4,
        "min_samples_leaf": 2,
        "max_features": "sqrt",
        "class_weight": "balanced_subsample",
    },
    {
        "n_estimators": 80,
        "max_depth": 24,
        "min_samples_split": 2,
        "min_samples_leaf": 1,
        "max_features": 0.3,
        "class_weight": "balanced_subsample",
    },
)
FIELDS = (
    "experiment_id",
    "language",
    "dataset_sha256",
    "dataset_samples",
    "cwe_count",
    "cwe_coverage",
    "split_id",
    "train_split_id",
    "validation_split_id",
    "feature_schema",
    "max_features_vocabulary",
    "seed",
    "n_estimators",
    "max_depth",
    "min_samples_split",
    "min_samples_leaf",
    "max_features",
    "class_weight",
    "cv",
    "threshold",
    "precision",
    "recall",
    "f1",
    "f2",
    "fpr",
    "train_seconds",
    "status",
    "error",
    "selected",
)


def _evaluate(labels: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict:
    """Measure binary performance with an explicit negative-class denominator."""
    actual = labels.astype(int).tolist()
    predicted = (probabilities >= threshold).astype(int).tolist()
    result = _metrics(actual, predicted, probabilities.tolist())
    tn, fp = result["confusion_matrix"][0]
    result["f2"] = (
        5 * result["precision"] * result["recall"] / (4 * result["precision"] + result["recall"])
        if 4 * result["precision"] + result["recall"]
        else 0.0
    )
    result["fpr"] = fp / (tn + fp) if tn + fp else None
    return result


def _split(groups: list[str], labels: np.ndarray) -> dict[str, list[int]]:
    """Create group-disjoint 70/15/15 partitions with both classes."""
    indexes = np.arange(len(groups))
    for attempt in range(30):
        first = GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=SEED + attempt)
        train_val, test = next(first.split(indexes, groups=groups))
        second = GroupShuffleSplit(n_splits=1, test_size=0.1765, random_state=SEED + attempt + 100)
        relative_train, relative_val = next(
            second.split(train_val, groups=np.array(groups)[train_val])
        )
        train = train_val[relative_train]
        val = train_val[relative_val]
        if all(set(labels[part]) == {0, 1} for part in (train, val, test)):
            return {"train": train.tolist(), "validation": val.tolist(), "test": test.tolist()}
    raise ValueError("Unable to create group-disjoint splits containing both labels")


def _write_csv(path: Path, records: list[dict]) -> None:
    """Write an experiment table after every attempted configuration."""
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(records)


def run_experiment(
    language: str, root: Path, reports: Path, models: Path, version: str, vocabulary: int = 2500
) -> dict:
    """Validate, split, train, select and test one language benchmark.

    Args:
        language: Supported language.
        root: Original benchmark directory.
        reports: Destination for reproducibility and metrics files.
        models: Root of trusted, versioned model artifacts.
        version: New artifact version; existing versions are never replaced.
        vocabulary: Maximum training-fitted feature vocabulary.

    Returns:
        Full measured experiment summary.

    """
    reports.mkdir(parents=True, exist_ok=True)
    output = models / language / version
    if output.exists():
        raise FileExistsError(f"Model version already exists: {output}")
    rows, audit = load_benchmark(root, language)
    dataset_hash = hashlib.sha256(Path(audit["csv"]).read_bytes()).hexdigest()
    documents: list[str] = []
    valid_rows: list[BenchmarkRow] = []
    structural_groups: list[str] = []
    excluded = Counter(audit["excluded_reasons"])
    for number, row in enumerate(rows, 1):
        try:
            source = row.path.read_text(encoding="utf-8")
            document, parse_error = extract_features_with_status(source, language)
        except (OSError, UnicodeError, RecursionError) as error:
            excluded[type(error).__name__] += 1
            continue
        if parse_error or not document:
            excluded["ast_parse_error" if parse_error else "empty_features"] += 1
            continue
        valid_rows.append(row)
        documents.append(document)
        structural_groups.append(hashlib.sha256(document.encode()).hexdigest())
        if number % 5000 == 0:
            print(f"{language}: extracted {number}/{len(rows)} files", flush=True)
    del rows
    labels = np.array([row.label for row in valid_rows], dtype=np.int8)
    if len(valid_rows) < 100 or set(labels) != {0, 1}:
        raise ValueError("Insufficient parsed samples with both labels")
    partitions = _split(structural_groups, labels)
    manifest = []
    split_for_index = {index: name for name, indices in partitions.items() for index in indices}
    for index, row in enumerate(valid_rows):
        manifest.append(
            {
                "sample_id": row.sample_id,
                "file_path": row.relative_path,
                "test_case_id": row.test_case_id,
                "cwe": row.cwe,
                "label": row.label,
                "structural_group": structural_groups[index],
                "split": split_for_index[index],
            }
        )
    manifest_path = reports / f"{language}_split_manifest.csv"
    with manifest_path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(manifest[0]))
        writer.writeheader()
        writer.writerows(manifest)
    split_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    vectorizer = CountVectorizer(
        token_pattern=r"[^ ]+", lowercase=False, max_features=vocabulary, dtype=np.int32
    )
    train_ids, val_ids, test_ids = (partitions[name] for name in ("train", "validation", "test"))
    x_train = vectorizer.fit_transform(documents[index] for index in train_ids)
    x_val = vectorizer.transform(documents[index] for index in val_ids)
    x_test = vectorizer.transform(documents[index] for index in test_ids)
    del documents
    trials: list[dict] = []
    csv_path = reports / f"{language}_hyperparameter_results.csv"
    best_model = None
    best_score = (-1.0, -1.0)
    best_metrics = None
    best_threshold = 0.5
    best_config = None
    training_seconds = 0.0
    for number, config in enumerate(CONFIGURATIONS, 1):
        experiment_id = f"{language}-rf-{number:02d}"
        record = {
            "experiment_id": experiment_id,
            "language": language,
            "dataset_sha256": dataset_hash,
            "dataset_samples": len(valid_rows),
            "cwe_count": len({row.cwe for row in valid_rows}),
            "cwe_coverage": ";".join(sorted({row.cwe for row in valid_rows})),
            "split_id": split_hash,
            "train_split_id": f"{split_hash}:train",
            "validation_split_id": f"{split_hash}:validation",
            "feature_schema": FEATURE_SCHEMA_VERSION,
            "max_features_vocabulary": vocabulary,
            "seed": SEED,
            **config,
            "cv": "none; held-out validation",
            "selected": False,
            "status": "interrupted",
            "error": "",
        }
        trials.append(record)
        _write_csv(csv_path, trials)
        started = time.perf_counter()
        try:
            model = RandomForestClassifier(**config, random_state=SEED, n_jobs=1)
            model.fit(x_train, labels[train_ids])
            duration = time.perf_counter() - started
            training_seconds += duration
            probabilities = model.predict_proba(x_val)[:, 1]
            choices = [
                (threshold, _evaluate(labels[val_ids], probabilities, threshold))
                for threshold in (0.35, 0.5, 0.65)
            ]
            threshold, metrics = max(
                choices,
                key=lambda pair: (pair[1]["f2"], -(pair[1]["fpr"] or 0), pair[1]["precision"]),
            )
            record.update(
                {
                    "threshold": threshold,
                    "precision": metrics["precision"],
                    "recall": metrics["recall"],
                    "f1": metrics["f1"],
                    "f2": metrics["f2"],
                    "fpr": metrics["fpr"],
                    "train_seconds": duration,
                    "status": "success",
                }
            )
            score = (metrics["f2"], -(metrics["fpr"] or 0))
            if score > best_score:
                best_model, best_score = model, score
                best_metrics, best_threshold, best_config = metrics, threshold, config
                for trial in trials:
                    trial["selected"] = trial is record
        except (MemoryError, ValueError) as error:
            record.update(
                {
                    "status": "failed",
                    "error": str(error),
                    "train_seconds": time.perf_counter() - started,
                }
            )
        _write_csv(csv_path, trials)
        print(f"{experiment_id}: {record['status']}, validation F2={record.get('f2')}", flush=True)
    if best_model is None:
        raise ValueError("Every training configuration failed")
    started = time.perf_counter()
    test_probabilities = best_model.predict_proba(x_test)[:, 1]
    test_metrics = _evaluate(labels[test_ids], test_probabilities, best_threshold)
    test_metrics["inference_seconds"] = time.perf_counter() - started
    per_cwe = {}
    for cwe in sorted({row.cwe for row in valid_rows}):
        selected = [offset for offset, index in enumerate(test_ids) if valid_rows[index].cwe == cwe]
        if selected:
            subset = _evaluate(
                labels[np.array(test_ids)[selected]], test_probabilities[selected], best_threshold
            )
            if len(set(labels[np.array(test_ids)[selected]])) < 2:
                subset["precision"] = (
                    None if subset["support"]["positive"] == 0 else subset["precision"]
                )
                subset["recall"] = None if subset["support"]["positive"] == 0 else subset["recall"]
                subset["f1"] = None if subset["support"]["positive"] == 0 else subset["f1"]
                subset["f2"] = None if subset["support"]["positive"] == 0 else subset["f2"]
            per_cwe[cwe] = subset
    distribution = {}
    for cwe in sorted({row.cwe for row in valid_rows}):
        counts = Counter(row.label for row in valid_rows if row.cwe == cwe)
        distribution[cwe] = {"safe": counts[0], "vulnerable": counts[1]}
    with (reports / f"{language}_cwe_distribution.csv").open(
        "w", encoding="utf-8", newline=""
    ) as stream:
        writer = csv.writer(stream)
        writer.writerow(["cwe", "safe", "vulnerable", "total"])
        for cwe, counts in distribution.items():
            writer.writerow([cwe, counts["safe"], counts["vulnerable"], sum(counts.values())])
    duplicate_counts = Counter(structural_groups)
    group_labels: dict[str, set[int]] = {}
    for group, label in zip(structural_groups, labels, strict=True):
        group_labels.setdefault(group, set()).add(int(label))
    audit.update(
        {
            "valid_samples": len(valid_rows),
            "excluded_samples": sum(excluded.values()),
            "excluded_reasons": dict(excluded),
            "cwe_distribution": distribution,
            "structural_duplicate_groups": sum(count > 1 for count in duplicate_counts.values()),
            "structural_duplicate_samples": sum(
                count for count in duplicate_counts.values() if count > 1
            ),
            "conflicting_structural_groups": sum(
                len(group_labels[key]) > 1 for key, count in duplicate_counts.items() if count > 1
            ),
        }
    )
    split_counts = {
        name: {
            "samples": len(indices),
            "safe": int(sum(labels[indices] == 0)),
            "vulnerable": int(sum(labels[indices] == 1)),
        }
        for name, indices in partitions.items()
    }
    summary = {
        "language": language,
        "dataset": audit,
        "split": split_counts,
        "split_manifest": str(manifest_path),
        "split_sha256": split_hash,
        "dataset_sha256": dataset_hash,
        "feature_schema": FEATURE_SCHEMA_VERSION,
        "vocabulary_size": len(vectorizer.vocabulary_),
        "vocabulary_limit": vocabulary,
        "best_hyperparameters": best_config,
        "threshold": best_threshold,
        "validation": best_metrics,
        "test": test_metrics,
        "per_cwe_test": per_cwe,
        "training_seconds": training_seconds,
        "trials": trials,
        "model_path": str(output),
    }
    output.mkdir(parents=True, exist_ok=False)
    metadata = {
        "model_id": f"{language}-{version}",
        "artifact_version": version,
        "language": language,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "preprocessing": {"ngrams": [1, 2, 3], "lowercase": False},
        "sklearn_version": sklearn.__version__,
        "threshold": best_threshold,
        "synthetic_test_only": False,
        "seed": SEED,
        "feature_count": len(vectorizer.vocabulary_),
        "vocabulary_limit": vocabulary,
        "hyperparameters": best_config,
        "dataset_sha256": dataset_hash,
        "split_sha256": split_hash,
        "split_manifest": str(manifest_path),
    }
    joblib.dump(best_model, output / "model.joblib")
    joblib.dump(vectorizer, output / "vectorizer.joblib")
    (output / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    (output / "evaluation.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (reports / f"{language}_experiment.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    return summary


def main() -> None:
    """Run one language experiment from its original benchmark directory."""
    parser = argparse.ArgumentParser(description="Train a file-level benchmark Random Forest")
    parser.add_argument("--language", choices=["java", "php"], required=True)
    parser.add_argument("--dataset-root", type=Path, required=True)
    parser.add_argument("--reports", type=Path, default=Path("reports/module1_ml"))
    parser.add_argument("--models-root", type=Path, default=Path("models"))
    parser.add_argument("--version", default="benchmark_v1")
    parser.add_argument("--vocabulary", type=int, default=2500)
    args = parser.parse_args()
    if args.vocabulary <= 0:
        parser.error("--vocabulary must be positive")
    result = run_experiment(
        args.language,
        args.dataset_root,
        args.reports,
        args.models_root,
        args.version,
        args.vocabulary,
    )
    print(
        json.dumps(
            {
                key: result[key]
                for key in (
                    "language",
                    "split",
                    "best_hyperparameters",
                    "threshold",
                    "validation",
                    "test",
                    "model_path",
                )
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
