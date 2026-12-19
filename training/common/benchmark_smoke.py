"""Small real-data smoke check for the benchmark training components."""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from collections import defaultdict
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import CountVectorizer

from module_static.ml.features.ast_ngrams import extract_features_with_status
from training.common.benchmark_experiment import SEED, _evaluate, _split
from training.common.benchmarks import load_benchmark


def smoke(language: str, dataset_root: Path, reports: Path) -> dict:
    """Exercise loading through export/reload on a reproducible real subset.

    Args:
        language: Java or PHP.
        dataset_root: Original benchmark root.
        reports: Directory for the non-final smoke status.

    Returns:
        Component and sample counts; no performance estimates.

    """
    rows, audit = load_benchmark(dataset_root, language)
    strata = defaultdict(list)
    for row in rows:
        strata[row.cwe, row.label].append(row)
    subset = [row for key in sorted(strata) for row in strata[key][:12]]
    valid, features, groups = [], [], []
    for row in subset:
        document, error = extract_features_with_status(
            row.path.read_text(encoding="utf-8"), language
        )
        if error or not document:
            continue
        valid.append(row)
        features.append(document)
        groups.append(hashlib.sha256(document.encode()).hexdigest())
    labels = np.array([row.label for row in valid], dtype=np.int8)
    partitions = _split(groups, labels)
    train, validation, test = (partitions[name] for name in ("train", "validation", "test"))
    vectorizer = CountVectorizer(token_pattern=r"[^ ]+", lowercase=False, max_features=500)
    x_train = vectorizer.fit_transform(features[index] for index in train)
    model = RandomForestClassifier(n_estimators=8, max_depth=6, random_state=SEED, n_jobs=1)
    model.fit(x_train, labels[train])
    with tempfile.TemporaryDirectory(prefix=f"module1-{language}-smoke-") as temp:
        model_path, vectorizer_path = Path(temp) / "model.joblib", Path(temp) / "vectorizer.joblib"
        joblib.dump(model, model_path)
        joblib.dump(vectorizer, vectorizer_path)
        loaded_model, loaded_vectorizer = joblib.load(model_path), joblib.load(vectorizer_path)
        probabilities = loaded_model.predict_proba(
            loaded_vectorizer.transform(features[index] for index in validation)
        )[:, 1]
        _evaluate(labels[validation], probabilities, 0.5)
        held_out = loaded_model.predict_proba(
            loaded_vectorizer.transform(features[index] for index in test)
        )[:, 1]
        _evaluate(labels[test], held_out, 0.5)
        reload_matches = np.array_equal(
            probabilities,
            model.predict_proba(vectorizer.transform(features[index] for index in validation))[
                :, 1
            ],
        )
    result = {
        "language": language,
        "source_files": audit["source_files"],
        "subset_selected": len(subset),
        "subset_parseable": len(valid),
        "split_counts": {name: len(indices) for name, indices in partitions.items()},
        "components": [
            "csv",
            "ast",
            "feature",
            "group_split",
            "fit",
            "evaluate",
            "joblib_export",
            "joblib_reload",
        ],
        "reload_matches": bool(reload_matches),
        "status": "success" if reload_matches else "failed",
        "note": "Subset smoke only; no detection metric is reported or used for selection.",
    }
    reports.mkdir(parents=True, exist_ok=True)
    (reports / f"{language}_smoke.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def main() -> None:
    """Run a small real-data pipeline smoke check."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--language", choices=["java", "php"], required=True)
    parser.add_argument("--dataset-root", type=Path, required=True)
    parser.add_argument("--reports", type=Path, default=Path("reports/module1_ml"))
    args = parser.parse_args()
    print(json.dumps(smoke(args.language, args.dataset_root, args.reports), indent=2))


if __name__ == "__main__":
    main()
