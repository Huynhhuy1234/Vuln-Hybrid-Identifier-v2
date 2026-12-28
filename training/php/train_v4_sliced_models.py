"""Train and evaluate VulEye-inspired sink-sliced PHP ML model (ast-node-ngram-v4).

Produces:
  - models/php/php_v4_slice_et/ (ExtraTrees + TF-IDF + sink-driven slicing + ast-node-ngram-v4)
  - reports/module1_ml/php_v4_sliced_training_comparison.json

Evaluates on the exact same Split A (test_case_id) and Split B (template_group)
as train_v3_models.py for apples-to-apples comparison.
"""

from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn

from module_static.ml.features.ast_ngrams import (
    FEATURE_SCHEMA_VERSION_V4,
    extract_features_v4,
)
from module_static.ml.predictor import load_model
from module_static.ml.slicer import slice_php_for_training
from training.php.train_v3_models import (
    SEED,
    SampleRecord,
    evaluate_split,
    load_clean_php_records,
)


def _extract_one_v4(record: SampleRecord) -> str:
    source = record.file_path.read_text(encoding="utf-8-sig", errors="replace")
    sliced = slice_php_for_training(source)
    return extract_features_v4(sliced, "php")


def save_v4_artifact(
    *,
    models_root: Path,
    version: str,
    spec: dict[str, Any],
    model: Any,
    vectorizer: Any,
    threshold: float,
    eval_split_a: dict[str, Any],
    eval_split_b: dict[str, Any],
) -> None:
    """Persist v4 model bundle compatible with module_static.ml.predictor.load_model()."""
    out_dir = models_root / "php" / version
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out_dir / "model.joblib")
    joblib.dump(vectorizer, out_dir / "vectorizer.joblib")
    metadata = {
        "model_id": f"php-{version}",
        "artifact_version": version,
        "language": "php",
        "feature_schema_version": FEATURE_SCHEMA_VERSION_V4,
        "preprocessing": {"ngrams": [1, 2, 3], "lowercase": False},
        "sklearn_version": sklearn.__version__,
        "threshold": threshold,
        "synthetic_test_only": False,
        "seed": SEED,
        "feature_count": int(len(vectorizer.vocabulary_)),
        "vocabulary_limit": spec["max_vocab"],
        "algorithm": spec["algo"],
        "vectorizer": "tfidf_sublinear",
        "slicing": "sink_driven_backward_slice",
        "hyperparameters": spec["params"],
        "split_a_metrics": eval_split_a["overall"],
        "split_b_metrics": eval_split_b["overall"],
    }
    (out_dir / "metadata.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
    )


def main() -> int:
    data_root = Path("data/php")
    models_root = Path("models")
    reports_root = Path("reports/module1_ml")
    reports_root.mkdir(parents=True, exist_ok=True)

    print("Loading deduplicated data/php/php_labels.csv ...", flush=True)
    records, audit = load_clean_php_records(data_root)
    print(f"Dataset audit: {audit}", flush=True)

    t0 = time.perf_counter()
    print(
        f"Extracting sink-driven slices + {FEATURE_SCHEMA_VERSION_V4} features for {len(records)} files ...",
        flush=True,
    )
    with ThreadPoolExecutor(max_workers=8) as pool:
        docs = list(pool.map(_extract_one_v4, records))
    extract_seconds = round(time.perf_counter() - t0, 2)
    print(f"Feature extraction completed in {extract_seconds}s", flush=True)

    y = np.array([r.label for r in records], dtype=int)
    cwes = [r.cwe for r in records]
    groups_a = [r.test_case_id for r in records]
    groups_b = [r.template_group for r in records]

    spec = {
        "algo": "ExtraTrees",
        "max_vocab": 4000,
        "params": {
            "n_estimators": 150,
            "max_depth": 24,
            "min_samples_leaf": 2,
            "class_weight": "balanced",
        },
    }
    version = "php_v4_slice_et"

    print(f"\n=== Training {version} (Split A: test_case_id) ===", flush=True)
    model_a, vec_a, thresh_a, eval_a = evaluate_split(
        docs=docs, y=y, cwes=cwes, groups=groups_a, spec=spec
    )
    print(f"  Split A overall (t={thresh_a}): {eval_a['overall']}", flush=True)

    print(f"=== Evaluating {version} (Split B: template_group) ===", flush=True)
    _, _, thresh_b, eval_b = evaluate_split(
        docs=docs, y=y, cwes=cwes, groups=groups_b, spec=spec
    )
    print(f"  Split B overall (t={thresh_b}): {eval_b['overall']}", flush=True)

    save_v4_artifact(
        models_root=models_root,
        version=version,
        spec=spec,
        model=model_a,
        vectorizer=vec_a,
        threshold=thresh_a,
        eval_split_a=eval_a,
        eval_split_b=eval_b,
    )
    bundle = load_model(models_root, "php", version)
    print(
        f"  Verified load_model('php', '{version}'): {bundle.metadata['feature_count']} features, threshold={bundle.metadata['threshold']}",
        flush=True,
    )

    report = {
        "dataset_audit": audit,
        "feature_schema": FEATURE_SCHEMA_VERSION_V4,
        "extract_seconds": extract_seconds,
        "models": {
            version: {
                "split_a_test_case_id": eval_a,
                "split_b_template_group": eval_b,
            }
        },
    }
    out_report = reports_root / "php_v4_sliced_training_comparison.json"
    out_report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\nWrote {out_report}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
