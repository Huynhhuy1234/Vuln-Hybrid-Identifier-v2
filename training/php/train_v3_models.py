"""Train and evaluate PHP ast-node-ngram-v3 ML models on deduplicated data/php/php_labels.csv.

Produces:
  - models/php/php_v3_et/  (ExtraTrees + TF-IDF + ast-node-ngram-v3)
  - models/php/php_v3_lr/  (LogisticRegression + TF-IDF + ast-node-ngram-v3)
  - reports/module1_ml/php_v3_training_comparison.json

Evaluates each model on:
  - Split A: GroupShuffleSplit by `test_case_id` (75/25, seed=42) for 1:1 comparison with php_exp_08
  - Split B: GroupShuffleSplit by `template_group` (75/25, seed=42) for leak-free generalization
"""

from __future__ import annotations

import csv
import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupShuffleSplit

from module_static.ml.features.ast_ngrams import (
    FEATURE_SCHEMA_VERSION_V3,
    extract_features_v3,
)
from module_static.ml.predictor import load_model

SEED = 42


@dataclass(frozen=True)
class SampleRecord:
    """One deduplicated PHP benchmark record."""

    file_path: Path
    test_case_id: str
    template_group: str
    cwe: str
    label: int
    code_sha256: str


def load_clean_php_records(root: Path) -> tuple[list[SampleRecord], dict[str, int]]:
    """Load php_labels.csv, removing conflicting hashes and duplicate code bodies."""
    csv_path = root / "php_labels.csv"
    raw_rows: list[dict[str, str]] = []
    hash_labels: dict[str, set[str]] = {}
    with csv_path.open(encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            if row.get("status") != "ok":
                continue
            sha = (row.get("code_sha256") or "").strip()
            if sha:
                hash_labels.setdefault(sha, set()).add(row["label"])
            raw_rows.append(row)

    conflicting_hashes = {sha for sha, labels in hash_labels.items() if len(labels) > 1}
    seen_hashes: set[str] = set()
    records: list[SampleRecord] = []
    skipped_conflict = 0
    skipped_dup = 0

    for row in raw_rows:
        sha = (row.get("code_sha256") or "").strip()
        if sha in conflicting_hashes:
            skipped_conflict += 1
            continue
        if sha and sha in seen_hashes:
            skipped_dup += 1
            continue
        if sha:
            seen_hashes.add(sha)
        records.append(
            SampleRecord(
                file_path=root / row["file_path"],
                test_case_id=row["test_case_id"],
                template_group=row.get("template_group") or f"CWE-{row['cwe']}",
                cwe=row["cwe"],
                label=int(row["label"]),
                code_sha256=sha,
            )
        )

    audit = {
        "raw_ok_rows": len(raw_rows),
        "skipped_conflicting_hash_rows": skipped_conflict,
        "skipped_duplicate_code_rows": skipped_dup,
        "clean_unique_rows": len(records),
    }
    return records, audit


def _extract_one(record: SampleRecord) -> str:
    source = record.file_path.read_text(encoding="utf-8-sig", errors="replace")
    return extract_features_v3(source, "php")


def compute_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float) -> dict[str, Any]:
    """Compute binary classification metrics at a given probability threshold."""
    preds = (probs >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    pr_auc = float(average_precision_score(y_true, probs)) if len(set(y_true)) > 1 else 0.0
    return {
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "mcc": round(float(matthews_corrcoef(y_true, preds)), 4) if len(set(y_true)) > 1 else 0.0,
        "pr_auc": round(pr_auc, 4),
        "fpr": round(fpr, 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }


def pick_threshold_on_val(y_val: np.ndarray, probs_val: np.ndarray) -> float:
    """Select the probability threshold maximizing F1 on the validation split."""
    best_t = 0.5
    best_f1 = -1.0
    for t in np.arange(0.35, 0.86, 0.05):
        preds = (probs_val >= t).astype(int)
        score = float(f1_score(y_val, preds, zero_division=0))
        if score > best_f1:
            best_f1 = score
            best_t = float(round(t, 2))
    return best_t


def evaluate_split(
    *,
    docs: list[str],
    y: np.ndarray,
    cwes: list[str],
    groups: list[str],
    spec: dict[str, Any],
) -> tuple[Any, Any, float, dict[str, Any]]:
    """Train on train split, tune threshold on internal val, and evaluate on held-out test."""
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=SEED)
    train_idx, test_idx = next(splitter.split(docs, y, groups))

    # Internal validation split from train_idx for threshold tuning (never touch test_idx).
    train_groups = [groups[i] for i in train_idx]
    val_splitter = GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=SEED)
    sub_tr_rel, sub_val_rel = next(
        val_splitter.split([docs[i] for i in train_idx], y[train_idx], train_groups)
    )
    sub_tr_idx = train_idx[sub_tr_rel]
    sub_val_idx = train_idx[sub_val_rel]

    def _make_vec() -> TfidfVectorizer:
        return TfidfVectorizer(
            lowercase=False,
            token_pattern=r"[^\s]+",
            max_features=spec["max_vocab"],
            sublinear_tf=True,
        )

    def _make_clf() -> Any:
        if spec["algo"] == "ExtraTrees":
            return ExtraTreesClassifier(random_state=SEED, n_jobs=-1, **spec["params"])
        return LogisticRegression(random_state=SEED, **spec["params"])

    # Tune threshold on sub_tr -> sub_val
    val_vec = _make_vec()
    X_sub_tr = val_vec.fit_transform([docs[i] for i in sub_tr_idx])
    X_sub_val = val_vec.transform([docs[i] for i in sub_val_idx])
    val_clf = _make_clf()
    val_clf.fit(X_sub_tr, y[sub_tr_idx])
    val_probs = val_clf.predict_proba(X_sub_val)[:, 1]
    threshold = pick_threshold_on_val(y[sub_val_idx], val_probs)

    # Fit final model on full train_idx and evaluate on test_idx
    t0 = time.perf_counter()
    vectorizer = _make_vec()
    X_train = vectorizer.fit_transform([docs[i] for i in train_idx])
    X_test = vectorizer.transform([docs[i] for i in test_idx])
    model = _make_clf()
    model.fit(X_train, y[train_idx])
    train_seconds = round(time.perf_counter() - t0, 2)

    test_probs = model.predict_proba(X_test)[:, 1]
    y_test = y[test_idx]
    test_cwes = [cwes[i] for i in test_idx]

    overall = compute_metrics(y_test, test_probs, threshold)
    per_cwe: dict[str, Any] = {}
    for cwe_name in sorted(set(test_cwes), key=lambda x: int(x) if x.isdigit() else 99999):
        mask = np.array([c == cwe_name for c in test_cwes])
        if mask.sum() >= 20:
            per_cwe[f"CWE-{cwe_name}"] = compute_metrics(y_test[mask], test_probs[mask], threshold)

    eval_payload = {
        "overall": overall,
        "per_cwe": per_cwe,
        "threshold": threshold,
        "train_seconds": train_seconds,
        "train_samples": int(len(train_idx)),
        "test_samples": int(len(test_idx)),
        "feature_count": int(len(vectorizer.vocabulary_)),
    }
    return model, vectorizer, threshold, eval_payload


def save_artifact(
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
    """Persist model bundle compatible with module_static.ml.predictor.load_model()."""
    out_dir = models_root / "php" / version
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out_dir / "model.joblib")
    joblib.dump(vectorizer, out_dir / "vectorizer.joblib")
    metadata = {
        "model_id": f"php-{version}",
        "artifact_version": version,
        "language": "php",
        "feature_schema_version": FEATURE_SCHEMA_VERSION_V3,
        "preprocessing": {"ngrams": [1, 2, 3], "lowercase": False},
        "sklearn_version": sklearn.__version__,
        "threshold": threshold,
        "synthetic_test_only": False,
        "seed": SEED,
        "feature_count": int(len(vectorizer.vocabulary_)),
        "vocabulary_limit": spec["max_vocab"],
        "algorithm": spec["algo"],
        "vectorizer": "tfidf_sublinear",
        "hyperparameters": spec["params"],
    }
    (out_dir / "metadata.json").write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    evaluation = {
        "split_a_test_case_id": eval_split_a,
        "split_b_template_group_leakfree": eval_split_b,
    }
    (out_dir / "evaluation.json").write_text(
        json.dumps(evaluation, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    # Verify runtime loader compatibility immediately.
    load_model(models_root, "php", version)


def main() -> None:
    """Run full v3 feature extraction, dual-split training/evaluation, and artifact export."""
    data_root = Path("data/php")
    models_root = Path("models")
    reports_dir = Path("reports/module1_ml")
    reports_dir.mkdir(parents=True, exist_ok=True)

    print("Loading clean deduplicated PHP records...")
    records, audit = load_clean_php_records(data_root)
    print("Dataset audit:", audit)

    t0 = time.perf_counter()
    print(f"Extracting {FEATURE_SCHEMA_VERSION_V3} features for {len(records)} files...")
    with ThreadPoolExecutor(max_workers=8) as pool:
        docs = list(pool.map(_extract_one, records, chunksize=128))
    print(f"Feature extraction completed in {time.perf_counter() - t0:.1f}s")

    y = np.array([r.label for r in records], dtype=int)
    cwes = [r.cwe for r in records]
    case_groups = [r.test_case_id for r in records]
    template_groups = [r.template_group for r in records]

    specs = [
        {
            "version": "php_v3_et",
            "algo": "ExtraTrees",
            "max_vocab": 4000,
            "params": {
                "n_estimators": 150,
                "max_depth": 24,
                "min_samples_leaf": 2,
                "class_weight": "balanced",
            },
        },
        {
            "version": "php_v3_lr",
            "algo": "LogisticRegression",
            "max_vocab": 6000,
            "params": {
                "C": 1.0,
                "class_weight": "balanced",
                "max_iter": 1000,
            },
        },
    ]

    summary: dict[str, Any] = {
        "dataset_audit": audit,
        "feature_schema": FEATURE_SCHEMA_VERSION_V3,
        "models": {},
    }

    for spec in specs:
        ver = spec["version"]
        print(f"\n--- Training {ver} ({spec['algo']}) ---")
        model_a, vec_a, thresh_a, eval_a = evaluate_split(
            docs=docs, y=y, cwes=cwes, groups=case_groups, spec=spec
        )
        print(f"[{ver}] Split A (test_case_id): thresh={thresh_a} | {eval_a['overall']}")

        _model_b, _vec_b, thresh_b, eval_b = evaluate_split(
            docs=docs, y=y, cwes=cwes, groups=template_groups, spec=spec
        )
        print(f"[{ver}] Split B (template_group leak-free): thresh={thresh_b} | {eval_b['overall']}")

        save_artifact(
            models_root=models_root,
            version=ver,
            spec=spec,
            model=model_a,
            vectorizer=vec_a,
            threshold=thresh_a,
            eval_split_a=eval_a,
            eval_split_b=eval_b,
        )
        summary["models"][ver] = {
            "split_a_test_case_id": eval_a,
            "split_b_template_group_leakfree": eval_b,
        }

    out_report = reports_dir / "php_v3_training_comparison.json"
    out_report.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSaved training summary to {out_report}")


if __name__ == "__main__":
    main()
