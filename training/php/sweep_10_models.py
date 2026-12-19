"""Train and evaluate 10 diverse PHP AST-ngram ML models on data/php with CWE-89/79 breakdown."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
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
    FEATURE_SCHEMA_VERSION,
    extract_features,
)
from module_static.ml.predictor import load_model
from training.common.benchmarks import load_benchmark

SEED = 42

MODEL_SPECS: tuple[dict[str, Any], ...] = (
    {
        "version": "php_exp_01",
        "algo": "RandomForest",
        "vectorizer": "count",
        "max_vocab": 2500,
        "params": {"n_estimators": 80, "max_depth": 12, "min_samples_leaf": 2, "class_weight": None},
        "threshold": 0.50,
    },
    {
        "version": "php_exp_02",
        "algo": "RandomForest",
        "vectorizer": "count",
        "max_vocab": 2500,
        "params": {"n_estimators": 120, "max_depth": 18, "min_samples_leaf": 2, "class_weight": None},
        "threshold": 0.60,
    },
    {
        "version": "php_exp_03",
        "algo": "RandomForest",
        "vectorizer": "count",
        "max_vocab": 2500,
        "params": {"n_estimators": 150, "max_depth": 24, "min_samples_leaf": 1, "class_weight": "balanced"},
        "threshold": 0.50,
    },
    {
        "version": "php_exp_04",
        "algo": "RandomForest",
        "vectorizer": "tfidf",
        "max_vocab": 2500,
        "params": {"n_estimators": 100, "max_depth": 16, "min_samples_leaf": 4, "class_weight": None},
        "threshold": 0.50,
    },
    {
        "version": "php_exp_05",
        "algo": "RandomForest",
        "vectorizer": "tfidf",
        "max_vocab": 2500,
        "params": {
            "n_estimators": 120,
            "max_depth": 20,
            "min_samples_leaf": 2,
            "class_weight": "balanced_subsample",
        },
        "threshold": 0.55,
    },
    {
        "version": "php_exp_06",
        "algo": "RandomForest",
        "vectorizer": "tfidf",
        "max_vocab": 4000,
        "params": {"n_estimators": 200, "max_depth": None, "min_samples_leaf": 3, "class_weight": None},
        "threshold": 0.65,
    },
    {
        "version": "php_exp_07",
        "algo": "ExtraTrees",
        "vectorizer": "tfidf",
        "max_vocab": 2500,
        "params": {"n_estimators": 120, "max_depth": 20, "min_samples_leaf": 2, "class_weight": None},
        "threshold": 0.55,
    },
    {
        "version": "php_exp_08",
        "algo": "ExtraTrees",
        "vectorizer": "count",
        "max_vocab": 2500,
        "params": {"n_estimators": 150, "max_depth": 24, "min_samples_leaf": 2, "class_weight": "balanced"},
        "threshold": 0.60,
    },
    {
        "version": "php_exp_09",
        "algo": "LogisticRegression",
        "vectorizer": "tfidf",
        "max_vocab": 2500,
        "params": {"C": 1.0, "class_weight": None, "max_iter": 1000},
        "threshold": 0.55,
    },
    {
        "version": "php_exp_10",
        "algo": "LogisticRegression",
        "vectorizer": "tfidf",
        "max_vocab": 4000,
        "params": {"C": 0.3, "class_weight": "balanced", "max_iter": 1000},
        "threshold": 0.65,
    },
)


def _compute_metrics(y_true: np.ndarray, probs: np.ndarray, threshold: float) -> dict[str, Any]:
    preds = (probs >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    pr_auc = (
        float(average_precision_score(y_true, probs))
        if len(set(y_true.tolist())) == 2
        else None
    )
    return {
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "mcc": round(float(matthews_corrcoef(y_true, preds)), 4),
        "pr_auc": round(pr_auc, 4) if pr_auc is not None else None,
        "fpr": round(fpr, 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }


def _build_vectorizer(kind: str, max_vocab: int) -> Any:
    if kind == "tfidf":
        return TfidfVectorizer(
            token_pattern=r"[^ ]+",
            lowercase=False,
            max_features=max_vocab,
            sublinear_tf=True,
        )
    return CountVectorizer(
        token_pattern=r"[^ ]+",
        lowercase=False,
        max_features=max_vocab,
    )


def _build_estimator(algo: str, params: dict[str, Any]) -> Any:
    if algo == "RandomForest":
        return RandomForestClassifier(random_state=SEED, n_jobs=-1, **params)
    if algo == "ExtraTrees":
        return ExtraTreesClassifier(random_state=SEED, n_jobs=-1, **params)
    if algo == "LogisticRegression":
        return LogisticRegression(random_state=SEED, solver="lbfgs", **params)
    raise ValueError(f"Unsupported algo: {algo}")


def main() -> None:
    data_root = Path("data/php")
    models_root = Path("models")
    out_report = Path("reports/module1_ml/php_10_models_summary.json")
    out_report.parent.mkdir(parents=True, exist_ok=True)

    t0 = time.perf_counter()
    rows, audit = load_benchmark(data_root, "php")
    print(f"Loaded {len(rows)} PHP benchmark rows in {time.perf_counter() - t0:.1f}s")

    # Extract AST-ngram features once for all rows.
    t_feat = time.perf_counter()
    features: list[str] = []
    labels = np.array([r.label for r in rows], dtype=int)
    groups = np.array([r.test_case_id for r in rows])
    cwes = np.array([r.cwe for r in rows])
    for idx, row in enumerate(rows, 1):
        src = row.path.read_text(encoding="utf-8", errors="ignore")
        features.append(extract_features(src, "php"))
        if idx % 10000 == 0:
            print(f"  extracted {idx}/{len(rows)} features ({time.perf_counter() - t_feat:.1f}s)")
    print(f"Feature extraction finished in {time.perf_counter() - t_feat:.1f}s")

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=SEED)
    train_idx, test_idx = next(splitter.split(np.arange(len(rows)), labels, groups=groups))
    train_feats = [features[i] for i in train_idx]
    test_feats = [features[i] for i in test_idx]
    y_train = labels[train_idx]
    y_test = labels[test_idx]
    cwe_test = cwes[test_idx]

    mask_89 = cwe_test == "CWE-89"
    mask_79 = cwe_test == "CWE-79"
    mask_89_79 = mask_89 | mask_79
    print(
        f"Split: train={len(train_idx)}, test={len(test_idx)} "
        f"(CWE-89={int(mask_89.sum())}, CWE-79={int(mask_79.sum())})"
    )

    # Pre-fit unique vectorizers once so identical vectorizers are shared cleanly.
    vec_cache: dict[tuple[str, int], tuple[Any, Any, Any]] = {}
    results: list[dict[str, Any]] = []

    # Evaluate existing benchmark_v1 baseline on the exact same held-out test split.
    try:
        base_bundle = load_model(models_root, "php", "benchmark_v1")
        X_test_base = base_bundle.vectorizer.transform(test_feats)
        probs_base = base_bundle.model.predict_proba(X_test_base)[:, 1]
        thr_base = float(base_bundle.metadata["threshold"])
        results.append(
            {
                "version": "benchmark_v1",
                "algo": "RandomForest (baseline)",
                "vectorizer": "count",
                "max_vocab": base_bundle.metadata.get("vocabulary_limit"),
                "threshold": thr_base,
                "train_seconds": 0.0,
                "overall": _compute_metrics(y_test, probs_base, thr_base),
                "cwe89": _compute_metrics(y_test[mask_89], probs_base[mask_89], thr_base),
                "cwe79": _compute_metrics(y_test[mask_79], probs_base[mask_79], thr_base),
                "cwe89_79": _compute_metrics(y_test[mask_89_79], probs_base[mask_89_79], thr_base),
            }
        )
        print(
            f"[benchmark_v1] overall F1={results[-1]['overall']['f1']} "
            f"CWE-89 F1={results[-1]['cwe89']['f1']} CWE-79 F1={results[-1]['cwe79']['f1']}"
        )
    except Exception as exc:
        print(f"Baseline benchmark_v1 evaluation skipped: {exc}")

    for spec in MODEL_SPECS:
        version = spec["version"]
        vec_key = (spec["vectorizer"], spec["max_vocab"])
        if vec_key not in vec_cache:
            vec = _build_vectorizer(*vec_key)
            X_tr = vec.fit_transform(train_feats)
            X_te = vec.transform(test_feats)
            vec_cache[vec_key] = (vec, X_tr, X_te)
        vec, X_tr, X_te = vec_cache[vec_key]

        est = _build_estimator(spec["algo"], spec["params"])
        ts = time.perf_counter()
        est.fit(X_tr, y_train)
        train_sec = round(time.perf_counter() - ts, 2)

        probs = est.predict_proba(X_te)[:, 1]
        thr = float(spec["threshold"])
        overall = _compute_metrics(y_test, probs, thr)
        m89 = _compute_metrics(y_test[mask_89], probs[mask_89], thr)
        m79 = _compute_metrics(y_test[mask_79], probs[mask_79], thr)
        m89_79 = _compute_metrics(y_test[mask_89_79], probs[mask_89_79], thr)

        # Export artifact compatible with module_static.ml.predictor.load_model
        out_dir = models_root / "php" / version
        out_dir.mkdir(parents=True, exist_ok=True)
        metadata = {
            "model_id": f"php-{version}",
            "artifact_version": version,
            "language": "php",
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "preprocessing": {"ngrams": [1, 2, 3], "lowercase": False},
            "sklearn_version": sklearn.__version__,
            "threshold": thr,
            "synthetic_test_only": False,
            "seed": SEED,
            "feature_count": len(vec.vocabulary_),
            "vocabulary_limit": spec["max_vocab"],
            "algorithm": spec["algo"],
            "vectorizer": spec["vectorizer"],
            "hyperparameters": spec["params"],
        }
        evaluation = {
            "overall": overall,
            "cwe89": m89,
            "cwe79": m79,
            "cwe89_79": m89_79,
            "train_seconds": train_sec,
            "train_samples": int(len(train_idx)),
            "test_samples": int(len(test_idx)),
        }
        joblib.dump(est, out_dir / "model.joblib")
        joblib.dump(vec, out_dir / "vectorizer.joblib")
        (out_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        (out_dir / "evaluation.json").write_text(json.dumps(evaluation, indent=2), encoding="utf-8")

        # Verify load_model compatibility immediately.
        _ = load_model(models_root, "php", version)

        row_res = {
            "version": version,
            "algo": spec["algo"],
            "vectorizer": spec["vectorizer"],
            "max_vocab": spec["max_vocab"],
            "threshold": thr,
            "train_seconds": train_sec,
            "overall": overall,
            "cwe89": m89,
            "cwe79": m79,
            "cwe89_79": m89_79,
        }
        results.append(row_res)
        print(
            f"[{version}] {spec['algo']}/{spec['vectorizer']} thr={thr} ({train_sec}s) | "
            f"All F1={overall['f1']} FPR={overall['fpr']} | "
            f"CWE89 F1={m89['f1']} Rec={m89['recall']} | "
            f"CWE79 F1={m79['f1']} Rec={m79['recall']}"
        )

    out_report.write_text(
        json.dumps({"audit": audit, "models": results}, indent=2), encoding="utf-8"
    )
    print(f"Saved summary to {out_report}")


if __name__ == "__main__":
    main()
