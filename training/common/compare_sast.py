"""Compare file-level SAST and ML decisions on the same held-out cases."""

from __future__ import annotations

import argparse
import csv
import json
import random
import shutil
import tempfile
from collections import defaultdict
from pathlib import Path

import numpy as np

from module_static.ml.features.ast_ngrams import extract_features
from module_static.ml.predictor import load_model
from module_static.orchestrator import scan_project
from training.common.benchmark_experiment import _evaluate

SAST_CWES = {"CWE-22", "CWE-78", "CWE-79", "CWE-89"}


def compare(
    language: str,
    dataset_root: Path,
    reports: Path,
    models_root: Path,
    version: str,
    per_stratum: int = 50,
) -> dict:
    """Evaluate SAST, ML and an explicit OR policy on identical cases.

    Args:
        language: Java or PHP.
        dataset_root: Original dataset directory.
        reports: Directory with the frozen split manifest.
        models_root: Trusted artifact root.
        version: Previously selected model version.
        per_stratum: Maximum examples per CWE and binary label.

    Returns:
        Measured result and exact file-level matching policy.

    """
    with (reports / f"{language}_split_manifest.csv").open(encoding="utf-8", newline="") as stream:
        manifest = list(csv.DictReader(stream))
    strata: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in manifest:
        if row["split"] == "test" and row["cwe"] in SAST_CWES:
            strata[row["cwe"], row["label"]].append(row)
    rng = random.Random(42)
    selected = []
    for key in sorted(strata):
        candidates = strata[key]
        selected.extend(rng.sample(candidates, min(per_stratum, len(candidates))))
    selected.sort(key=lambda row: row["file_path"])
    bundle = load_model(models_root, language, version)
    with tempfile.TemporaryDirectory(prefix=f"module1-{language}-sast-") as temp:
        project = Path(temp)
        for row in selected:
            source = dataset_root / row["file_path"]
            destination = project / row["file_path"]
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
        envelope = scan_project(
            project, sast_only=True, max_files=len(selected) + 1, timeout_seconds=120.0
        )
    static_hits = {
        (item["anchor"]["file_path"], hypothesis["cwe"])
        for item in envelope["candidates"]
        for hypothesis in item["cwe_hypotheses"]
    }
    documents = [
        extract_features((dataset_root / row["file_path"]).read_text(encoding="utf-8"), language)
        for row in selected
    ]
    probabilities = bundle.model.predict_proba(bundle.vectorizer.transform(documents))[:, 1]
    labels = np.array([int(row["label"]) for row in selected], dtype=np.int8)
    static_decisions = np.array(
        [int((row["file_path"], row["cwe"]) in static_hits) for row in selected], dtype=np.int8
    )
    ml_decisions = (probabilities >= float(bundle.metadata["threshold"])).astype(np.int8)
    combined = np.maximum(static_decisions, ml_decisions)
    result = {
        "language": language,
        "samples": len(selected),
        "scope": sorted({row["cwe"] for row in selected}),
        "sampling": f"seed=42, at most {per_stratum} per CWE and label from held-out test",
        "matching": "SAST positive iff a Candidate V2 hypothesis has both the sample's "
        "relative file path and its benchmark CWE; ML positive iff file-level "
        "probability meets the validation-selected threshold; hybrid is OR.",
        "sast": _evaluate(labels, static_decisions.astype(float), 0.5),
        "ml": _evaluate(labels, ml_decisions.astype(float), 0.5),
        "hybrid_or": _evaluate(labels, combined.astype(float), 0.5),
        "sast_candidates": len(envelope["candidates"]),
        "sast_diagnostics": len(envelope["diagnostics"]),
        "scan_status": envelope["scan"]["status"],
    }
    (reports / f"{language}_sast_comparison.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8"
    )
    return result


def main() -> None:
    """Run the file-level comparison after model selection."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--language", choices=["java", "php"], required=True)
    parser.add_argument("--dataset-root", type=Path, required=True)
    parser.add_argument("--reports", type=Path, default=Path("reports/module1_ml"))
    parser.add_argument("--models-root", type=Path, default=Path("models"))
    parser.add_argument("--version", default="benchmark_v1")
    parser.add_argument("--per-stratum", type=int, default=50)
    args = parser.parse_args()
    if args.per_stratum < 1:
        parser.error("--per-stratum must be positive")
    print(
        json.dumps(
            compare(
                args.language,
                args.dataset_root,
                args.reports,
                args.models_root,
                args.version,
                args.per_stratum,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
