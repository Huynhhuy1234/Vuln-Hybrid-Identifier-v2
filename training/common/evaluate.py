"""Evaluate an existing trusted model on a separate labeled dataset."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from module_static.ml.features.ast_ngrams import extract_features
from module_static.ml.predictor import load_model
from training.common.dataset_loader import load_samples
from training.common.pipeline import _metrics


def main() -> None:
    """Run external held-out evaluation without modifying model artifacts."""
    parser = argparse.ArgumentParser(description="Evaluate an offline model")
    parser.add_argument("--language", choices=["java", "php"], required=True)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--models-root", type=Path, default=Path("models"))
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    samples = load_samples(args.dataset, args.language)
    bundle = load_model(args.models_root, args.language, args.version)
    documents = [extract_features(sample.source, args.language) for sample in samples]
    probabilities = bundle.model.predict_proba(bundle.vectorizer.transform(documents))[:, 1]
    predictions = [int(value >= bundle.metadata["threshold"]) for value in probabilities]
    print(
        json.dumps(
            _metrics([sample.label for sample in samples], predictions, probabilities.tolist()),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
