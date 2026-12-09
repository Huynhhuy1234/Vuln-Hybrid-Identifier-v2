"""Offline training CLI shared by language-specific entry points."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from training.common.dataset_loader import load_samples
from training.common.pipeline import train_and_export


def run_training(language: str) -> None:
    """Parse and execute one language's offline training command."""
    parser = argparse.ArgumentParser(description=f"Train offline {language} baseline")
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--tune", action="store_true")
    parser.add_argument("--synthetic-test-only", action="store_true")
    args = parser.parse_args()
    samples = load_samples(args.dataset, language)
    report = train_and_export(
        samples,
        args.output_dir,
        seed=args.seed,
        tune=args.tune,
        synthetic=args.synthetic_test_only,
    )
    print(json.dumps(report, indent=2))
