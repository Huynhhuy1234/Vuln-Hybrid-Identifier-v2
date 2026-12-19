"""Print measured Module 1 benchmark results and current quality checks."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

from module_static.ml.predictor import load_model


def _check(*arguments: str) -> str:
    """Run one quality gate in this interpreter's environment."""
    result = subprocess.run(
        [sys.executable, "-m", *arguments], capture_output=True, text=True, check=False
    )
    output = result.stdout.strip().splitlines()
    return (
        (output[-1] if output else "passed")
        if result.returncode == 0
        else (f"FAILED ({result.returncode}): {result.stderr.strip() or result.stdout.strip()}")
    )


def main() -> None:
    """Read real experiment files and print the requested terminal summary."""
    root = Path("reports/module1_ml")
    results = {
        language: json.loads((root / f"{language}_experiment.json").read_text(encoding="utf-8"))
        for language in ("java", "php")
    }
    line = "=" * 56
    print(line)
    print("MODULE 1 - MACHINE LEARNING TRAINING RESULTS")
    print(line)
    print("DATASET SUMMARY")
    print("-" * 56)
    for language, result in results.items():
        audit = result["dataset"]
        name = "PHP" if language == "php" else "Java"
        print(f"{name} total samples       : {audit['label_records']}")
        print(f"{name} CWE categories      : {len(audit['cwe_distribution'])}")
        print(f"{name} valid samples       : {audit['valid_samples']}")
        print(f"{name} excluded samples    : {audit['excluded_samples']}")
        print()
    for language, result in results.items():
        selected = next(trial for trial in result["trials"] if trial["selected"])
        print(line)
        print(f"{language.upper()} - BEST BINARY MODEL")
        print(line)
        print("Algorithm                : RandomForestClassifier")
        for split in ("train", "validation", "test"):
            label = "Training" if split == "train" else split.title()
            print(f"{label} samples".ljust(25) + f": {result['split'][split]['samples']}")
        print("Best hyperparameters:")
        for key in (
            "n_estimators",
            "max_depth",
            "min_samples_split",
            "min_samples_leaf",
            "max_features",
            "class_weight",
        ):
            value = result["best_hyperparameters"][key]
            print(f"  {key}".ljust(25) + f": {'None' if value is None else value}")
        print(f"Best validation F2       : {result['validation']['f2']:.4f}")
        print("Independent test results:")
        for key, label in (
            ("precision", "Precision"),
            ("recall", "Recall"),
            ("f1", "F1-score"),
            ("f2", "F2-score"),
            ("fpr", "False Positive Rate"),
        ):
            print(f"  {label}".ljust(25) + f": {result['test'][key]:.4f}")
        print(f"Training time            : {selected['train_seconds']:.3f} s")
        print(f"Model artifact path      : {Path(result['model_path']).resolve()}")
        print()
    trials = [trial for result in results.values() for trial in result["trials"]]
    print(line)
    print("EXPERIMENT TRACKING")
    print(line)
    print(f"Configurations attempted : {len(trials)}")
    print(f"Successful configurations: {sum(row['status'] == 'success' for row in trials)}")
    print(f"Failed or interrupted    : {sum(row['status'] != 'success' for row in trials)}")
    print(line)
    print("QUALITY CHECKS")
    print(line)
    print(f"Pytest                   : {_check('pytest', '-q', 'tests/module1')}")
    check_paths = ("main.py", "module_static", "training", "tests/module1")
    lint_result = _check("ruff", "check", "--no-respect-gitignore", *check_paths)
    format_result = _check("ruff", "format", "--check", "--no-respect-gitignore", *check_paths)
    print(f"Ruff lint                : {lint_result}")
    print(f"Ruff format              : {format_result}")
    for language in results:
        load_model(Path("models"), language, "benchmark_v1")
    print("Model loading            : Java and PHP passed")
    envelope = json.loads((root / "integration_candidates.json").read_text(encoding="utf-8"))
    schema = json.loads(
        Path("module_static/schemas/candidate.schema.json").read_text(encoding="utf-8")
    )
    Draft202012Validator(schema).validate(envelope)
    ml_only = sum(not item["cwe_hypotheses"] for item in envelope["candidates"])
    print(f"Runtime inference        : {ml_only} ML-only candidates in recorded scan")
    print(
        f"Candidate V2 export      : {len(envelope['candidates'])} valid "
        f"schema {envelope['schema_version']} candidates"
    )
    print(line)
    print("DOCUMENTATION")
    print(line)
    for path in sorted(root.glob("*.md")):
        print(path.resolve())
    print(line)


if __name__ == "__main__":
    main()
