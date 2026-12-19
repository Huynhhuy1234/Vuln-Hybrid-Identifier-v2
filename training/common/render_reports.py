"""Render measured benchmark experiment JSON into reviewable Markdown."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def _number(value: float | int | None) -> str:
    """Format a measured metric without inventing undefined values."""
    return "N/A" if value is None else f"{value:.4f}"


def render_reports(root: Path) -> None:
    """Write data, training, evaluation and search reports from real runs."""
    experiments = {
        language: json.loads((root / f"{language}_experiment.json").read_text(encoding="utf-8"))
        for language in ("java", "php")
    }
    data_lines = [
        "# Dataset validation",
        "",
        "The original datasets and label CSVs were read only.",
        "",
    ]
    train_lines = [
        "# Binary Random Forest training",
        "",
        "Each language used its own file-level AST node-type 1–3 grams and sparse",
        "CountVectorizer. The vectorizer vocabulary was fitted on training files only.",
        "Random seed: 42; `n_jobs=1`; 2,500-feature vocabulary limit;",
        "three sequential configurations per language; no cross-validation.",
        "",
    ]
    eval_lines = [
        "# Independent test evaluation",
        "",
        "The test partitions were evaluated once after selecting a configuration and",
        "threshold using validation F2. Scores describe these benchmark file-level",
        "partitions, not new projects or method-level runtime accuracy.",
        "",
    ]
    search_lines = [
        "# Complete hyperparameter search history",
        "",
        "Three fixed, resource-bounded Random Forest configurations were run",
        "sequentially for each language. Thresholds 0.35, 0.50 and 0.65 were",
        "compared on validation data for each configuration. Selection maximized",
        "validation F2, breaking ties by lower FPR. Test metrics were excluded",
        "from selection. CSVs retain every attempted configuration and status.",
        "",
    ]
    for language, experiment in experiments.items():
        audit = experiment["dataset"]
        distribution = audit["cwe_distribution"]
        safe_total = sum(item["safe"] for item in distribution.values())
        vulnerable_total = sum(item["vulnerable"] for item in distribution.values())
        imbalance = max(safe_total, vulnerable_total) / min(safe_total, vulnerable_total)
        data_lines += [
            f"## {language.title()}",
            "",
            f"Label index: `{audit['csv']}`. Header: `{audit['header']}`.",
            "",
            f"Source files: **{audit['source_files']}**; "
            f"label records: **{audit['label_records']}**; "
            f"valid AST samples: **{audit['valid_samples']}**; excluded: "
            f"**{audit['excluded_samples']}**; unlabeled source files: "
            f"**{audit['unlabeled_source_files']}**. "
            f"CWE categories: **{len(distribution)}**.",
            "",
            f"Safe: **{safe_total}**; vulnerable: **{vulnerable_total}**; "
            f"majority/minority imbalance ratio: **{imbalance:.3f}**.",
            "",
            f"Excluded reasons: `{audit['excluded_reasons']}`. Multiple files per "
            f"test case: **{audit['multiple_files_per_case']}**. Exact structural "
            f"duplicate groups: **{audit['structural_duplicate_groups']}** "
            f"({audit['structural_duplicate_samples']} samples); groups containing "
            f"both labels: **{audit['conflicting_structural_groups']}**. "
            "These groups were kept within one split.",
            "",
            "| CWE | Safe | Vulnerable | Total |",
            "|---|---:|---:|---:|",
        ]
        for cwe, counts in distribution.items():
            data_lines.append(
                f"| {cwe} | {counts['safe']} | {counts['vulnerable']} | "
                f"{counts['safe'] + counts['vulnerable']} |"
            )
        data_lines += ["", f"Machine-readable distribution: `{language}_cwe_distribution.csv`.", ""]
        split = experiment["split"]
        train_lines += [
            f"## {language.title()}",
            "",
            f"Dataset SHA-256: `{experiment['dataset_sha256']}`; split manifest "
            f"SHA-256: `{experiment['split_sha256']}`. Feature schema: "
            f"`{experiment['feature_schema']}`. Actual vocabulary size: "
            f"{experiment['vocabulary_size']}.",
            "",
            "| Partition | Samples | Safe | Vulnerable |",
            "|---|---:|---:|---:|",
        ]
        for name, values in split.items():
            train_lines.append(
                f"| {name} | {values['samples']} | {values['safe']} | {values['vulnerable']} |"
            )
        train_lines += [
            "",
            f"Selected parameters: `{experiment['best_hyperparameters']}`. "
            f"Threshold: **{experiment['threshold']}**. Combined fitting time: "
            f"**{experiment['training_seconds']:.3f} s**. "
            f"Model: `{experiment['model_path']}`.",
            "",
            "The selected configuration had the highest observed validation F2",
            "within the three tested configurations; it is not universally optimal.",
            "",
        ]
        val, test = experiment["validation"], experiment["test"]
        eval_lines += [
            f"## {language.title()}",
            "",
            "| Split | Samples | Precision | Recall | F1 | F2 | FPR | TN, FP, FN, TP |",
            "|---|---:|---:|---:|---:|---:|---:|---|",
        ]
        for name, metrics in (("Validation", val), ("Independent test", test)):
            matrix = metrics["confusion_matrix"]
            confusion = f"{matrix[0][0]}, {matrix[0][1]}, {matrix[1][0]}, {matrix[1][1]}"
            eval_lines.append(
                f"| {name} | {sum(metrics['support'].values())} | "
                f"{_number(metrics['precision'])} | {_number(metrics['recall'])} | "
                f"{_number(metrics['f1'])} | {_number(metrics['f2'])} | "
                f"{_number(metrics['fpr'])} | {confusion} |"
            )
        eval_lines += [
            "",
            f"Test inference time: **{test['inference_seconds']:.3f} s**. "
            "Per-CWE figures below use the same binary classifier; they do not "
            "measure CWE prediction. Metrics on fewer than 20 test samples or one "
            "class are suppressed as unstable or undefined.",
            "",
            "| CWE | Test samples | Safe | Vulnerable | Precision | Recall | F2 | FPR |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for cwe, metrics in experiment["per_cwe_test"].items():
            safe, vulnerable = metrics["support"]["negative"], metrics["support"]["positive"]
            meaningful = safe + vulnerable >= 20 and safe > 0 and vulnerable > 0
            values = [
                metrics[key] if meaningful else None for key in ("precision", "recall", "f2", "fpr")
            ]
            eval_lines.append(
                f"| {cwe} | {safe + vulnerable} | {safe} | {vulnerable} | "
                + " | ".join(_number(value) for value in values)
                + " |"
            )
        eligible = [
            (cwe, metrics)
            for cwe, metrics in experiment["per_cwe_test"].items()
            if sum(metrics["support"].values()) >= 20 and min(metrics["support"].values()) > 0
        ]
        if eligible:
            strongest = max(eligible, key=lambda item: item[1]["recall"])
            weakest = min(eligible, key=lambda item: item[1]["recall"])
            most_false_positives = max(eligible, key=lambda item: item[1]["fpr"])
            eval_lines += [
                "",
                f"Among categories with at least 20 test cases and both labels, "
                f"highest recall was {strongest[0]} ({_number(strongest[1]['recall'])}), "
                f"lowest recall was {weakest[0]} ({_number(weakest[1]['recall'])}), "
                f"and highest FPR was {most_false_positives[0]} "
                f"({_number(most_false_positives[1]['fpr'])}).",
            ]
        positive = test["support"]["positive"]
        total = sum(test["support"].values())
        always_positive_f2 = 5 * positive / (4 * positive + total)
        eval_lines += [
            "",
            f"An always-vulnerable decision on this test prevalence would have F2 "
            f"**{always_positive_f2:.4f}**; the measured model F2 was "
            f"**{test['f2']:.4f}**. This is evidence of useful discrimination "
            "within this benchmark split, subject to its leakage limits.",
            "The per-CWE table does not isolate a causal effect of class imbalance.",
            "",
            "A single binary model covers many CWE families, so high overall",
            "recall can conceal weak categories. AST node types omit API names and",
            "literal values; structurally similar safe/unsafe samples may be",
            "indistinguishable. See the per-CWE support before interpreting scores.",
            "",
        ]
        ranked = sorted(experiment["trials"], key=lambda trial: trial.get("f2") or -1, reverse=True)
        search_lines += [
            f"## {language.title()} (ranked by validation F2)",
            "",
            "| ID | Trees | Depth | Leaf | Features | Weight | Threshold | "
            "Precision | Recall | F2 | FPR | Fit s | Status | Selected |",
            "|---|---:|---:|---:|---|---|---:|---:|---:|---:|---:|---:|---|---|",
        ]
        for trial in ranked:
            search_lines.append(
                f"| {trial['experiment_id']} | {trial['n_estimators']} | "
                f"{trial['max_depth']} | {trial['min_samples_leaf']} | "
                f"{trial['max_features']} | {trial['class_weight']} | "
                f"{trial.get('threshold', 'N/A')} | {_number(trial.get('precision'))} | "
                f"{_number(trial.get('recall'))} | {_number(trial.get('f2'))} | "
                f"{_number(trial.get('fpr'))} | {_number(trial.get('train_seconds'))} | "
                f"{trial['status']} | {trial['selected']} |"
            )
        selected_id = next(trial["experiment_id"] for trial in ranked if trial["selected"])
        lowest_fpr = min(ranked, key=lambda trial: trial["fpr"])
        search_lines += [
            "",
            f"Full trial details: `{language}_hyperparameter_results.csv`. "
            f"Selected: **{selected_id}**. "
            "Differences between configurations reflect multiple simultaneous",
            "parameter changes; no single-parameter causal effect can be isolated.",
            f"The selected trial reached F2 {_number(ranked[0]['f2'])} with FPR "
            f"{_number(ranked[0]['fpr'])}. The lowest-FPR trial was "
            f"{lowest_fpr['experiment_id']} (FPR {_number(lowest_fpr['fpr'])}, "
            f"F2 {_number(lowest_fpr['f2'])}, recall "
            f"{_number(lowest_fpr['recall'])}). This quantifies the observed "
            "recall/false-positive tradeoff within this small search.",
            "",
        ]
    data_lines += [
        "## Label reliability",
        "",
        "Java labels come from the OWASP Benchmark",
        "expected-results CSV and apply to complete test cases. PHP labels are indexed",
        "from Safe/Unsafe source comments, and CWE values are derived from paths;",
        "the CSV is not independent adjudication. All matching files were read only.",
        "Exact structural duplicates are grouped, while near duplicates may remain",
        "across splits. The benchmarks are synthetic and do not establish field",
        "generalization.",
        "",
    ]
    train_lines += [
        "## Representation and feasibility",
        "",
        "Java whole-test-file labels are",
        "not copied onto each method. PHP whole-file features retain executable",
        "top-level statements; HTML comments outside PHP are masked before parsing.",
        "Runtime currently classifies named methods, so its representation differs",
        "from this file-level benchmark training. Multiclass CWE classification was",
        "not run. A possible single-label target is Safe versus the benchmark",
        "CWE of vulnerable samples; each file has one recorded CWE. The PHP CWE",
        "values come from paths and remain unverified, and class frequencies vary",
        "widely. Java CWE-643 has only 15 vulnerable samples; PHP CWE-209,",
        "CWE-311 and CWE-327 have 3, 2 and 5. Those categories cannot support",
        "a reliable three-way split plus evaluation. Multiclass forests would also",
        "store wider per-leaf class arrays than the measured binary models (about",
        "0.8 MB Java and 15.1 MB PHP joblib files); an exact memory or accuracy",
        "estimate requires an actual run. Binary experiments took priority.",
        "",
    ]
    search_lines += [
        "## Resource bounds",
        "",
        f"Measured fit-only search time: Java "
        f"{experiments['java']['training_seconds']:.3f} s, PHP "
        f"{experiments['php']['training_seconds']:.3f} s, combined "
        f"{sum(item['training_seconds'] for item in experiments.values()):.3f} s.",
        "All fits used `n_jobs=1`, sparse matrices,",
        "a 2,500-feature vocabulary limit, and at most 80 trees of depth 24.",
        "No concurrent fit or unbounded cross-validation was run. Individual fit",
        "durations are in the CSV. The search changes several parameters at once,",
        "so overfitting or underfitting cannot be attributed to one setting from",
        "these measurements alone.",
        "",
    ]
    for filename, lines in (
        ("DATASET_REPORT.md", data_lines),
        ("TRAINING_REPORT.md", train_lines),
        ("EVALUATION_REPORT.md", eval_lines),
        ("HYPERPARAMETER_RESULTS.md", search_lines),
    ):
        (root / filename).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    """Render reports from saved experiment results."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports", type=Path, default=Path("reports/module1_ml"))
    args = parser.parse_args()
    render_reports(args.reports)


if __name__ == "__main__":
    main()
