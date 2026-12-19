# Module 1: Project-wide hybrid SAST

Module 1 scans a source-project directory containing Java, PHP, or both and writes
Candidate V2 suspicions. It does not execute scanned code. Findings are not verified
vulnerabilities. The current Java/PHP × CWE-79/89/78/22 **static** capabilities are
**partial**: only the AST constructs and sink APIs exercised by the tests are
modeled. The binary ML backend is marked `unsupported` for each specific CWE.

## Setup

Use Python 3.12. On Windows:

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pytest -q tests/module1
.venv\Scripts\python.exe -m ruff check --no-respect-gitignore main.py module_static training tests/module1
.venv\Scripts\python.exe -m ruff format --check --no-respect-gitignore main.py module_static training tests/module1
```

On Linux/macOS, replace `.venv\Scripts\python.exe` with `.venv/bin/python`.
Dependencies are declared in [requirements.txt](../requirements.txt).

## Scan

```powershell
.venv\Scripts\python.exe main.py capabilities
.venv\Scripts\python.exe main.py scan --project path/to/source --output outputs/candidates.json --sast-only
.venv\Scripts\python.exe main.py scan --project path/to/source --output outputs/candidates.json --models-root models --java-model v1 --php-model v1
```

The second scan command attempts inference using locally approved artifacts. Without
a model, it emits an ML-unavailable diagnostic and still returns SAST findings.
Use `--ignore` repeatedly for project-relative glob exclusions. `--max-files`,
`--max-bytes`, `--max-total-bytes`, and `--timeout` bound discovery; symlinks and common generated or
dependency directories are skipped. Exit code `0` means a report was written,
including scans completed with limits; `2` means the input or output failed.

The report includes `project`, `scan` metadata and four coverage views,
`capabilities`, `diagnostics`, and `candidates`. Candidate anchors and evidence
use project-relative paths. A path that is not proven continuous has
`complete=false` and `analysis_status=incomplete`. ML-only results remain at method
granularity with no invented CWE, sink, route, or path. Scores from static and ML
are not silently fused into a calibrated value.

## Offline training

No real dataset or production model is included. Place your own labeled
method/function snippets in [data/](../data/) as a JSON, JSONL, CSV, or directory
`manifest.json`. Required fields per record:

```json
{
  "sample_id": "example-1",
  "language": "java",
  "project_id": "project-A",
  "file_path": "src/A.java",
  "symbol": "A.run",
  "label": 1,
  "source": "void run() { Runtime.getRuntime().exec(input); }",
  "label_source": "human review",
  "cwe_ids": ["CWE-78"]
}
```

`source_path` relative to the manifest can replace `source`. Labels are binary:
`0` for labeled nonvulnerable and `1` for labeled vulnerable. `cwe_ids` and `split`
are optional metadata; a binary model does not predict a specific CWE. Use distinct
project IDs for at least three groups, with both labels in the training split.
Duplicated source across project groups is rejected to reduce leakage. Curate
external test data so that it does not overlap the training projects.

Run separate offline commands; the output version directory must not already exist:

```powershell
.venv\Scripts\python.exe -m training.java.train --dataset data/java/manifest.json --output-dir models/java/v1
.venv\Scripts\python.exe -m training.php.train --dataset data/php/manifest.json --output-dir models/php/v1
.venv\Scripts\python.exe -m training.common.evaluate --language java --dataset data/java/held_out.jsonl --models-root models --version v1
```

Add `--tune` to training when at least three training project groups remain after
the holdouts. Training uses grouped train/validation/test splits, fits the
vectorizer on training data only, uses a seeded Random Forest baseline, and
reports precision, recall, F1, micro/macro F1, MCC, confusion matrix, support,
PR-AUC where defined, and training/inference time. Model selection for tuning
uses grouped cross-validation F1. Keep the test split independent. Artifacts are
`model.joblib`, `vectorizer.joblib`, `metadata.json`, and `evaluation.json` in
`models/<language>/<version>/`. Runtime checks language, feature schema,
scikit-learn version, and vector size. Only load locally produced, trusted joblib
artifacts. Synthetic fixtures in tests write temporary artifacts with
`synthetic_test_only=true`; normal runtime refuses them.

The shared feature extractor is in [ml/features/](./ml/features/). To try a
different classifier, update the offline training and runtime predictor adapter;
the SAST backends and Candidate V2 contract do not depend on Random Forest.

## Current analysis limits

### File-level benchmark experiment

The existing method/function manifest trainer remains available. For the checked-in
OWASP Benchmark Java CSV and the local PHP label index, a separate file-level
experiment can be run without editing either dataset:

```powershell
.venv\Scripts\python.exe -m training.common.benchmark_smoke --language java --dataset-root data/java --reports reports/module1_ml
.venv\Scripts\python.exe -m training.common.benchmark_smoke --language php --dataset-root data/php --reports reports/module1_ml
.venv\Scripts\python.exe -m training.common.benchmark_experiment --language java --dataset-root data/java --reports reports/module1_ml --models-root models --version benchmark_v1
.venv\Scripts\python.exe -m training.common.benchmark_experiment --language php --dataset-root data/php --reports reports/module1_ml --models-root models --version benchmark_v1
.venv\Scripts\python.exe -m training.common.render_reports --reports reports/module1_ml
```

The two training commands use all CSV-labeled CWE families with valid files and
parseable ASTs. They write split manifests, one CSV row per attempted Random Forest
configuration, per-CWE counts, evaluation JSON, and versioned joblib artifacts.
They refuse to overwrite a model version. The PHP label index was generated from
source comments; it is not independently verified ground truth. Both models are
trained on complete files because benchmark labels do not reliably identify which
individual method is vulnerable. Runtime inference still scores named methods;
benchmark test metrics must not be interpreted as method-level performance.

To compare SAST-only, file-level ML-only, and a declared OR policy on a bounded
subset of the held-out four-CWE test cases, run:

```powershell
.venv\Scripts\python.exe -m training.common.compare_sast --language java --dataset-root data/java --reports reports/module1_ml --models-root models --version benchmark_v1
.venv\Scripts\python.exe -m training.common.compare_sast --language php --dataset-root data/php --reports reports/module1_ml --models-root models --version benchmark_v1
```

The comparison uses the same cases per backend and matches a SAST candidate only
when its file path and CWE match the benchmark record. It does not treat finding
fusion itself as a binary classifier.

The AST engine follows direct/static calls and literal PHP includes across files,
propagating source values through assignments, parameters and returns. It does
not implement complete CFG/DFG, alias analysis, a fixed-point call graph, or
framework-specific routing. Conditional and loop paths are conservative and
marked incomplete. Java reflection, ambiguous virtual dispatch, PHP dynamic
includes/calls and `eval`, missing dependencies, and unsupported encodings can
leave paths unresolved. There is no cross-language taint bridge. Only selected
source, sink, and context-aware sanitizer APIs are modeled; path canonicalization
and symlink behavior of the target application cannot be proven statically here.
Review diagnostics and capability levels before acting on a candidate.

The test suite uses new synthetic Java/PHP fixtures. It proves pipeline behavior,
not real-world detection accuracy. Real precision/recall remain `not_evaluated`
until curated ground truth and leakage-safe evaluation are available.
