# Module 1 ML implementation and experiment record

## Files created

| File | Purpose |
|---|---|
| `training/common/benchmarks.py` | Strict OWASP Java and PHP CSV adapters, path matching, label and CWE validation, counts. |
| `training/common/benchmark_experiment.py` | File-level feature extraction, structural group split, bounded Random Forest search, model selection, independent test, artifact export. |
| `training/common/benchmark_smoke.py` | Small real-data extraction, split, fitting, evaluation, joblib export/reload check; no performance claim. |
| `training/common/compare_sast.py` | Held-out, file-matched SAST/ML/OR comparison. |
| `training/common/render_reports.py` | Rebuild the four measured Markdown reports from experiment JSON. |
| `training/common/print_results.py` | Print the final requested summary from saved metrics while rerunning quality gates and checking model/Candidate loading. |
| `tests/module1/test_benchmarks.py` | CSV, invalid/missing label, grouped split, and HTML-comment feature tests. |
| `reports/module1_ml/ARCHITECTURE_AUDIT.md` | Existing implementation and change rationale. |
| `reports/module1_ml/DATASET_REPORT.md` | Validation counts and CWE distribution. |
| `reports/module1_ml/TRAINING_REPORT.md` | Training setup, split counts and selected models. |
| `reports/module1_ml/EVALUATION_REPORT.md` | Independent test and per-CWE binary scores. |
| `reports/module1_ml/HYPERPARAMETER_RESULTS.md` | Every search configuration and selection tradeoff. |
| `reports/module1_ml/INTEGRATION_REPORT.md` | Runtime, Candidate V2 and SAST comparison. |
| `reports/module1_ml/EXTENSIBILITY_REVIEW.md` | Documentation-only third-language review. |
| `reports/module1_ml/IMPLEMENTATION_REPORT.md` | This complete implementation record. |
| `reports/module1_ml/{java,php}_cwe_distribution.csv` | Machine-readable per-CWE safe/vulnerable counts. |
| `reports/module1_ml/{java,php}_split_manifest.csv` | Exact sample assignments and structural group hashes. |
| `reports/module1_ml/{java,php}_hyperparameter_results.csv` | Full sequential search history, including failed/interrupted status fields. |
| `reports/module1_ml/{java,php}_experiment.json` | Full measured audit, split, model, validation, test and per-CWE metrics. |
| `reports/module1_ml/{java,php}_sast_comparison.json` | Matched operational comparison and confusion matrices. |
| `reports/module1_ml/{java,php}_smoke.json` | Real-subset pipeline smoke status without detection metrics. |
| `reports/module1_ml/integration_candidates.json` | Actual hybrid Candidate V2 scan output on existing fixtures. |
| `reports/module1_ml/integration_sast_only.json` | Actual SAST-only output on the same fixtures. |
| `models/{java,php}/benchmark_v1/{model.joblib,vectorizer.joblib,metadata.json,evaluation.json}` | Two selected independent classifiers and their versioned metadata/results. |

## Files modified

| File | Reason |
|---|---|
| `module_static/ml/features/ast_ngrams.py` | Feature schema v2 masks PHP code inside external HTML comments and omits comment/text AST nodes; shared by training and runtime. |
| `module_static/README.md` | Actual benchmark and comparison commands and granularity caveat. |
| `main.py`, `module_static/orchestrator.py`, `module_static/scanner.py` | Remove pre-existing whitespace lint failures only. |
| `.gitignore` | Preserve the user's pre-existing edit; expose new reports and Module 1 tests to Git status. |

No original file under `data/` was modified. The existing untracked `data/php/php_labels.csv` and `data/php/php_labels_summary.json` were read only.

## Data preparation

The Java adapter locates `expectedresults.csv`, recognizes the six-cell metadata header and four-cell data records, maps `true` to 1 and `false` to 0, and matches each `BenchmarkTestNNNNN` to its `.java` file. The PHP adapter locates `php_labels.csv`, checks its real columns, requires `status=ok`, checks Safe/Unsafe text against the binary field, validates relative paths and case directories, and excludes duplicate conflicts, missing files, invalid labels, and invalid CWE values. The original comments are never rescanned to regenerate labels. Each sample retains its source label and CWE family. A whole source file represents one benchmark test case, so Java `doGet()` and `doPost()` do not receive duplicated test-case labels and PHP top-level code remains represented. Source files are read one at a time for Tree-sitter extraction; parse-error files are excluded and counted.

A real-data subset check exercised all pipeline stages, including export/reload: Java selected 264 parseable cases (183/41/40 train/validation/test) and PHP 236 (178/32/26). Both reload checks matched. It was run after the full experiments as an additional component check; no subset metric was used for model selection or reported as final performance.

AST node-type 1–3 grams use the shared extractor, feature schema `ast-node-ngram-v2`. Exact feature-document hashes define structural groups. Groups remain wholly in one of train, validation, test. This prevents identical feature vectors from crossing splits, although near duplicates with different vectors and shared synthetic benchmark templates can still leak. `GroupShuffleSplit` uses seed 42 and targets approximately 70/15/15. The script retries a bounded number of seeds to ensure both classes in every partition. The split manifest and its SHA-256 hash preserve the assignment. `CountVectorizer(max_features=2500)` is fitted **only** on training documents; validation, test and inference use `transform()` and sparse matrices.

## Training, tuning and selection

Both languages used the same three fixed configurations listed in `benchmark_experiment.py` and the complete CSV logs. Trees/depth/leaf/max-feature/class-weight combinations were (40/12/2/`sqrt`/None), (64/18/2/`sqrt`/`balanced_subsample`), and (80/24/1/0.3/`balanced_subsample`); `min_samples_split` was 4, 4, 2 respectively. Every fit used `n_jobs=1`, seed 42, sequential execution and at most 80 trees. This was a bounded search, with no cross-validation. Per configuration, thresholds 0.35, 0.50 and 0.65 were compared on validation data only. The highest validation F2 selected the configuration and threshold; a tie would favor lower FPR, then precision. No test result influenced selection. CSV rows were written before and after every fit to retain interrupted status.

Java selected 40 trees, depth 12, split 4, leaf 2, `sqrt`, no class weight; validation F2 0.9252, independent test F2 0.9298. PHP selected 80 trees, depth 24, split 2, leaf 1, max features 0.3, balanced subsampling; validation F2 0.8627, independent test F2 0.8602. The model configuration is the best observed within this small search space only. Validation FPRs of 36.8% for Java and 24.6% for PHP show the cost of recall-focused selection. See the measured trial durations and alternatives in `HYPERPARAMETER_RESULTS.md`.

The selected model, training-fitted vectorizer, threshold, schema, preprocessing contract, scikit-learn version, parameters, dataset and split hashes are saved in new `benchmark_v1` version directories. The runtime loader checks metadata before `joblib.load`; joblib files must be locally produced and trusted. `predict_project()` only transforms features and calls `predict_proba()`. The test and integration commands below confirm deserialization and Candidate V2 output.

## Exact reproduction commands

Run from the repository root with its existing Python 3.12 `.venv`:

```powershell
.venv\Scripts\python.exe -m training.common.benchmark_smoke --language java --dataset-root data/java --reports reports/module1_ml
.venv\Scripts\python.exe -m training.common.benchmark_smoke --language php --dataset-root data/php --reports reports/module1_ml
.venv\Scripts\python.exe -m training.common.benchmark_experiment --language java --dataset-root data/java --reports reports/module1_ml --models-root models --version benchmark_v2
.venv\Scripts\python.exe -m training.common.benchmark_experiment --language php --dataset-root data/php --reports reports/module1_ml --models-root models --version benchmark_v2
.venv\Scripts\python.exe -m training.common.render_reports --reports reports/module1_ml
.venv\Scripts\python.exe -m training.common.compare_sast --language java --dataset-root data/java --reports reports/module1_ml --models-root models --version benchmark_v1
.venv\Scripts\python.exe -m training.common.compare_sast --language php --dataset-root data/php --reports reports/module1_ml --models-root models --version benchmark_v1
.venv\Scripts\python.exe main.py scan --project tests/module1/fixtures --output reports/module1_ml/integration_candidates.json --models-root models --java-model benchmark_v1 --php-model benchmark_v1
.venv\Scripts\python.exe -m pytest -q tests/module1
.venv\Scripts\python.exe -m ruff check --no-respect-gitignore main.py module_static training tests/module1
.venv\Scripts\python.exe -m ruff format --check --no-respect-gitignore main.py module_static training tests/module1
.venv\Scripts\python.exe -m training.common.print_results
```

The displayed `benchmark_v2` version names are required because `benchmark_v1` already exists and the trainer refuses to overwrite it. Re-running training replaces the split manifests and reports in `reports/module1_ml/`, so archive them before a second run if comparison of versions matters. Re-run the two comparison commands with the chosen new version to compare the new artifacts.

## Verification and limitations

The final Module 1 pytest run passed 51 tests; Ruff lint and format checks passed. A real hybrid scan loaded both benchmark artifacts and validated 7 Candidate V2 records, including 5 CWE-free ML-only records. The SAST-only scan produced 2 candidates. The comparison recorded 227 Java and 300 PHP held-out cases, with exact matching and a declared OR decision rule; see `INTEGRATION_REPORT.md`.

The most important limitation is granularity: test labels are file-level and runtime predictions are method-level. Benchmark scores do not validate runtime method decisions. PHP labels are comment-derived and CWE values path-derived, so independent adjudication remains open. Java and PHP benchmarks are synthetic; cross-project performance is not established. PHP has 192 parse-error exclusions. AST node-type n-grams collapse many safe and vulnerable programs to identical feature documents. The constrained static analyzer recognizes selected APIs and does not model many benchmark helpers, so its low matched recall here must not be read as a general SAST capability result. Multiclass CWE training and JavaScript implementation were deliberately not performed; the feasibility review is in `EXTENSIBILITY_REVIEW.md`.

An additional byte-identical duplicate scan was interrupted because its extra full-corpus file reads were disproportionately slow. Structural feature duplicates are measured and grouped in the split manifest; byte-identical duplicates are a subset of those groups, but their separate count is not claimed. Peak resident memory was observed during execution but not persistently logged, so no precise peak-memory figure is claimed.
