# ML and SAST integration

## Artifacts and runtime check

Selected artifacts were written to `models/java/benchmark_v1/` and `models/php/benchmark_v1/`. Each contains `model.joblib`, `vectorizer.joblib`, `metadata.json`, and `evaluation.json`. Metadata records the feature schema `ast-node-ngram-v2`, scikit-learn version, vocabulary size, seed, threshold, parameters, dataset CSV hash and split manifest hash. The loader checks schema, preprocessing, language, version and vector size before deserializing locally produced joblib files. A model version is never overwritten by the trainer.

The actual hybrid command

```powershell
.venv\Scripts\python.exe main.py scan --project tests/module1/fixtures --output reports/module1_ml/integration_candidates.json --models-root models --java-model benchmark_v1 --php-model benchmark_v1
```

completed with both ML statuses `available` and 7 Candidate V2 records: 2 static findings and 5 ML-only findings. The output passed the checked-in JSON schema validator, reports schema version `2.0`, and all 5 ML-only findings had empty CWE hypotheses, source-to-sink evidence and paths. No fitting occurs during this command. The SAST-only command on the same fixtures produced 2 candidates. Existing tests also exercise missing-model fallback and incompatible metadata rejection.

A second hybrid scan of the same fixtures produced the same SHA-256 output hash, `1FE9321054AB26CEABCF1D7F7369085C5EF11E225F9EF4CAC30B1018514BF73B`.

This is **technical serialization and Candidate V2 compatibility**, not an estimate of runtime detection quality. The benchmark models were fitted on whole files while `predict_project()` scores named methods. PHP top-level executable code has no method anchor under the present contract. Method scores therefore require a separately labeled method-level evaluation before operational use. The benchmark artifact version is opt-in; default runtime model version remains `v1`.

## Matched SAST/ML comparison

The comparison script selected held-out test cases only from the four SAST CWE families (PHP has no CWE-22 labels), using seed 42 and at most 50 cases per CWE and binary label. It copied these source files into a temporary project for static analysis without executing them. A SAST decision was positive only when a Candidate V2 finding had the same relative file path **and** the sample's benchmark CWE. The ML decision used whole-file features and the validation-selected threshold 0.35. The reported hybrid decision is the logical OR of these two decisions; it is an explicit experiment policy, not the existing fusion algorithm.

| Language / policy | Cases | TP | FP | FN | Precision | Recall | F1 | F2 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Java SAST | 227 | 1 | 1 | 118 | 0.5000 | 0.0084 | 0.0165 | 0.0105 | 0.0093 |
| Java ML | 227 | 115 | 39 | 4 | 0.7468 | 0.9664 | 0.8425 | 0.9127 | 0.3611 |
| Java OR | 227 | 115 | 39 | 4 | 0.7468 | 0.9664 | 0.8425 | 0.9127 | 0.3611 |
| PHP SAST | 300 | 0 | 0 | 150 | N/A | 0.0000 | N/A | N/A | 0.0000 |
| PHP ML | 300 | 126 | 36 | 24 | 0.7778 | 0.8400 | 0.8077 | 0.8268 | 0.2400 |
| PHP OR | 300 | 126 | 36 | 24 | 0.7778 | 0.8400 | 0.8077 | 0.8268 | 0.2400 |

The PHP SAST run emitted no candidates, so precision, F1 and F2 have no positive-prediction denominator and are shown as unavailable here. The raw machine-readable `php_sast_comparison.json` follows scikit-learn's zero-division convention and contains zero for those fields. Java static analysis emitted 370 diagnostics; PHP emitted 100. These corpus programs rely on benchmark-specific APIs and helpers that the bounded static analyzer does not fully model. These observed counts describe **this operational matching experiment** and cannot establish that SAST is intrinsically worse than ML across supported applications. The OR policy added no matched true positives in this sample.

`java_sast_comparison.json` and `php_sast_comparison.json` contain the full confusion matrices, sampling rule, scope and measured scores. SAST covers CWE-22/78/79/89 partially; the ML binary model was trained on every valid labeled CWE category and does not predict a CWE.

## Reproduction

```powershell
.venv\Scripts\python.exe -m training.common.compare_sast --language java --dataset-root data/java --reports reports/module1_ml --models-root models --version benchmark_v1
.venv\Scripts\python.exe -m training.common.compare_sast --language php --dataset-root data/php --reports reports/module1_ml --models-root models --version benchmark_v1
.venv\Scripts\python.exe main.py scan --project tests/module1/fixtures --output reports/module1_ml/integration_sast_only.json --sast-only
```
