# Offline Machine Learning Training (`training/`)

The `training/` directory contains the offline machine learning training, evaluation, and reproducibility framework for the ML screening branch of **Module 1 (`module_static`)** in `Vuln-Hybrid-Identifier-v2`.

---

## 1. Overview & Environment Requirements

- **Role in Module 1 (`module_static`)**: The ML branch acts as an independent binary vulnerability screening filter (`0 = safe`, `1 = suspected`) running alongside static analysis (bounded taint tracking and AST pattern rules).
  - ML-only findings always emit `cwe_hypotheses: []`, `fused_score: null`, and **never fabricate CWE labels**; the `model_probability` score is used for ranking, Top-K capping (`--max-ml-candidates`, default `100`), and supplementary signal input to Module 2.
- **Required Dependency Constraint**:
  - `scikit-learn>=1.9,<1.10` (pinned in `requirements.txt`).
  - Reason: exported model artifacts record `"sklearn_version": "1.9.1"` in `metadata.json`, and `module_static/ml/predictor.py` enforces a strict `major.minor` (`1.9`) match at load time. Any mismatch safely rejects the model and falls back to `SAST-only` scanning.
- **`models/` Storage Policy on `main`**:
  - `models/` is listed in `.gitignore` and is **not tracked on `main`** to keep the repository lightweight and free of large `.joblib` binaries.
  - Reproduce local model bundles using the commands in Section 5. (Historical benchmark artifacts referenced in the technical report are preserved on the `archive/ml-experiments` branch.)

---

## 2. Directory Structure (`training/` & `models/`)

### Training Source Tree (Tracked on `main`)

```text
Vuln-Hybrid-Identifier-v2/
├── build_php_labels.py                  # Leak-aware NIST SARD PHP label builder (template_group, code_sha256)
└── training/
    ├── README.md                        # Offline training & reproducibility guide (this file)
    ├── __init__.py
    ├── common/                          # Shared, language-extensible training & evaluation framework
    │   ├── __init__.py
    │   ├── dataset_loader.py            # Validated CSV / JSON / JSONL / manifest.json dataset adapter
    │   ├── pipeline.py                  # Project-grouped splitting, tuning, metrics, and bundle export
    │   ├── cli.py                       # Shared CLI runner for language-specific training entrypoints
    │   ├── evaluate.py                  # Standalone held-out evaluation for exported model bundles
    │   ├── benchmarks.py                # Benchmark CSV loader & auditor (OWASP Java, SARD PHP)
    │   └── benchmark_experiment.py      # Baseline benchmark_v1 trainer & _split() helper (used by unit tests)
    ├── php/                             # PHP-specific training entrypoints
    │   ├── __init__.py
    │   ├── train.py                     # Generic manifest-based PHP training CLI (training.common.cli)
    │   ├── train_v3_models.py           # v3 model trainer (php_v3_et, php_v3_lr) & shared Split A/B utilities
    │   └── train_v4_sliced_models.py    # Production v4 PHP trainer (php_v4_slice_et, sink-driven slicing)
    └── java/                            # Java training entrypoint (multi-language extensibility)
        ├── __init__.py
        └── train.py                     # Generic manifest-based Java training CLI (training.common.cli)
```

### Local `models/` Layout (Generated Offline)

```text
models/                                  # Gitignored on main; generated locally via training scripts
├── php/
│   ├── php_v4_slice_et/                 # [Production] Default in PhpPlugin (ast-node-ngram-v4, ExtraTrees)
│   ├── php_v3_et/                       # [v3 Ablation] Whole-method ExtraTrees with semantic tokens (v3)
│   └── benchmark_v1/                    # [v2 Baseline] Whole-file RandomForest (ast-node-ngram-v2)
└── java/
    └── benchmark_v1/                    # [Java Baseline] RandomForest (v2, used with --model java=benchmark_v1)
```

---

## 3. Training Dataset & Leakage Prevention (NIST SARD PHP)

- **Dataset**: **NIST SARD / Stivalet PHP Test Suite** (`data/php/`), containing **42,212 raw PHP files** across 12 CWE categories.
- **Cleaning & Deduplication (`build_php_labels.py` + `load_clean_php_records`)**:
  - Parses explicit `Safe sample` / `Unsafe sample` header annotations and computes a comment-stripped normalized code hash (`code_sha256`).
  - Removes **480 label-conflicting files** and **32 exact code duplicates** by `code_sha256`, yielding **41,700 clean samples**.
  - Uses a fixed random seed `SEED = 42` across all splits and estimators.
- **Dual 75/25 Grouped Splits via `GroupShuffleSplit`**:
  - **Split A (`test_case_id`)**: Case-level split (`31,275` train / `10,425` test) — used to train production artifacts and compare model generations on identical partitions.
  - **Split B (`template_group = <cwe_id>__<construction_kind>`)**: Template-level leak-free split — prevents near-duplicate code templates from crossing train/test boundaries, measuring true generalization.

---

## 4. Feature Evolution (v2 $\rightarrow$ v3 $\rightarrow$ v4) & Representative Results

### 4.1. Feature Schema Progression (`module_static/ml/features/ast_ngrams.py`)

1. **`ast-node-ngram-v2` (`benchmark_v1`)**: Pure Tree-sitter AST node-type 1–3 grams (`CountVectorizer`) over whole files/methods without semantic sink or sanitizer awareness.
2. **`ast-node-ngram-v3` (`php_v3_et`)**: Adds PHP-specific semantic tokens (superglobals such as `$_GET`/`$_POST`, dangerous sink families, sanitizer calls) paired with `TfidfVectorizer(sublinear_tf=True)`.
3. **`ast-node-ngram-v4` (`php_v4_slice_et` — Production)**:
   - Integrates VulEye-inspired **sink-driven backward slicing** (`module_static/ml/slicer.py`): from each sink call, traces variable dependencies backward up to **4 hops** and **24 statements** to strip unrelated boilerplate.
   - Adds **single-quote / double-quote context flags** and recognition for **33 PHP/WordPress sanitizers**.

### 4.2. Comparison of Representative PHP Models

| Model | Feature Schema | Algorithm & Threshold | Split A (F1 / MCC / PR-AUC / FPR) | Split B — Leak-free (F1 / MCC / PR-AUC / FPR) | Alerts on 11 Real WordPress Plugins |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `benchmark_v1` | `ast-node-ngram-v2` (567) | RandomForest (`t = 0.35`) | `0.7603` / `0.6480` / — / `0.2468`* | *(Not evaluated by template_group)* | **6,904** |
| `php_v3_et` | `ast-node-ngram-v3` (685) | ExtraTrees (`t = 0.60`) | `0.7633` / `0.6519` / `0.8188` / `0.1463` | `0.5618` / `0.4433` / `0.5406` / `0.1048` | **2,029** |
| **`php_v4_slice_et`** *(Production)* | **`ast-node-ngram-v4` (657)** | **ExtraTrees (`t = 0.55`)** | **`0.7614` / `0.6482` / `0.8420` / `0.1783`** | **`0.5525` / `0.4192` / `0.5181` / `0.1328`** | **682** *(**90.1%** reduction vs. v2)* |

*\*Note: `benchmark_v1` metrics come from the file-level test split in `benchmark_experiment.py` (Precision `0.6371`, Recall `0.9427`, F1 `0.7603`, MCC `0.6480`).*

### 4.3. Production Configuration (`php_v4_slice_et`)

- **Vectorizer**: `TfidfVectorizer(token_pattern=r"[^ ]+", lowercase=False, ngram_range=(1, 3), sublinear_tf=True, max_features=4000)` $\rightarrow$ **657 active features**.
- **Classifier**: `ExtraTreesClassifier(n_estimators=150, max_depth=24, min_samples_leaf=2, class_weight="balanced", random_state=42)`.
- **Decision Threshold**: `0.55`.
- **Default Runtime Binding**: `default_model_version = "php_v4_slice_et"` in `module_static/languages/php/plugin.py`.

---

## 5. Reproducibility & Verification Commands

Run all commands from the repository root using the `.venv` interpreter:

### 5.1. Build NIST SARD PHP Labels

```powershell
.venv\Scripts\python.exe build_php_labels.py --root data/php --output data/php/php_labels.csv
```

### 5.2. Train Production v4 and Ablation Models

> `train_v4_sliced_models.py` and `train_v3_models.py` read `data/php/php_labels.csv` directly, export bundles to `models/php/<version>/`, and write JSON reports to `reports/module1_ml/`.

```powershell
# Train production PHP v4 model (php_v4_slice_et: ast-node-ngram-v4 + sink-driven slicing)
.venv\Scripts\python.exe -m training.php.train_v4_sliced_models

# Train v3 ablation models (php_v3_et, php_v3_lr)
.venv\Scripts\python.exe -m training.php.train_v3_models

# Reproduce v2 baseline benchmark_v1 (PHP or Java)
.venv\Scripts\python.exe -m training.common.benchmark_experiment --language php --dataset-root data/php --reports reports/module1_ml --models-root models --version benchmark_v1
.venv\Scripts\python.exe -m training.common.benchmark_experiment --language java --dataset-root data/java --reports reports/module1_ml --models-root models --version benchmark_v1
```

### 5.3. Manifest-Based Training & Evaluation (Multi-Language Framework)

```powershell
# Train from a manifest (JSON / JSONL / CSV or directory containing manifest.json)
.venv\Scripts\python.exe -m training.php.train --dataset data/php/manifest.json --output-dir models/php/custom_v1 --seed 42
.venv\Scripts\python.exe -m training.java.train --dataset data/java/manifest.json --output-dir models/java/custom_v1 --seed 42

# Evaluate an exported model on an external held-out dataset
.venv\Scripts\python.exe -m training.common.evaluate --language php --dataset data/php/held_out.jsonl --models-root models --version custom_v1
```

### 5.4. Unit Tests & Module 1 Model Selection

```powershell
# Run Module 1 unit tests (on the `test` branch)
.venv\Scripts\python.exe -m pytest -q tests/module1

# Run Module 1 static + ML scan with an explicit model version
.venv\Scripts\python.exe main.py m1 scan --project <target_project_dir> --models-root models --model php=php_v4_slice_et
.venv\Scripts\python.exe main.py m1 scan --project <target_java_dir> --models-root models --model java=benchmark_v1
```

---

## 6. Artifact Contract & Adding a New Language

### 6.1. Three-File Bundle Contract (`models/<language>/<version>/`)

Every trusted model directory must contain:
1. `model.joblib` — Fitted scikit-learn binary classifier (`predict_proba`).
2. `vectorizer.joblib` — Text vectorizer fitted strictly on the training split.
3. `metadata.json` — Compatibility metadata (`model_id`, `artifact_version`, `language`, `feature_schema_version`, `preprocessing`, `sklearn_version`, `threshold`, `synthetic_test_only`, `seed`, `feature_count`).

### 6.2. Eight-Step Compatibility Check (`module_static/ml/predictor.py`)

Before running inference, `load_model()` enforces eight checks in sequence:
1. **Identifier & Path Containment**: `language` matches `^[a-z][a-z0-9_]*$`, `version` is a valid identifier, and the resolved directory stays inside `models_root`.
2. **Language Match**: `metadata["language"] == language`.
3. **Artifact Version Match**: `metadata["artifact_version"] == version`.
4. **Feature Schema Support**: `metadata["feature_schema_version"]` is in `SUPPORTED_FEATURE_SCHEMAS` (`ast-node-ngram-v2`, `v3`, `v4`).
5. **Preprocessing Match**: `metadata["preprocessing"] == {"ngrams": [1, 2, 3], "lowercase": False}`.
6. **Scikit-learn `major.minor` Match**: `metadata["sklearn_version"]` matches the runtime `sklearn.__version__` (`1.9`).
7. **Synthetic Artifact Guard**: Rejects `"synthetic_test_only": true` at runtime (permitted only in unit tests via `allow_synthetic=True`).
8. **Artifact Safety & Feature Parity**: `model.joblib` and `vectorizer.joblib` are not symlinks, resolve inside `models_root`, and satisfy `model.n_features_in_ == len(vectorizer.vocabulary_) == metadata["feature_count"]`.

If any check fails or the model is missing, Module 1 records a `Diagnostic` warning and **falls back cleanly to `SAST-only` scanning**.

### 6.3. Extending to a New Language

To add ML support for a third language (e.g., Python, Go, JavaScript) **without modifying Module 1 core**:
1. Register a language plugin in `module_static/languages/<lang>/plugin.py` subclassing `SourcePlugin` with `ml_enabled = True` and `default_model_version` (optionally overriding `prepare_ml_source`, `extract_ml_slices`, `extract_ml_features`, or `predict_ml` for non-sklearn backends).
2. Create a thin training entrypoint `training/<lang>/train.py` calling `training.common.cli.run_training("<lang>")`.
3. Prepare a labeled manifest (`manifest.json`, `.jsonl`, or `.csv`) conforming to `training/common/dataset_loader.py` and run `python -m training.<lang>.train` to export a compliant 3-file bundle under `models/<lang>/<version>/`.
