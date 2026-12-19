# Module 1 ML architecture audit

## Existing implementation

`module_static/languages/index.py` builds Java/PHP Tree-sitter ASTs and indexes named functions. `module_static/ml/features/ast_ngrams.py` traverses named nodes in source order and emits node-type 1, 2 and 3 grams. `training/common/dataset_loader.py` loads generic manifest records with method/function snippets. `training/common/pipeline.py` uses a grouped 70/approx. 15/approx. 15 split, fits `CountVectorizer` on training records, trains a 100-tree Random Forest, optionally runs a four-configuration grouped F1 grid search, evaluates, and saves joblib artifacts. `module_static/ml/predictor.py` loads versioned artifacts, checks feature/preprocessing/scikit-learn compatibility, and predicts on indexed methods. `module_static/orchestrator.py` combines static and ML findings. Fusion retains ML-only method findings; `module_static/core/exporter.py` validates Candidate V2 JSON.

## Observed gaps and changes

| Gap | Change and rationale |
|---|---|
| Generic manifest loader does not understand either benchmark CSV. | Add benchmark-specific CSV adapters. Preserve source files and labels, reject invalid records, and keep CWE metadata. |
| Java labels apply to test cases, while runtime inference is method-level. | Train on complete Java test files. This avoids assigning a test-case label to each method. Report the representation gap when interpreting runtime method scores. |
| PHP often contains top-level executable statements. | Train on complete PHP files; Tree-sitter includes top-level nodes. HTML-comment PHP remains a comment AST node, not executable PHP. |
| Current grid search optimizes F1 and does not retain every trial. | Use a bounded sequential Random Forest search selected by validation F2 and record every attempted configuration. |
| Existing training holds all source text in memory and does not cap vocabulary. | Stream source reads and feature extraction, cap training vocabulary, retain sparse matrices, and use one CPU worker. |
| Existing split groups only by project ID and does not persist sample assignments. | Group structural duplicate feature documents and available benchmark families; persist split assignments and class counts. |
| Current inference represents named methods only. | Keep runtime scope explicit; benchmark file-level performance is not a direct estimate of method-level runtime performance. |
| Binary ML cannot name a CWE. | Keep ML-only `cwe_hypotheses` empty and preserve SAST evidence separately. |

## Architecture limits

AST node-type n-grams omit identifiers and literal values. Different safe and unsafe benchmark programs can therefore map to identical vectors. This places a ceiling on discrimination and creates a structural leakage risk. The Java corpus is one synthetic benchmark project, so an independent real-project test is unavailable. PHP labels are an index derived from source comments and have not been independently adjudicated. Both limitations must accompany measured scores.
