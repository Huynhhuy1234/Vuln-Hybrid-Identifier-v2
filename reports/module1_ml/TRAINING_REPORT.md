# Binary Random Forest training

Each language used its own file-level AST node-type 1–3 grams and sparse
CountVectorizer. The vectorizer vocabulary was fitted on training files only.
Random seed: 42; `n_jobs=1`; 2,500-feature vocabulary limit;
three sequential configurations per language; no cross-validation.

## Java

Dataset SHA-256: `1809f6a690c6cf7dd6685df6ebe2eef8fe3ca93d19a7ca0ce45987ca4f5d78e1`; split manifest SHA-256: `1532994eccf72fa03084dd0b0026012301d94455dd8f8fd4d2b15010cc640ae2`. Feature schema: `ast-node-ngram-v2`. Actual vocabulary size: 1153.

| Partition | Samples | Safe | Vulnerable |
|---|---:|---:|---:|
| train | 1919 | 943 | 976 |
| validation | 413 | 182 | 231 |
| test | 408 | 200 | 208 |

Selected parameters: `{'n_estimators': 40, 'max_depth': 12, 'min_samples_split': 4, 'min_samples_leaf': 2, 'max_features': 'sqrt', 'class_weight': None}`. Threshold: **0.35**. Combined fitting time: **13.758 s**. Model: `models\java\benchmark_v1`.

The selected configuration had the highest observed validation F2
within the three tested configurations; it is not universally optimal.

## Php

Dataset SHA-256: `6ca944e90ed22986cd2f03d00a6d7efdd0473ba2ec466f02fd8015d196077767`; split manifest SHA-256: `4b7159ae3b58fb7c2dfe03120c5de5cc0ca0b813e9d62db02910463738820e26`. Feature schema: `ast-node-ngram-v2`. Actual vocabulary size: 567.

| Partition | Samples | Safe | Vulnerable |
|---|---:|---:|---:|
| train | 30216 | 20888 | 9328 |
| validation | 5760 | 4037 | 1723 |
| test | 6044 | 4141 | 1903 |

Selected parameters: `{'n_estimators': 80, 'max_depth': 24, 'min_samples_split': 2, 'min_samples_leaf': 1, 'max_features': 0.3, 'class_weight': 'balanced_subsample'}`. Threshold: **0.35**. Combined fitting time: **396.575 s**. Model: `models\php\benchmark_v1`.

The selected configuration had the highest observed validation F2
within the three tested configurations; it is not universally optimal.

## Representation and feasibility

Java whole-test-file labels are
not copied onto each method. PHP whole-file features retain executable
top-level statements; HTML comments outside PHP are masked before parsing.
Runtime currently classifies named methods, so its representation differs
from this file-level benchmark training. Multiclass CWE classification was
not run. A possible single-label target is Safe versus the benchmark
CWE of vulnerable samples; each file has one recorded CWE. The PHP CWE
values come from paths and remain unverified, and class frequencies vary
widely. Java CWE-643 has only 15 vulnerable samples; PHP CWE-209,
CWE-311 and CWE-327 have 3, 2 and 5. Those categories cannot support
a reliable three-way split plus evaluation. Multiclass forests would also
store wider per-leaf class arrays than the measured binary models (about
0.8 MB Java and 15.1 MB PHP joblib files); an exact memory or accuracy
estimate requires an actual run. Binary experiments took priority.

