# Dataset validation

The original datasets and label CSVs were read only.

## Java

Label index: `D:\Vuln-Hybrid-Identifier-v2\data\java\expectedresults.csv`. Header: `['# test name', ' category', ' real vulnerability', ' cwe', ' Benchmark version: 1.2', ' 2016-06-1']`.

Source files: **2740**; label records: **2740**; valid AST samples: **2740**; excluded: **0**; unlabeled source files: **0**. CWE categories: **11**.

Safe: **1325**; vulnerable: **1415**; majority/minority imbalance ratio: **1.068**.

Excluded reasons: `{}`. Multiple files per test case: **0**. Exact structural duplicate groups: **46** (92 samples); groups containing both labels: **14**. These groups were kept within one split.

| CWE | Safe | Vulnerable | Total |
|---|---:|---:|---:|
| CWE-22 | 135 | 133 | 268 |
| CWE-327 | 116 | 130 | 246 |
| CWE-328 | 107 | 129 | 236 |
| CWE-330 | 275 | 218 | 493 |
| CWE-501 | 43 | 83 | 126 |
| CWE-614 | 31 | 36 | 67 |
| CWE-643 | 20 | 15 | 35 |
| CWE-78 | 125 | 126 | 251 |
| CWE-79 | 209 | 246 | 455 |
| CWE-89 | 232 | 272 | 504 |
| CWE-90 | 32 | 27 | 59 |

Machine-readable distribution: `java_cwe_distribution.csv`.

## Php

Label index: `D:\Vuln-Hybrid-Identifier-v2\data\php\php_labels.csv`. Header: `['sample_id', 'file_path', 'test_case_id', 'cwe', 'label', 'label_text', 'label_source', 'status']`.

Source files: **42212**; label records: **42212**; valid AST samples: **42020**; excluded: **192**; unlabeled source files: **0**. CWE categories: **12**.

Safe: **29066**; vulnerable: **12954**; majority/minority imbalance ratio: **2.244**.

Excluded reasons: `{'ast_parse_error': 192}`. Multiple files per test case: **0**. Exact structural duplicate groups: **5740** (39922 samples); groups containing both labels: **1651**. These groups were kept within one split.

| CWE | Safe | Vulnerable | Total |
|---|---:|---:|---:|
| CWE-209 | 5 | 3 | 8 |
| CWE-311 | 2 | 2 | 4 |
| CWE-327 | 3 | 5 | 8 |
| CWE-601 | 2208 | 2592 | 4800 |
| CWE-78 | 1872 | 624 | 2496 |
| CWE-79 | 5728 | 4352 | 10080 |
| CWE-862 | 400 | 80 | 480 |
| CWE-89 | 8640 | 912 | 9552 |
| CWE-90 | 1536 | 2112 | 3648 |
| CWE-91 | 4784 | 1264 | 6048 |
| CWE-95 | 1296 | 336 | 1632 |
| CWE-98 | 2592 | 672 | 3264 |

Machine-readable distribution: `php_cwe_distribution.csv`.

## Label reliability

Java labels come from the OWASP Benchmark
expected-results CSV and apply to complete test cases. PHP labels are indexed
from Safe/Unsafe source comments, and CWE values are derived from paths;
the CSV is not independent adjudication. All matching files were read only.
Exact structural duplicates are grouped, while near duplicates may remain
across splits. The benchmarks are synthetic and do not establish field
generalization.

