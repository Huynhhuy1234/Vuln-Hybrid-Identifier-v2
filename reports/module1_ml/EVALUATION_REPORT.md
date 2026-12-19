# Independent test evaluation

The test partitions were evaluated once after selecting a configuration and
threshold using validation F2. Scores describe these benchmark file-level
partitions, not new projects or method-level runtime accuracy.

## Java

| Split | Samples | Precision | Recall | F1 | F2 | FPR | TN, FP, FN, TP |
|---|---:|---:|---:|---:|---:|---:|---|
| Validation | 413 | 0.7705 | 0.9740 | 0.8604 | 0.9252 | 0.3681 | 115, 67, 6, 225 |
| Independent test | 408 | 0.7698 | 0.9808 | 0.8626 | 0.9298 | 0.3050 | 139, 61, 4, 204 |

Test inference time: **0.041 s**. Per-CWE figures below use the same binary classifier; they do not measure CWE prediction. Metrics on fewer than 20 test samples or one class are suppressed as unstable or undefined.

| CWE | Test samples | Safe | Vulnerable | Precision | Recall | F2 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| CWE-22 | 39 | 21 | 18 | 0.6923 | 1.0000 | 0.9184 | 0.3810 |
| CWE-327 | 39 | 18 | 21 | 0.9545 | 1.0000 | 0.9906 | 0.0556 |
| CWE-328 | 39 | 17 | 22 | 0.5946 | 1.0000 | 0.8800 | 0.8824 |
| CWE-330 | 71 | 45 | 26 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| CWE-501 | 16 | 3 | 13 | N/A | N/A | N/A | N/A |
| CWE-614 | 9 | 4 | 5 | N/A | N/A | N/A | N/A |
| CWE-643 | 5 | 5 | 0 | N/A | N/A | N/A | N/A |
| CWE-78 | 38 | 19 | 19 | 0.7200 | 0.9474 | 0.8911 | 0.3684 |
| CWE-79 | 72 | 33 | 39 | 0.7647 | 1.0000 | 0.9420 | 0.3636 |
| CWE-89 | 78 | 35 | 43 | 0.7692 | 0.9302 | 0.8929 | 0.3429 |
| CWE-90 | 2 | 0 | 2 | N/A | N/A | N/A | N/A |

Among categories with at least 20 test cases and both labels, highest recall was CWE-22 (1.0000), lowest recall was CWE-89 (0.9302), and highest FPR was CWE-328 (0.8824).

An always-vulnerable decision on this test prevalence would have F2 **0.8387**; the measured model F2 was **0.9298**. This is evidence of useful discrimination within this benchmark split, subject to its leakage limits.
The per-CWE table does not isolate a causal effect of class imbalance.

A single binary model covers many CWE families, so high overall
recall can conceal weak categories. AST node types omit API names and
literal values; structurally similar safe/unsafe samples may be
indistinguishable. See the per-CWE support before interpreting scores.

## Php

| Split | Samples | Precision | Recall | F1 | F2 | FPR | TN, FP, FN, TP |
|---|---:|---:|---:|---:|---:|---:|---|
| Validation | 5760 | 0.6237 | 0.9541 | 0.7543 | 0.8627 | 0.2457 | 3045, 992, 79, 1644 |
| Independent test | 6044 | 0.6371 | 0.9427 | 0.7603 | 0.8602 | 0.2468 | 3119, 1022, 109, 1794 |

Test inference time: **0.564 s**. Per-CWE figures below use the same binary classifier; they do not measure CWE prediction. Metrics on fewer than 20 test samples or one class are suppressed as unstable or undefined.

| CWE | Test samples | Safe | Vulnerable | Precision | Recall | F2 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| CWE-311 | 1 | 1 | 0 | N/A | N/A | N/A | N/A |
| CWE-327 | 3 | 0 | 3 | N/A | N/A | N/A | N/A |
| CWE-601 | 754 | 336 | 418 | 0.7207 | 1.0000 | 0.9281 | 0.4821 |
| CWE-78 | 337 | 263 | 74 | 0.4774 | 1.0000 | 0.8204 | 0.3080 |
| CWE-79 | 1377 | 792 | 585 | 0.6549 | 0.9829 | 0.8934 | 0.3826 |
| CWE-862 | 61 | 51 | 10 | 1.0000 | 0.8000 | 0.8333 | 0.0000 |
| CWE-89 | 1309 | 1145 | 164 | 0.6774 | 0.5122 | 0.5385 | 0.0349 |
| CWE-90 | 524 | 200 | 324 | 0.6983 | 1.0000 | 0.9205 | 0.7000 |
| CWE-91 | 876 | 710 | 166 | 0.4862 | 0.9578 | 0.8022 | 0.2366 |
| CWE-95 | 244 | 204 | 40 | 0.5909 | 0.9750 | 0.8628 | 0.1324 |
| CWE-98 | 558 | 439 | 119 | 0.5238 | 0.9244 | 0.8017 | 0.2278 |

Among categories with at least 20 test cases and both labels, highest recall was CWE-601 (1.0000), lowest recall was CWE-89 (0.5122), and highest FPR was CWE-90 (0.7000).

An always-vulnerable decision on this test prevalence would have F2 **0.6968**; the measured model F2 was **0.8602**. This is evidence of useful discrimination within this benchmark split, subject to its leakage limits.
The per-CWE table does not isolate a causal effect of class imbalance.

A single binary model covers many CWE families, so high overall
recall can conceal weak categories. AST node types omit API names and
literal values; structurally similar safe/unsafe samples may be
indistinguishable. See the per-CWE support before interpreting scores.

