# Complete hyperparameter search history

Three fixed, resource-bounded Random Forest configurations were run
sequentially for each language. Thresholds 0.35, 0.50 and 0.65 were
compared on validation data for each configuration. Selection maximized
validation F2, breaking ties by lower FPR. Test metrics were excluded
from selection. CSVs retain every attempted configuration and status.

## Java (ranked by validation F2)

| ID | Trees | Depth | Leaf | Features | Weight | Threshold | Precision | Recall | F2 | FPR | Fit s | Status | Selected |
|---|---:|---:|---:|---|---|---:|---:|---:|---:|---:|---:|---|---|
| java-rf-01 | 40 | 12 | 2 | sqrt | None | 0.35 | 0.7705 | 0.9740 | 0.9252 | 0.3681 | 0.6407 | success | True |
| java-rf-02 | 64 | 18 | 2 | sqrt | balanced_subsample | 0.35 | 0.8226 | 0.9437 | 0.9167 | 0.2582 | 1.4747 | success | False |
| java-rf-03 | 80 | 24 | 1 | 0.3 | balanced_subsample | 0.35 | 0.8979 | 0.9134 | 0.9103 | 0.1319 | 11.6430 | success | False |

Full trial details: `java_hyperparameter_results.csv`. Selected: **java-rf-01**. Differences between configurations reflect multiple simultaneous
parameter changes; no single-parameter causal effect can be isolated.
The selected trial reached F2 0.9252 with FPR 0.3681. The lowest-FPR trial was java-rf-03 (FPR 0.1319, F2 0.9103, recall 0.9134). This quantifies the observed recall/false-positive tradeoff within this small search.

## Php (ranked by validation F2)

| ID | Trees | Depth | Leaf | Features | Weight | Threshold | Precision | Recall | F2 | FPR | Fit s | Status | Selected |
|---|---:|---:|---:|---|---|---:|---:|---:|---:|---:|---:|---|---|
| php-rf-03 | 80 | 24 | 1 | 0.3 | balanced_subsample | 0.35 | 0.6237 | 0.9541 | 0.8627 | 0.2457 | 289.9085 | success | True |
| php-rf-02 | 64 | 18 | 2 | sqrt | balanced_subsample | 0.35 | 0.5811 | 0.9541 | 0.8456 | 0.2935 | 90.9155 | success | False |
| php-rf-01 | 40 | 12 | 2 | sqrt | None | 0.35 | 0.6071 | 0.8851 | 0.8108 | 0.2445 | 15.7512 | success | False |

Full trial details: `php_hyperparameter_results.csv`. Selected: **php-rf-03**. Differences between configurations reflect multiple simultaneous
parameter changes; no single-parameter causal effect can be isolated.
The selected trial reached F2 0.8627 with FPR 0.2457. The lowest-FPR trial was php-rf-01 (FPR 0.2445, F2 0.8108, recall 0.8851). This quantifies the observed recall/false-positive tradeoff within this small search.

## Resource bounds

Measured fit-only search time: Java 13.758 s, PHP 396.575 s, combined 410.334 s.
All fits used `n_jobs=1`, sparse matrices,
a 2,500-feature vocabulary limit, and at most 80 trees of depth 24.
No concurrent fit or unbounded cross-validation was run. Individual fit
durations are in the CSV. The search changes several parameters at once,
so overfitting or underfitting cannot be attributed to one setting from
these measurements alone.

