"""Benchmark label and split checks with small local fixtures."""

from __future__ import annotations

import csv
from pathlib import Path

import numpy as np

from module_static.ml.features.ast_ngrams import extract_features_with_status
from training.common.benchmark_experiment import _split
from training.common.benchmarks import load_benchmark


def test_java_ground_truth_header_and_binary_labels(tmp_path: Path) -> None:
    """Metadata header cells do not turn safe benchmark cases positive."""
    (tmp_path / "expectedresults.csv").write_text(
        "# test name, category, real vulnerability, cwe, Benchmark version: 1.2\n"
        "BenchmarkTest00001,pathtraver,true,22\n"
        "BenchmarkTest00002,pathtraver,false,22\n",
        encoding="utf-8",
    )
    for number in (1, 2):
        (tmp_path / f"BenchmarkTest{number:05d}.java").write_text("class Test {}", encoding="utf-8")
    rows, audit = load_benchmark(tmp_path, "java")
    assert [row.label for row in rows] == [1, 0]
    assert {row.cwe for row in rows} == {"CWE-22"}
    assert audit["valid_samples"] == 2


def test_php_label_index_rejects_conflicts_and_missing_files(tmp_path: Path) -> None:
    """The CSV is authoritative; conflicting records are excluded."""
    source = tmp_path / "case" / "src" / "test.php"
    source.parent.mkdir(parents=True)
    source.write_text("<?php echo 1;", encoding="utf-8")
    with (tmp_path / "php_labels.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(
            ["file_path", "test_case_id", "cwe", "label", "label_text", "label_source", "status"]
        )
        writer.writerow(["case/src/test.php", "case", "79", "0", "safe", "source_comment", "ok"])
        writer.writerow(["case/src/test.php", "case", "79", "1", "unsafe", "source_comment", "ok"])
        writer.writerow(
            ["case/src/missing.php", "case", "79", "1", "unsafe", "source_comment", "ok"]
        )
    rows, audit = load_benchmark(tmp_path, "php")
    assert rows == []
    assert audit["excluded_reasons"] == {"conflicting_label": 2, "missing_file": 1}


def test_grouped_split_and_html_comment_mask() -> None:
    """Structural groups never cross splits and hidden PHP is not parsed as code."""
    groups = [f"g{index // 2}" for index in range(40)]
    labels = np.array([index % 2 for index in range(40)])
    partitions = _split(groups, labels)
    assigned = {
        group: name
        for name, indices in partitions.items()
        for group in {groups[index] for index in indices}
    }
    assert len(assigned) == 20
    assert all(
        all(assigned[groups[index]] == name for index in indices)
        for name, indices in partitions.items()
    )
    hidden, error = extract_features_with_status("<!-- <?php system($x); ?> -->", "php")
    plain, _ = extract_features_with_status("", "php")
    assert not error
    assert hidden == plain
