"""Read benchmark label indexes without changing original datasets."""

from __future__ import annotations

import csv
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


@dataclass(frozen=True)
class BenchmarkRow:
    """One file-level benchmark label and its provenance."""

    sample_id: str
    path: Path
    relative_path: str
    test_case_id: str
    cwe: str
    label: int
    label_source: str


def _csv_file(root: Path, language: str) -> Path:
    """Find the sole compatible label index in a dataset directory."""
    expected = "expectedresults.csv" if language == "java" else "php_labels.csv"
    matches = [path for path in root.glob("*.csv") if path.name.lower() == expected]
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one {expected} in {root}")
    return matches[0]


def load_benchmark(root: Path, language: str) -> tuple[list[BenchmarkRow], dict]:
    """Validate file-level labels and return rows plus audit counts.

    Args:
        root: Directory with original source and label CSV.
        language: ``java`` or ``php``.

    Returns:
        Valid rows and a count-oriented audit record.

    """
    if language not in {"java", "php"}:
        raise ValueError(f"Unsupported benchmark language: {language}")
    root = root.resolve(strict=True)
    csv_path = _csv_file(root, language)
    rows: list[BenchmarkRow] = []
    excluded: Counter[str] = Counter()
    seen: dict[str, tuple[int, str]] = {}
    ambiguous: set[str] = set()
    file_suffix = ".java" if language == "java" else ".php"
    with csv_path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream) if language == "java" else csv.DictReader(stream)
        if language == "java":
            header = next(reader)
            if len(header) < 4 or not header[0].lower().startswith("# test name"):
                raise ValueError("Unexpected OWASP Benchmark CSV header")
        else:
            header = list(reader.fieldnames or [])
            required = {"file_path", "test_case_id", "cwe", "label", "label_source", "status"}
            if not required.issubset(header):
                raise ValueError(f"PHP CSV is missing columns: {required - set(header)}")
        for record in reader:
            if language == "java":
                if len(record) != 4:
                    excluded["malformed_record"] += 1
                    continue
                name, category, raw_label, raw_cwe = (field.strip() for field in record)
                if not re.fullmatch(r"BenchmarkTest\d{5}", name):
                    excluded["invalid_test_id"] += 1
                    continue
                relative = f"{name}.java"
                case_id = name
                label_source = "OWASP Benchmark expectedresults.csv"
                label_map = {"true": 1, "false": 0}
                label = label_map.get(raw_label.lower())
                if not category:
                    excluded["missing_category"] += 1
                    continue
            else:
                relative = (record.get("file_path") or "").replace("\\", "/")
                case_id = (record.get("test_case_id") or "").strip()
                raw_cwe = (record.get("cwe") or "").strip()
                raw_label = (record.get("label") or "").strip()
                label_source = (record.get("label_source") or "").strip()
                label = {"0": 0, "1": 1}.get(raw_label)
                label_text = (record.get("label_text") or "").strip().lower()
                if record.get("status") != "ok" or not case_id or not label_source:
                    excluded["invalid_metadata"] += 1
                    continue
                if label_text and label_text != ("unsafe" if label == 1 else "safe"):
                    excluded["conflicting_label_text"] += 1
                    continue
                if not relative.startswith(f"{case_id}/"):
                    excluded["case_path_mismatch"] += 1
                    continue
            if label is None:
                excluded["invalid_label"] += 1
                continue
            if not re.fullmatch(r"\d+", raw_cwe):
                excluded["invalid_cwe"] += 1
                continue
            parsed = PurePosixPath(relative)
            if parsed.is_absolute() or ".." in parsed.parts or parsed.suffix != file_suffix:
                excluded["invalid_path"] += 1
                continue
            path = (root / Path(*parsed.parts)).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                excluded["missing_file"] += 1
                continue
            previous = seen.get(relative)
            if previous is not None:
                if previous == (label, raw_cwe) and relative not in ambiguous:
                    excluded["duplicate_label"] += 1
                else:
                    excluded["conflicting_label"] += 1
                    if relative not in ambiguous:
                        excluded["conflicting_label"] += 1
                    ambiguous.add(relative)
                continue
            seen[relative] = (label, raw_cwe)
            rows.append(
                BenchmarkRow(
                    case_id if language == "java" else relative,
                    path,
                    relative,
                    case_id,
                    f"CWE-{int(raw_cwe)}",
                    label,
                    label_source,
                )
            )
    rows = [row for row in rows if row.relative_path not in ambiguous]
    source_paths = {path.relative_to(root).as_posix() for path in root.rglob(f"*{file_suffix}")}
    counts = Counter(row.cwe for row in rows)
    audit = {
        "language": language,
        "csv": str(csv_path),
        "header": header,
        "source_files": len(source_paths),
        "label_records": len(rows) + sum(excluded.values()),
        "valid_samples": len(rows),
        "excluded_samples": sum(excluded.values()),
        "excluded_reasons": dict(excluded),
        "unlabeled_source_files": len(source_paths - {row.relative_path for row in rows}),
        "cwe_counts": dict(sorted(counts.items())),
        "multiple_files_per_case": sum(
            count > 1 for count in Counter(row.test_case_id for row in rows).values()
        ),
    }
    return rows, audit
