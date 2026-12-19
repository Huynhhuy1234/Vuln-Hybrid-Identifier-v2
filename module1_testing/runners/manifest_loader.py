"""Read owner-registered SARD cases; the shipped manifest is empty."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from module1_testing.runners.ground_truth import safe_relative, validate_record

SCHEMA = Path(__file__).parents[1] / "sard" / "manifest.schema.json"
FIELDS = (
    "id", "dataset_source", "cwe", "label", "source_path", "vulnerable_file",
    "function", "start_line", "end_line", "ground_truth_origin", "split",
    "independence_verified", "independence_evidence", "notes",
)


def load_sard(manifest: Path, samples_root: Path) -> list[dict[str, Any]]:
    """Validate registered SARD PHP cases and their local source files.

    Args:
        manifest: CSV with the required header.
        samples_root: Root containing manually selected PHP samples.

    Returns:
        Validated records; an empty header-only manifest returns an empty list.
    """
    with manifest.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != list(FIELDS):
            raise ValueError("SARD manifest header differs from documented schema")
        rows = list(reader)
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in rows:
        if None in row or any(value is None for value in row.values()):
            raise ValueError("Malformed SARD CSV row")
        validator.validate(row)
        path = safe_relative(row["source_path"])
        if (len(path.parts) < 2 or path.suffix.lower() != ".php"
                or not (samples_root / path).is_file()
                or not (samples_root / path).resolve().is_relative_to(samples_root.resolve())):
            raise ValueError(f"SARD PHP source is missing: {path}")
        if row["id"] in seen:
            raise ValueError(f"Duplicate SARD testcase ID: {row['id']}")
        seen.add(row["id"])
        if row["independence_verified"] not in {"yes", "no", "unknown"}:
            raise ValueError("independence_verified must be yes, no, or unknown")
        if not row["dataset_source"].strip() or not row["split"].strip():
            raise ValueError("Dataset source and split must be recorded")
        if (row["independence_verified"] in {"yes", "no"}
                and not row["independence_evidence"].strip()):
            raise ValueError("Known independence status requires evidence")
        start = int(row["start_line"]) if row["start_line"] else None
        end = int(row["end_line"]) if row["end_line"] else None
        if (start is None) != (end is None) or (start is not None and (start < 1 or end < start)):
            raise ValueError("Invalid SARD line range")
        project_relative_source = Path(*path.parts[1:]).as_posix()
        record = {
            "id": row["id"], "suite": "sard", "cwe": row["cwe"],
            "label": row["label"], "source_path": project_relative_source,
            "function": row["function"] or None,
            "location": {"file_path": row["vulnerable_file"] or project_relative_source,
                         "start_line": start, "end_line": end}
            if row["label"] == "vulnerable" else None,
            "granularity": "sink" if start else "testcase",
            "ground_truth_source": row["ground_truth_origin"], "notes": row["notes"],
            "dataset_source": row["dataset_source"], "split": row["split"],
            "independence_verified": row["independence_verified"],
            "independence_evidence": row["independence_evidence"],
            "project_path": path.parts[0],
        }
        validate_record(record, "sard")
        records.append(record)
    return records
