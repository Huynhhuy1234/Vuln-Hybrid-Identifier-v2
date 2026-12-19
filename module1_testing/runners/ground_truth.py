"""Validate explicit testcase labels without inferring scanner behavior."""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from typing import Any

from jsonschema import Draft202012Validator

ROOT = Path(__file__).parents[1]
CWES = {"CWE-79", "CWE-89", "CWE-78", "CWE-22"}


def safe_relative(value: str) -> Path:
    """Validate a project-relative path without permitting traversal.

    Args:
        value: POSIX-style relative source path.

    Returns:
        A safe relative path.

    Raises:
        ValueError: The path is absolute, empty, or escapes its root.
    """
    path = PurePosixPath(value.replace("\\", "/"))
    if not path.parts or path.is_absolute() or ".." in path.parts or ":" in path.parts[0]:
        raise ValueError(f"Unsafe relative path: {value!r}")
    return Path(*path.parts)


def validate_record(record: dict[str, Any], suite: str) -> dict[str, Any]:
    """Validate one ground-truth record against the shared schema.

    Args:
        record: Explicit human-assigned testcase metadata.
        suite: Expected suite identifier.

    Returns:
        The validated record.
    """
    schema = json.loads((ROOT / "ground_truth" / "schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(record)
    if record["suite"] != suite or record["cwe"] not in CWES:
        raise ValueError("Ground truth suite or CWE mismatch")
    safe_relative(record["source_path"])
    if record["label"] == "vulnerable" and not record.get("location"):
        raise ValueError("Vulnerable cases require a location")
    if record.get("location"):
        safe_relative(record["location"]["file_path"])
    if record["label"] == "safe" and record.get("location"):
        raise ValueError("Safe cases must not declare a vulnerable location")
    return record


def load_records(suite: str) -> list[dict[str, Any]]:
    """Load and validate the synthetic or WordPress ground truth.

    Args:
        suite: Either synthetic or wordpress.

    Returns:
        Validated records in manifest order.
    """
    records = json.loads((ROOT / "ground_truth" / f"{suite}.json").read_text(encoding="utf-8"))
    seen: set[str] = set()
    for record in records:
        validate_record(record, suite)
        if record["id"] in seen:
            raise ValueError(f"Duplicate testcase ID: {record['id']}")
        seen.add(record["id"])
    return records
