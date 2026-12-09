"""Validated CSV, JSON, JSONL, and directory manifest adapters."""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Sample:
    """One labeled method/function snippet from a known project."""

    sample_id: str
    language: str
    project_id: str
    file_path: str
    symbol: str
    label: int
    source: str
    label_source: str
    cwe_ids: tuple[str, ...] = ()
    split: str | None = None


def _records(path: Path) -> list[dict[str, Any]]:
    """Decode one supported dataset container."""
    if path.is_dir():
        path = path / "manifest.json"
    if path.suffix == ".csv":
        with path.open(encoding="utf-8", newline="") as stream:
            return list(csv.DictReader(stream))
    if path.suffix == ".jsonl":
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    if path.suffix == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        return data["samples"] if isinstance(data, dict) else data
    raise ValueError(f"Unsupported dataset format: {path.suffix}")


def load_samples(path: Path, language: str) -> list[Sample]:
    """Load and validate labeled snippets without executing project code."""
    manifest = path / "manifest.json" if path.is_dir() else path
    samples = []
    sample_ids: set[str] = set()
    fingerprints: dict[str, str] = {}
    for record in _records(path):
        if record.get("language") != language:
            raise ValueError("Dataset language mismatch")
        label = int(record["label"])
        if label not in {0, 1}:
            raise ValueError("Binary label must be 0 or 1")
        sample_id = str(record["sample_id"])
        if sample_id in sample_ids:
            raise ValueError(f"Duplicate sample_id: {sample_id}")
        sample_ids.add(sample_id)
        source = record.get("source")
        if source is None:
            source_path = (manifest.parent / record["source_path"]).resolve(strict=True)
            if not source_path.is_relative_to(manifest.parent.resolve()):
                raise ValueError("Dataset source path escapes manifest directory")
            source = source_path.read_text(encoding="utf-8")
        if not source:
            raise ValueError(f"Empty source: {sample_id}")
        if not record.get("label_source"):
            raise ValueError(f"Missing label source: {sample_id}")
        previous = fingerprints.get(source)
        if previous is not None and previous != str(record["project_id"]):
            raise ValueError("Identical source appears in multiple project groups")
        fingerprints[source] = str(record["project_id"])
        cwe_ids = record.get("cwe_ids") or []
        if isinstance(cwe_ids, str):
            cwe_ids = json.loads(cwe_ids) if cwe_ids.startswith("[") else [cwe_ids]
        samples.append(
            Sample(
                sample_id,
                language,
                str(record["project_id"]),
                str(record["file_path"]),
                str(record["symbol"]),
                label,
                source,
                str(record["label_source"]),
                tuple(cwe_ids),
                str(record["split"]) if record.get("split") else None,
            )
        )
    if not samples:
        raise ValueError("Dataset contains no samples")
    return samples
