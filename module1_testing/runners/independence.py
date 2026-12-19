"""Read-only overlap checks against an available PHP model split manifest."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any


def check_overlap(records: list[dict[str, Any]], models_root: Path,
                  version: str) -> list[dict[str, Any]]:
    """Annotate known exact-ID overlap without asserting unknown independence.

    Args:
        records: Validated SARD ground-truth records.
        models_root: Local model artifact directory.
        version: Selected PHP model version.

    Returns:
        Copies annotated with verified, overlap, or unknown status.
    """
    metadata_path = models_root / "php" / version / "metadata.json"
    if not metadata_path.is_file():
        return records
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    manifest_name = metadata.get("split_manifest")
    if not isinstance(manifest_name, str) or not Path(manifest_name).is_file():
        return records
    with Path(manifest_name).open(encoding="utf-8", newline="") as stream:
        training = list(csv.DictReader(stream))
    result = []
    for record in records:
        matches = [row for row in training if record["id"] in {
            row.get("sample_id"), row.get("test_case_id")
        }]
        updated = dict(record)
        if matches:
            updated["independence_verified"] = "no"
            updated["known_overlap"] = True
            updated["known_overlap_splits"] = sorted({
                row.get("split", "unknown") for row in matches
            })
            updated["independence_evidence"] = (
                "Exact testcase ID found in model split manifest: "
                + ", ".join(updated["known_overlap_splits"])
            )
        else:
            updated["known_overlap"] = False
            updated["known_overlap_splits"] = []
        result.append(updated)
    return result
