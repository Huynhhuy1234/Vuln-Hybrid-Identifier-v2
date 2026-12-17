"""Build an auditable, leak-aware PHP label manifest for the Module 1 ML pipeline.

Usage (from repository root):
    python build_php_labels.py --root data/php --output data/php/php_labels.csv

Backward-compatible with `training.common.benchmarks.load_benchmark()` while adding
rich metadata for leak-free grouped splitting, exact code deduplication, and
multi-CWE stratification:
  - `cwe_id`: normalized `CWE-<num>` identifier alongside bare numeric `cwe`
  - `template_group`: `<cwe_id>__<construction_kind>` to prevent near-duplicate leakage
  - `input_kind`, `sanitize_kind`, `construction_kind`: parsed from SARD/Stivalet headers
  - `has_flaw_marker`: whether `//flaw` appears in source comments (cross-check audit)
  - `code_sha256`: SHA-256 hash of comment-stripped normalized PHP code for deduplication
  - `code_lines`: count of non-empty executable lines after stripping comments

No third-party packages. Never modifies source samples.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from itertools import islice
from pathlib import Path

LABEL_RE = re.compile(r"(?im)^\s*\*?\s*(unsafe|safe)\s+samples?\s*$")
HEADER_FIELD_RE = re.compile(r"(?im)^\s*\*?\s*(input|sanitize|construction)\s*:\s*(.+?)\s*$")
FLAW_MARKER_RE = re.compile(r"(?im)//\s*flaw\b|/\*\s*flaw\b")
COMMENT_RE = re.compile(
    r"<!--.*?-->|/\*.*?\*/|^[ \t]*(?://|#)[^\n]*",
    re.DOTALL | re.MULTILINE,
)
CWE_RE = re.compile(r"(?i)\bCWE[_-]?(\d{1,4})(?!\d)")
WHITESPACE_RE = re.compile(r"\s+")
PHP_EXTENSIONS = {".php"}

COLUMNS = (
    "sample_id",
    "file_path",
    "test_case_id",
    "cwe",
    "cwe_id",
    "label",
    "label_text",
    "label_source",
    "template_group",
    "input_kind",
    "sanitize_kind",
    "construction_kind",
    "has_flaw_marker",
    "code_lines",
    "code_sha256",
    "status",
)


def _slug(value: str) -> str:
    """Normalize a free-text header value into a stable compact token."""
    cleaned = re.sub(r"[^a-z0-9]+", "_", value.strip().lower()).strip("_")
    return cleaned[:64] if cleaned else "unknown"


def _parse_filename_parts(filename: str) -> tuple[str, str, str]:
    """Fallback parser for Stivalet SARD filenames `CWE_<id>__<in>__<san>__<cons>.php`."""
    stem = Path(filename).stem
    parts = stem.split("__")
    if len(parts) >= 4:
        return _slug(parts[1]), _slug(parts[2]), _slug("__".join(parts[3:]))
    if len(parts) == 3:
        return _slug(parts[1]), _slug(parts[2]), "unknown"
    return "unknown", "unknown", "unknown"


def inspect_sample(path: Path, root: Path, max_bytes: int) -> dict[str, str]:
    """Inspect explicit label markers, SARD metadata, and comment-stripped code hash."""
    rel = path.relative_to(root).as_posix()
    test_case = path.relative_to(root).parts[0]
    cwes = sorted(set(CWE_RE.findall(rel)), key=int)
    cwe_num = cwes[0] if len(cwes) == 1 else ""
    cwe_id = f"CWE-{cwe_num}" if cwe_num else ""

    status = "ok"
    label = ""
    label_text = ""
    source = ""
    input_kind = "unknown"
    sanitize_kind = "unknown"
    construction_kind = "unknown"
    has_flaw_marker = "0"
    code_lines = "0"
    code_sha256 = ""

    try:
        raw = path.read_bytes()
        content = raw[:max_bytes].decode("utf-8-sig", errors="replace")
        comments = COMMENT_RE.findall(content)
        markers = {
            match.group(1).lower()
            for comment in comments
            for match in LABEL_RE.finditer(comment)
        }
        if len(markers) == 1:
            marker = next(iter(markers))
            label = "1" if marker == "unsafe" else "0"
            label_text = marker
            source = "source_comment"
        elif len(markers) > 1:
            status = "conflicting_labels"
        else:
            status = "missing_explicit_label"

        fields: dict[str, str] = {}
        for comment in comments:
            for match in HEADER_FIELD_RE.finditer(comment):
                key = match.group(1).lower()
                if key not in fields:
                    fields[key] = _slug(match.group(2))

        fn_input, fn_sanitize, fn_construction = _parse_filename_parts(path.name)
        input_kind = fields.get("input", fn_input)
        sanitize_kind = fields.get("sanitize", fn_sanitize)
        construction_kind = fields.get("construction", fn_construction)

        if FLAW_MARKER_RE.search(content):
            has_flaw_marker = "1"

        # Strip comments to compute a leak-audit hash of executable PHP code only.
        full_text = raw.decode("utf-8-sig", errors="replace") if len(raw) > max_bytes else content
        stripped = COMMENT_RE.sub("", full_text)
        non_empty_lines = [line for line in stripped.splitlines() if line.strip()]
        code_lines = str(len(non_empty_lines))
        normalized_code = WHITESPACE_RE.sub(" ", stripped).strip()
        code_sha256 = hashlib.sha256(normalized_code.encode("utf-8")).hexdigest()[:16]
    except OSError:
        status = "read_error"

    if len(cwes) > 1:
        status = "multiple_cwe_in_path" if status == "ok" else status + ";multiple_cwe_in_path"

    template_group = f"{cwe_id or 'CWE-UNKNOWN'}__{construction_kind}"

    return {
        "sample_id": rel,
        "file_path": rel,
        "test_case_id": test_case,
        "cwe": cwe_num,
        "cwe_id": cwe_id,
        "label": label,
        "label_text": label_text,
        "label_source": source,
        "template_group": template_group,
        "input_kind": input_kind,
        "sanitize_kind": sanitize_kind,
        "construction_kind": construction_kind,
        "has_flaw_marker": has_flaw_marker,
        "code_lines": code_lines,
        "code_sha256": code_sha256,
        "status": status,
    }


def main() -> None:
    """Scan the PHP dataset root and emit an auditable CSV label manifest and JSON summary."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("data/php"))
    parser.add_argument("--output", type=Path, default=Path("data/php/php_labels.csv"))
    parser.add_argument("--max-bytes", type=int, default=65536)
    parser.add_argument(
        "--workers", type=int, default=8, help="Number of file-reading threads (default: 8)"
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=512,
        help="Maximum tasks submitted per batch (default: 512)",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    output = args.output.resolve()
    if not root.is_dir():
        parser.error(f"PHP dataset folder not found: {root}")
    if args.max_bytes < 256:
        parser.error("--max-bytes must be at least 256")
    if not 1 <= args.workers <= 32:
        parser.error("--workers must be between 1 and 32")
    if args.batch_size < args.workers:
        parser.error("--batch-size must be at least --workers")
    output.parent.mkdir(parents=True, exist_ok=True)

    stats: Counter[str] = Counter()
    cwe_stats: Counter[str] = Counter()
    cwe_unsafe: Counter[str] = Counter()
    cwe_safe: Counter[str] = Counter()
    template_groups: set[str] = set()
    seen_hashes: dict[str, set[str]] = {}
    flaw_mismatch = 0
    found = 0

    with output.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        files = (
            p
            for p in sorted(root.rglob("*"))
            if p.is_file() and p.suffix.lower() in PHP_EXTENSIONS
        )
        read_one = partial(inspect_sample, root=root, max_bytes=args.max_bytes)
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            while batch := list(islice(files, args.batch_size)):
                for row in pool.map(read_one, batch):
                    writer.writerow(row)
                    found += 1
                    stats[row["status"]] += 1
                    if row["status"] == "ok":
                        is_unsafe = row["label"] == "1"
                        stats["unsafe" if is_unsafe else "safe"] += 1
                        cwe_key = row["cwe"] or "unknown"
                        cwe_stats[cwe_key] += 1
                        if is_unsafe:
                            cwe_unsafe[cwe_key] += 1
                        else:
                            cwe_safe[cwe_key] += 1
                        template_groups.add(row["template_group"])
                        if row["code_sha256"]:
                            seen_hashes.setdefault(row["code_sha256"], set()).add(row["label"])
                        if (is_unsafe and row["has_flaw_marker"] == "0") or (
                            not is_unsafe and row["has_flaw_marker"] == "1"
                        ):
                            flaw_mismatch += 1

    unique_hashes = len(seen_hashes)
    conflicting_code_hashes = sum(1 for labels in seen_hashes.values() if len(labels) > 1)
    duplicate_code_rows = max(0, stats["ok"] - unique_hashes)

    summary = {
        "dataset_root": str(root),
        "csv": str(output),
        "total_php_files": found,
        "counts": dict(stats),
        "cwe_counts_for_labeled_rows": dict(sorted(cwe_stats.items())),
        "cwe_label_breakdown": {
            cwe: {"unsafe": cwe_unsafe[cwe], "safe": cwe_safe[cwe]}
            for cwe in sorted(cwe_stats.keys(), key=lambda x: int(x) if x.isdigit() else 99999)
        },
        "pipeline_audit": {
            "unique_template_groups": len(template_groups),
            "unique_code_sha256": unique_hashes,
            "duplicate_code_rows": duplicate_code_rows,
            "conflicting_code_hashes": conflicting_code_hashes,
            "flaw_marker_vs_label_mismatch": flaw_mismatch,
        },
        "note": (
            "Labels derive from explicit 'Safe sample'/'Unsafe sample' comments. "
            "Use `template_group` or `code_sha256` for leak-free grouped train/test splits "
            "and deduplication."
        ),
    }
    summary_path = output.with_name(output.stem + "_summary.json")
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"Scanned: {found} PHP files")
    for key, val in sorted(stats.items()):
        print(f"  {key}: {val}")
    print(f"  unique_template_groups: {len(template_groups)}")
    print(
        f"  unique_code_sha256: {unique_hashes} "
        f"(duplicates={duplicate_code_rows}, conflicting_labels={conflicting_code_hashes})"
    )
    print(f"  flaw_marker_vs_label_mismatch: {flaw_mismatch}")
    print(f"CSV: {output}")
    print(f"Summary: {summary_path}")
    if not found:
        print("WARNING: No .php files found under the specified root")
    if stats["missing_explicit_label"] or stats["conflicting_labels"]:
        print("WARNING: Some files need manual label review; DO NOT train on non-ok rows")


if __name__ == "__main__":
    main()
