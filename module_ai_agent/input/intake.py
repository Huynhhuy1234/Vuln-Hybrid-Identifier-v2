"""Validate Candidate V2 input and build bounded source context."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from jsonschema import Draft202012Validator

from module_ai_agent.schemas import Candidate, CandidateEnvelope, EvidenceRef
from module_ai_agent.schemas.contracts import is_branch_guarded_static_candidate

MODULE1_SCHEMA = Path(__file__).parents[2] / "module_static/schemas/candidate.schema.json"

PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
PEM_LINE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
SECRET_ASSIGNMENT = re.compile(
    r"(?i)(?:api[_-]?key|secret|password|passwd|pwd|token|"
    r"private[_-]?key|access[_-]?key|client[_-]?key|credential)"
    r"[A-Za-z0-9_.-]*['\"\]]*\s*(?:=>|[:=])"
)
SECRET_CALL = re.compile(
    r"(?i)\b(?:define|setProperty|putenv)\s*\([^)]*"
    r"(?:api[_-]?key|secret|password|passwd|pwd|token|private[_-]?key|credential)"
)
BEARER_TOKEN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
URI_CREDENTIALS = re.compile(r"://[^/\s:@]+:[^/\s@]+@")
SECRET_PREFIX = re.compile(
    r"\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|"
    r"ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,})\b"
)
SECRET_LINE = SECRET_ASSIGNMENT


def redact_text(text: str) -> str:
    """Redact common credential, token, URI, and private-key patterns from text."""
    if not text:
        return text
    cleaned = PEM_BLOCK.sub("[redacted]", text)
    lines: list[str] = []
    for line in cleaned.splitlines():
        if (
            PEM_LINE.search(line)
            or SECRET_ASSIGNMENT.search(line)
            or SECRET_CALL.search(line)
            or BEARER_TOKEN.search(line)
            or URI_CREDENTIALS.search(line)
            or SECRET_PREFIX.search(line)
        ):
            lines.append("[redacted]")
        else:
            lines.append(line)
    return "\n".join(lines)


def redact_data(obj: Any) -> Any:
    """Recursively redact secret-bearing strings in nested JSON-like structures."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {key: redact_data(value) for key, value in obj.items()}
    if isinstance(obj, list):
        return [redact_data(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(redact_data(item) for item in obj)
    return obj


def relative_path(value: str) -> str:
    """Normalize a project-relative path and reject traversal, drives, and ADS."""
    normalized = value.replace("\\", "/")
    path = PurePosixPath(normalized)
    if (
        not normalized
        or not path.parts
        or path.is_absolute()
        or ".." in path.parts
        or ":" in normalized
        or "\x00" in normalized
        or normalized.startswith("//")
    ):
        raise ValueError(f"unsafe project-relative path: {value}")
    return str(path)


def _check_nested_paths(value: Any) -> None:
    """Validate and normalize file_path fields throughout a candidate."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "file_path" and item is not None:
                if not isinstance(item, str):
                    raise ValueError("file_path must be a string")
                value[key] = relative_path(item)
            else:
                _check_nested_paths(item)
    elif isinstance(value, list):
        for item in value:
            _check_nested_paths(item)


def load_candidates(path: Path) -> CandidateEnvelope:
    """Load Module 1 JSON, validate its normative schema and typed fields.

    Raises:
        ValueError: If the version or candidate structure is incompatible.
        OSError: If the input cannot be read.

    """
    raw = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict) or raw.get("schema_version") != "2.0":
        raise ValueError("Candidate schema_version must be 2.0; rerun Module 1")
    schema = json.loads(MODULE1_SCHEMA.read_text(encoding="utf-8"))
    errors = sorted(Draft202012Validator(schema).iter_errors(raw), key=str)
    if errors:
        raise ValueError(f"Invalid Candidate V2 input: {errors[0].message}")
    _check_nested_paths(raw["candidates"])
    return CandidateEnvelope.model_validate(raw)


@dataclass(frozen=True)
class CandidateContext:
    """Bounded, provenance-bearing packet given to both agents."""

    candidate: Candidate
    evidence: tuple[EvidenceRef, ...]
    excerpts: tuple[dict[str, str | int], ...]
    limitations: tuple[str, ...]
    has_essential_source_error: bool = False


class SourceReader:
    """Read limited UTF-8 excerpts from one authorized source root."""

    def __init__(self, root: Path, *, max_bytes: int = 64_000, radius: int = 8) -> None:
        """Resolve root once; never follow an excerpt path outside it."""
        self.root = root.resolve(strict=True)
        if not self.root.is_dir() or max_bytes < 1 or radius < 0:
            raise ValueError("invalid source root or limits")
        self.max_bytes = max_bytes
        self.radius = radius

    def _read_lines(self, path: str) -> tuple[str, list[str]]:
        """Validate path containment and size cap, then decode lines safely."""
        relative = relative_path(path)
        target = (self.root / relative).resolve(strict=True)
        if not target.is_relative_to(self.root) or not target.is_file():
            raise ValueError(f"source path escapes project: {relative}")
        if target.stat().st_size > self.max_bytes:
            raise ValueError(f"source file exceeds {self.max_bytes} bytes: {relative}")
        content = target.read_bytes().decode("utf-8-sig", errors="replace")
        return relative, content.splitlines()

    def excerpt(self, path: str, line: int) -> dict[str, str | int]:
        """Return a short, redacted excerpt, rejecting symlink escape and big files."""
        return self.excerpt_ranges(path, [(line, line)])[0]

    def excerpt_ranges(
        self, path: str, line_ranges: list[tuple[int, int]]
    ) -> list[dict[str, str | int]]:
        """Return redacted excerpts for merged line ranges within one file."""
        relative, lines = self._read_lines(path)
        if not lines:
            raise ValueError(f"source file is empty: {relative}")
        expanded: list[tuple[int, int]] = []
        for start_req, end_req in line_ranges:
            if start_req < 1 or end_req > len(lines) or end_req < start_req:
                raise ValueError(f"source line outside file: {relative}:{start_req}")
            expanded.append(
                (max(1, start_req - self.radius), min(len(lines), end_req + self.radius))
            )
        expanded.sort()
        merged: list[tuple[int, int]] = []
        for start, end in expanded:
            if merged and start <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        results: list[dict[str, str | int]] = []
        for start, end in merged:
            raw_chunk = "\n".join(value[:300] for value in lines[start - 1 : end])
            redacted = redact_text(raw_chunk)
            results.append(
                {
                    "file_path": relative,
                    "start_line": start,
                    "end_line": end,
                    "text": redacted,
                }
            )
        return results


def build_context(
    candidate: Candidate, reader: SourceReader, *, max_files: int = 4
) -> CandidateContext:
    """Assign stable evidence IDs and retrieve a deterministic set of excerpts."""
    evidence = tuple(
        EvidenceRef(
            evidence_id=f"ev-{index:03d}",
            kind=str(item.get("kind", "unknown")),
            file_path=relative_path(item["file_path"]) if item.get("file_path") else None,
            line=item.get("line"),
            expression=(
                redact_text(str(item["expression"]))[:300] if item.get("expression") else None
            ),
        )
        for index, item in enumerate(candidate.evidence, 1)
    )
    file_lines: dict[str, set[int]] = {}
    essential_files: set[str] = set()

    anchor_path = relative_path(candidate.anchor.file_path)
    file_lines.setdefault(anchor_path, set()).add(candidate.anchor.start_line)
    essential_files.add(anchor_path)

    for item in evidence:
        if item.file_path and item.line:
            file_lines.setdefault(item.file_path, set()).add(item.line)
            if item.kind in {"source", "sink"}:
                essential_files.add(item.file_path)

    prioritized_files = sorted(essential_files) + sorted(set(file_lines) - essential_files)
    selected_files = prioritized_files[:max_files]
    skipped_files = prioritized_files[max_files:]

    excerpts: list[dict[str, str | int]] = []
    limitations: list[str] = []
    has_essential_source_error = False

    for path in selected_files:
        line_spans = [(line, line) for line in sorted(file_lines[path])]
        try:
            excerpts.extend(reader.excerpt_ranges(path, line_spans))
        except (OSError, UnicodeError, ValueError) as error:
            first_line = line_spans[0][0]
            limitations.append(f"source unavailable at {path}:{first_line}: {error}")
            if path in essential_files:
                has_essential_source_error = True

    if skipped_files:
        limitations.append("source file count limit reached")
        if any(path in essential_files for path in skipped_files):
            has_essential_source_error = True
    if is_branch_guarded_static_candidate(candidate):
        limitations.append(
            "Static source-to-sink path is resolved but conditional-branch-guarded "
            "(runtime reachability requires sandbox verification)"
        )
    else:
        if any(not path.complete for path in candidate.paths):
            limitations.append("Module 1 taint path is incomplete")
        if candidate.unresolved:
            limitations.append("Module 1 has unresolved semantics")
    return CandidateContext(
        candidate,
        evidence,
        tuple(excerpts),
        tuple(limitations),
        has_essential_source_error=has_essential_source_error,
    )
