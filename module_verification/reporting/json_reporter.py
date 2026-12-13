"""Schema validation and atomic, symlink-safe output writes."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft202012Validator

from module_verification.reporting.markdown_reporter import render_markdown
from module_verification.schemas.contracts import VerificationReport


class ReportWriteError(ValueError):
    """Unsafe destination or invalid report content."""


def _is_link_or_junction(path: Path) -> bool:
    return path.is_symlink() or path.is_junction()


def _check_destination(path: Path, inputs: tuple[Path, ...]) -> None:
    # A symlink or Windows junction in any ancestor can redirect an otherwise safe write.
    if any(_is_link_or_junction(parent) for parent in (path, *path.parents)):
        raise ReportWriteError("output path contains a symlink")
    if path.exists() and not path.is_file():
        raise ReportWriteError("output destination is not a file")
    if path.resolve() in {item.resolve() for item in inputs}:
        raise ReportWriteError("output would overwrite an input")


def _stage(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as stream:
        staged = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        except OSError:
            stream.close()
            staged.unlink(missing_ok=True)
            raise
    return staged


def _backup(path: Path) -> Path | None:
    if not path.exists():
        return None
    with tempfile.NamedTemporaryFile(
        dir=path.parent, prefix=f".{path.name}.", delete=False
    ) as stream:
        backup = Path(stream.name)
    try:
        shutil.copyfile(path, backup)
    except OSError:
        backup.unlink(missing_ok=True)
        raise
    return backup


def write_reports(
    report: VerificationReport,
    json_path: Path,
    markdown_path: Path,
    *,
    input_paths: tuple[Path, ...] = (),
) -> None:
    """Validate both representations before atomically replacing destinations."""
    for path in (json_path, markdown_path):
        _check_destination(path, input_paths)
    if json_path.resolve() == markdown_path.resolve():
        raise ReportWriteError("JSON and Markdown destinations are identical")
    document = report.model_dump(mode="json")
    schema = json.loads(
        files("module_verification.schemas")
        .joinpath("verified_report.schema.json")
        .read_text(encoding="utf-8")
    )
    if next(Draft202012Validator(schema).iter_errors(document), None) is not None:
        raise ReportWriteError("report violates Module 4 JSON Schema")
    json_text = json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    markdown_text = render_markdown(report)
    temporary: list[Path] = []
    backups: list[Path | None] = []
    destinations = (json_path, markdown_path)
    replaced: list[int] = []
    try:
        for path, content in ((json_path, json_text), (markdown_path, markdown_text)):
            temporary.append(_stage(path, content))
        for path in destinations:
            backups.append(_backup(path))
        for index, path in enumerate(destinations):
            os.replace(temporary[index], path)
            replaced.append(index)
    except OSError:
        # Restore prior files if a second replacement fails after the first.
        for index in reversed(replaced):
            backup = backups[index]
            if backup is None:
                destinations[index].unlink(missing_ok=True)
            else:
                os.replace(backup, destinations[index])
        raise
    finally:
        for item in (*temporary, *(item for item in backups if item is not None)):
            item.unlink(missing_ok=True)
