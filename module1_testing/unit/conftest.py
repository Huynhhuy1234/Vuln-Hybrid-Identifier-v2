"""Shared isolated PHP source fixtures; no scanner runs during module import."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture
def php_project(tmp_path: Path):
    """Create a fresh project from caller-supplied PHP text.

    Yields:
        A helper returning the project root and source path.
    """
    def create(source: str, relative: str = "sample.php") -> tuple[Path, Path]:
        project = tmp_path / "project"
        path = project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        return project, path
    return create
