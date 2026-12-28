"""Schema-valid synthetic upstream documents for offline verification tests."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def checked_in_fixtures() -> tuple[Path, Path, Path]:
    """Return the checked-in synthetic Module 1-3 fixture triplet."""
    return (
        FIXTURES_DIR / "candidate.json",
        FIXTURES_DIR / "plan.json",
        FIXTURES_DIR / "trace.json",
    )


@pytest.fixture
def upstream(
    tmp_path: Path, checked_in_fixtures: tuple[Path, Path, Path]
) -> tuple[Path, Path, Path]:
    """Copy aligned Module 1-3 synthetic documents into an isolated temp directory."""
    paths = (tmp_path / "candidate.json", tmp_path / "plan.json", tmp_path / "trace.json")
    for source, target in zip(checked_in_fixtures, paths, strict=True):
        shutil.copyfile(source, target)
    return paths
