"""Input resource limits and authentic schema checks."""

import json
from pathlib import Path

import pytest

from module_verification.input.loader import InputError, load_inputs


def test_checked_in_fixtures_load(checked_in_fixtures: tuple[Path, Path, Path]) -> None:
    """Validate the checked-in repository fixtures directly without copying."""
    loaded = load_inputs(*checked_in_fixtures)
    assert loaded.candidates.schema_version == "2.0"
    assert loaded.plans.schema_version == "1.0"
    assert loaded.traces.schema_version == "1.0"


def test_valid_files(upstream: tuple[Path, Path, Path]) -> None:
    """Accept aligned files and record SHA-256 digests."""
    loaded = load_inputs(*upstream)
    assert loaded.candidates.schema_version == "2.0"
    assert set(loaded.hashes) == {"candidates", "plans", "traces"}


@pytest.mark.parametrize("index", [0, 1, 2])
def test_versions(upstream: tuple[Path, Path, Path], index: int) -> None:
    """Reject incompatible declared versions at every boundary."""
    path = upstream[index]
    document = json.loads(path.read_text(encoding="utf-8"))
    document["schema_version"] = "99.0"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(InputError, match="unsupported"):
        load_inputs(*upstream)


def test_missing_directory_and_malformed(upstream: tuple[Path, Path, Path], tmp_path: Path) -> None:
    """Reject missing, directory or malformed files without echoing input."""
    upstream[2].write_text("{bad secret=private", encoding="utf-8")
    with pytest.raises(InputError, match="malformed"):
        load_inputs(*upstream)
    with pytest.raises(InputError, match="cannot read"):
        load_inputs(upstream[0], upstream[1], tmp_path)
    upstream[2].unlink()
    with pytest.raises(InputError, match="cannot read"):
        load_inputs(*upstream)


def test_oversized_and_duplicate_json_key(upstream: tuple[Path, Path, Path]) -> None:
    """Enforce byte and duplicate-key limits before model parsing."""
    upstream[0].write_text("x" * 2_000_001, encoding="utf-8")
    with pytest.raises(InputError, match="byte limit"):
        load_inputs(*upstream)
    upstream[0].write_text('{"schema_version":"2.0","schema_version":"2.0"}', encoding="utf-8")
    with pytest.raises(InputError, match="duplicate JSON"):
        load_inputs(*upstream)


def test_depth_and_recursion_limits(upstream: tuple[Path, Path, Path]) -> None:
    """Reject deep JSON objects, deep arrays and recursion-limit payloads safely."""
    nested_dict: dict[str, object] = {"leaf": 1}
    for _ in range(34):
        nested_dict = {"child": nested_dict}
    nested_dict["schema_version"] = "2.0"
    upstream[0].write_text(json.dumps(nested_dict), encoding="utf-8")
    with pytest.raises(InputError, match="nesting exceeds limit"):
        load_inputs(*upstream)
    nested_list: object = 1
    for _ in range(34):
        nested_list = [nested_list]
    upstream[0].write_text(
        json.dumps({"schema_version": "2.0", "items": nested_list}), encoding="utf-8"
    )
    with pytest.raises(InputError, match="nesting exceeds limit"):
        load_inputs(*upstream)
    upstream[0].write_text("[" * 1500 + "]" * 1500, encoding="utf-8")
    with pytest.raises(InputError, match="nesting exceeds limit"):
        load_inputs(*upstream)


def test_collection_string_and_constant_limits(upstream: tuple[Path, Path, Path]) -> None:
    """Enforce collection length, string size and standard JSON constants."""
    upstream[0].write_text(
        json.dumps({"schema_version": "2.0", "items": list(range(10_001))}),
        encoding="utf-8",
    )
    with pytest.raises(InputError, match="collection exceeds limit"):
        load_inputs(*upstream)
    upstream[0].write_text(
        json.dumps({"schema_version": "2.0", "big": "a" * 16_385}),
        encoding="utf-8",
    )
    with pytest.raises(InputError, match="string exceeds limit"):
        load_inputs(*upstream)
    upstream[0].write_text('{"schema_version": "2.0", "nan": NaN}', encoding="utf-8")
    with pytest.raises(InputError, match="nonstandard JSON constant"):
        load_inputs(*upstream)


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside.php",
        "/etc/passwd",
        "C:\\app\\index.php",
        "//server/share/index.php",
        "dir/file.php:ads",
        "",
    ],
)
def test_unsafe_source_path(upstream: tuple[Path, Path, Path], bad_path: str) -> None:
    """Reject traversal, absolute, drive-qualified and UNC source references."""
    path = upstream[0]
    document = json.loads(path.read_text(encoding="utf-8"))
    document["candidates"][0]["anchor"]["file_path"] = bad_path
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(InputError, match="unsafe source|invalid candidates schema"):
        load_inputs(*upstream)
