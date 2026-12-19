"""Project discovery tests: file selection, limits, and deterministic traversal."""

from pathlib import Path

import pytest

from module_static.scanner import discover


def test_php_file_is_discovered(php_project) -> None:
    """A PHP source in the project root must appear in PHP inventory."""
    root, path = php_project("<?php echo 'x';")
    assert discover(root).files["php"] == [path]


def test_unsupported_extension_is_excluded(php_project) -> None:
    """A text file must not become a PHP source merely because it contains PHP."""
    root, _ = php_project("<?php echo 'x';", "sample.txt")
    assert discover(root).files["php"] == []


def test_nested_php_file_is_discovered(php_project) -> None:
    """Nested PHP source must be traversed and retained."""
    root, path = php_project("<?php", "lib/nested/sample.php")
    assert discover(root).files["php"] == [path]


def test_default_vendor_directory_is_ignored(php_project) -> None:
    """Vendored PHP code must be excluded by the default directory policy."""
    root, _ = php_project("<?php", "vendor/dependency.php")
    inventory = discover(root)
    assert inventory.files["php"] == []
    assert inventory.excluded[0]["reason"] == "ignored"


def test_explicit_glob_ignores_file(php_project) -> None:
    """A caller glob must exclude a matching PHP file with a reason."""
    root, _ = php_project("<?php", "generated/a.php")
    inventory = discover(root, ignored=("generated/*.php",))
    assert not inventory.files["php"]
    assert inventory.excluded[0]["path"] == "generated/a.php"


def test_empty_directory_has_no_php_files(tmp_path: Path) -> None:
    """An empty project must produce zero discovered PHP files."""
    assert discover(tmp_path).files["php"] == []


def test_file_is_discovered_once(php_project) -> None:
    """A single PHP file must not appear twice in inventory."""
    root, path = php_project("<?php")
    assert discover(root).files["php"].count(path) == 1


def test_oversized_file_is_excluded(php_project) -> None:
    """Per-file byte limit must prevent selecting oversized PHP source."""
    root, _ = php_project("<?php echo 'large';")
    inventory = discover(root, max_bytes=5)
    assert not inventory.files["php"]
    assert inventory.excluded[0]["reason"] == "size_limit"


def test_file_count_limit_reports_omission(php_project) -> None:
    """A second PHP file beyond max_files must yield a diagnostic."""
    root, _ = php_project("<?php", "a.php")
    (root / "b.php").write_text("<?php", encoding="utf-8")
    inventory = discover(root, max_files=1)
    assert len(inventory.files["php"]) == 1
    assert any("File count limit" in d.reason for d in inventory.diagnostics)


def test_total_byte_limit_reports_omission(php_project) -> None:
    """Combined source bytes above the budget must stop discovery visibly."""
    root, _ = php_project("<?php", "a.php")
    (root / "b.php").write_text("<?php", encoding="utf-8")
    inventory = discover(root, max_total_bytes=8)
    assert len(inventory.files["php"]) == 1
    assert any("Total source byte limit" in d.reason for d in inventory.diagnostics)


def test_discovery_order_is_deterministic(php_project) -> None:
    """Lexical file ordering must be stable across repeated scans."""
    root, _ = php_project("<?php", "z.php")
    (root / "a.php").write_text("<?php", encoding="utf-8")
    first = discover(root).files["php"]
    assert first == discover(root).files["php"] == [root / "a.php", root / "z.php"]


def test_non_directory_project_is_rejected(php_project) -> None:
    """Passing a source file as project root must fail clearly."""
    _, path = php_project("<?php")
    with pytest.raises(ValueError, match="directory"):
        discover(path)
