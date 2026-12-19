"""Cross-file symbol indexing tests."""

from __future__ import annotations

from pathlib import Path

from module_static.languages.index import build_index

FIXTURES = Path(__file__).parent / "fixtures"


def test_java_project_index() -> None:
    """Methods in three files resolve by qualified and bare names."""
    root = FIXTURES / "java"
    view = build_index(root, list(root.glob("*.java")), "java")
    assert len(view.files) == 3
    assert view.resolve("B.pass")[0].parameters == ["value"]
    assert view.resolve("C.sink")[0].file.relative_path == "C.java"


def test_php_project_index() -> None:
    """PHP functions and static include targets are recorded."""
    root = FIXTURES / "php"
    view = build_index(root, list(root.glob("*.php")), "php")
    assert len(view.files) == 3
    assert view.resolve("helper")[0].parameters == ["$value"]
    assert view.includes["a.php"] == ["b.php"]


def test_java_package_import_resolution_metadata(tmp_path: Path) -> None:
    """Java packages and imports preserve qualified method identities."""
    first = tmp_path / "A.java"
    second = tmp_path / "B.java"
    first.write_text(
        "package app; import tools.B; class A { void go() { B.run(); } }", encoding="utf-8"
    )
    second.write_text("package tools; class B { static void run() {} }", encoding="utf-8")
    view = build_index(tmp_path, [first, second], "java")
    assert view.resolve("tools.B.run")
    assert view.files[0].imports["B"] == "tools.B"


def test_php_namespace_index(tmp_path: Path) -> None:
    """Namespaced functions retain their fully qualified symbol."""
    path = tmp_path / "app.php"
    path.write_text("<?php namespace App; function run() {}", encoding="utf-8")
    view = build_index(tmp_path, [path], "php")
    assert view.resolve("App\\run")


def test_class_fields_and_overload_arity(tmp_path: Path) -> None:
    """Index class fields and distinguish Java overloads by parameter count."""
    java = tmp_path / "A.java"
    java.write_text(
        "class A { int field; void go() {} void go(String value) {} }", encoding="utf-8"
    )
    view = build_index(tmp_path, [java], "java")
    assert "A" in view.classes
    assert view.fields["A"] == ["field"]
    assert len(view.resolve("A.go")) == 2
    assert view.resolve("A.go", 1)[0].parameters == ["value"]

    php = Path(__file__).parent / "fixtures" / "php_class.php"
    php_view = build_index(php.parent, [php], "php")
    assert "App\\Handler" in php_view.classes
    assert php_view.fields["App\\Handler"] == ["$field"]
    assert php_view.resolve("App\\Handler.sink")


def test_missing_static_include_is_unresolved(tmp_path: Path) -> None:
    """A literal include absent from the indexed project is reported."""
    path = tmp_path / "app.php"
    path.write_text("<?php require 'missing.php';", encoding="utf-8")
    view = build_index(tmp_path, [path], "php")
    assert any("include target unresolved" in item.reason for item in view.diagnostics)


def test_php_wordpress_static_includes_and_trait_enum_indexing(tmp_path: Path) -> None:
    """Resolve WordPress path helpers while keeping dynamic includes unresolved."""
    inc = tmp_path / "inc"
    parts = tmp_path / "parts"
    inc.mkdir()
    parts.mkdir()
    files = {
        "plugin.php": (
            "<?php\n"
            "require_once __DIR__ . '/inc/a.php';\n"
            "require dirname(__FILE__) . '/inc/b.php';\n"
            "include_once plugin_dir_path(__FILE__) . 'inc/c.php';\n"
            "require_once __DIR__ . '/' . $dynamic;\n"
        ),
        "inc/a.php": (
            "<?php include get_template_directory() . '/parts/header.php';\n"
            "trait SharedTrait { function run($x) { return $x; } }\n"
        ),
        "inc/b.php": "<?php enum Mode: string { case Fast = 'fast'; function go($y) {} }",
        "inc/c.php": "<?php function helper_c($z) { return $z; }",
        "parts/header.php": "<?php function render_header($title) { echo $title; }",
    }
    paths = []
    for rel, content in files.items():
        target = tmp_path / rel
        target.write_text(content, encoding="utf-8")
        paths.append(target)
    view = build_index(tmp_path, paths, "php")
    assert view.includes["plugin.php"] == ["inc/a.php", "inc/b.php", "inc/c.php"]
    assert view.includes["inc/a.php"] == ["../parts/header.php"]
    assert len(view.diagnostics) == 1
    assert "Dynamic include is unresolved" in view.diagnostics[0].reason
    assert view.resolve("SharedTrait.run")[0].class_name == "SharedTrait"
    assert view.resolve("Mode.go")[0].class_name == "Mode"
