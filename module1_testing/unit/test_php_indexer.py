"""PHP Tree-sitter parsing and project index tests."""

from module_static.languages.index import descendants, node_text
from module_static.languages.php.plugin import PhpPlugin


def _index(php_project, source: str):
    """Index a single controlled PHP file through the public plugin."""
    root, path = php_project(source)
    return PhpPlugin().build_index(root, [path])


def test_valid_php_has_no_parse_diagnostic(php_project) -> None:
    """A valid assignment must parse without syntax diagnostics."""
    assert not [d for d in _index(php_project, "<?php $x = 1;").diagnostics if d.stage == "parse"]


def test_assignment_node_is_present(php_project) -> None:
    """Tree-sitter must expose an assignment for downstream taint analysis."""
    view = _index(php_project, "<?php $x = 1;")
    assert "assignment_expression" in {n.type for n in descendants(view.files[0].tree.root_node)}


def test_function_is_indexed_by_name(php_project) -> None:
    """A declared function must resolve by its PHP symbol."""
    view = _index(php_project, "<?php function demo($x) { return $x; }")
    assert len(view.resolve("demo", 1)) == 1


def test_function_parameters_are_indexed(php_project) -> None:
    """The index must preserve parameter variable names for call binding."""
    view = _index(php_project, "<?php function demo($x, $y) { return $x; }")
    assert view.resolve("demo")[0].parameters == ["$x", "$y"]


def test_function_retains_project_relative_file(php_project) -> None:
    """A resolved function must point back to its project-relative source file."""
    view = _index(php_project, "<?php function demo() {}")
    assert view.resolve("demo")[0].file.relative_path == "sample.php"


def test_class_is_indexed(php_project) -> None:
    """A PHP class declaration must appear in project class metadata."""
    assert "Demo" in _index(php_project, "<?php class Demo {}").classes


def test_method_symbol_includes_class(php_project) -> None:
    """Method symbols must retain their owning class for call resolution."""
    view = _index(php_project, "<?php class Demo { function run($x) { return $x; } }")
    assert view.resolve("Demo.run", 1)[0].class_name == "Demo"


def test_function_call_node_is_extractable(php_project) -> None:
    """A direct call must be visible in the parsed AST."""
    view = _index(php_project, "<?php demo('x');")
    assert "function_call_expression" in {n.type for n in descendants(view.files[0].tree.root_node)}


def test_namespace_qualifies_function(php_project) -> None:
    """An unbraced namespace must qualify function symbols."""
    view = _index(php_project, "<?php namespace Acme; function demo() {}")
    assert view.resolve("Acme\\demo")


def test_literal_include_is_recorded(php_project) -> None:
    """A literal include must be recorded for cross-file reachability."""
    view = _index(php_project, "<?php include 'other.php';")
    assert "other.php" in view.includes["sample.php"]


def test_missing_include_reports_diagnostic(php_project) -> None:
    """An absent literal include must be visible as an index limitation."""
    view = _index(php_project, "<?php include 'missing.php';")
    assert any("unresolved" in d.reason.lower() for d in view.diagnostics)


def test_ast_text_uses_source_bytes(php_project) -> None:
    """Node text extraction must preserve the original PHP token spelling."""
    view = _index(php_project, "<?php $value = 1;")
    node = next(n for n in descendants(view.files[0].tree.root_node) if n.type == "variable_name")
    assert node_text(node, view.files[0].source) == "$value"


def test_syntax_error_reports_parse_diagnostic(php_project) -> None:
    """An unterminated expression must produce a parse diagnostic."""
    view = _index(php_project, "<?php function demo( {")
    assert any(d.stage == "parse" for d in view.diagnostics)
