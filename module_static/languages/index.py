"""Tree-sitter project indexing with language-specific symbol metadata."""

from __future__ import annotations

import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tree_sitter import Node, Parser, Tree

from module_static.core.contracts import Diagnostic


def node_text(node: Node, source: bytes) -> str:
    """Return source text corresponding to an AST node."""
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def descendants(node: Node) -> Iterator[Node]:
    """Walk named AST descendants in source order."""
    yield node
    for child in node.named_children:
        yield from descendants(child)


@dataclass
class SourceFile:
    """A parsed source file and its project-relative location."""

    path: Path
    relative_path: str
    source: bytes
    tree: Tree
    package: str | None = None
    imports: dict[str, str] = field(default_factory=dict)
    namespaces: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class FunctionDef:
    """A function with enough AST context for interprocedural analysis."""

    name: str
    symbol: str
    parameters: list[str]
    body: Node
    file: SourceFile
    class_name: str | None = None
    min_arity: int | None = None


@dataclass
class ProjectIndex:
    """Language-owned project view for static and ML backends."""

    language: str
    files: list[SourceFile] = field(default_factory=list)
    functions: dict[str, list[FunctionDef]] = field(default_factory=dict)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    includes: dict[str, list[str]] = field(default_factory=dict)
    classes: set[str] = field(default_factory=set)
    fields: dict[str, list[str]] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def resolve(self, name: str, arity: int | None = None) -> list[FunctionDef]:
        """Resolve an exact name and optionally reject overloads of incompatible arity."""
        definitions = self.functions.get(name, [])
        if arity is None:
            return definitions
        return [
            item
            for item in definitions
            if (item.min_arity if item.min_arity is not None else len(item.parameters))
            <= arity
            <= len(item.parameters)
        ]


def _parser(language: str) -> Parser:
    """Instantiate the selected Tree-sitter parser."""
    from module_static.registry import LanguageRegistry

    return LanguageRegistry.discover().get(language).create_parser()


def _enclosing_class(node: Node, source: bytes) -> str | None:
    """Find the enclosing class, interface, record, trait, or enum name for a method."""
    parent = node.parent
    while parent is not None:
        if parent.type in {
            "class_declaration",
            "interface_declaration",
            "record_declaration",
            "trait_declaration",
            "enum_declaration",
        }:
            name = parent.child_by_field_name("name")
            return node_text(name, source) if name else None
        parent = parent.parent
    return None


def add_function(view: ProjectIndex, function: FunctionDef, local_symbol: str) -> None:
    """Index a symbol under its fully qualified and compatible short names."""
    view.functions.setdefault(function.symbol, []).append(function)
    if function.symbol != local_symbol:
        view.functions.setdefault(local_symbol, []).append(function)
    if function.symbol != function.name:
        view.functions.setdefault(function.name, []).append(function)


def build_index(
    root: Path,
    files: list[Path],
    language: str,
    *,
    plugin: Any = None,
    deadline: float | None = None,
) -> ProjectIndex:
    """Parse every selected file and build a project-wide symbol table."""
    from module_static.registry import LanguageRegistry

    plugin = plugin or LanguageRegistry.discover().get(language)
    view = ProjectIndex(language=language)
    parser = plugin.create_parser()
    for path in sorted(files):
        if deadline is not None and time.monotonic() > deadline:
            view.diagnostics.append(
                Diagnostic(
                    "index",
                    "Project scan timeout",
                    "warning",
                    language,
                    impact="Files omitted",
                )
            )
            break
        relative = path.relative_to(root).as_posix()
        try:
            source = path.read_bytes()
            source.decode("utf-8")
        except (OSError, UnicodeDecodeError) as error:
            view.diagnostics.append(
                Diagnostic(
                    "parse",
                    f"Unreadable UTF-8 source ({type(error).__name__})",
                    "warning",
                    language,
                    relative,
                )
            )
            continue
        tree = parser.parse(source)
        if tree.root_node.has_error:
            view.diagnostics.append(
                Diagnostic(
                    "parse", "Tree-sitter reported syntax errors", "warning", language, relative
                )
            )
        source_file = SourceFile(path, relative, source, tree)
        view.files.append(source_file)
        plugin.index_file(view, source_file)
    plugin.finalize_index(view)
    return view
