"""PHP namespace, include, field, and callable indexing semantics."""

from __future__ import annotations

from pathlib import PurePosixPath

from tree_sitter import Node

from module_static.core.contracts import Diagnostic
from module_static.languages.index import (
    FunctionDef,
    ProjectIndex,
    SourceFile,
    _enclosing_class,
    add_function,
    descendants,
    node_text,
)


def _namespace(node: Node, source_file: SourceFile) -> str | None:
    """Find a braced or preceding unbraced namespace."""
    parent = node.parent
    while parent is not None:
        if parent.type == "namespace_definition":
            name = parent.child_by_field_name("name")
            return node_text(name, source_file.source) if name else None
        parent = parent.parent
    preceding = [name for offset, name in source_file.namespaces if offset < node.start_byte]
    return preceding[-1] if preceding else None


def _unwrap_argument(node: Node) -> Node:
    """Return the underlying expression inside a call argument wrapper."""
    if node.type == "argument" and len(node.named_children) == 1:
        return node.named_children[0]
    return node


def _resolve_include_expr(node: Node, source_file: SourceFile) -> str | None:
    """Reduce a static PHP or WordPress path expression to a relative POSIX fragment."""
    source = source_file.source
    if node.type == "parenthesized_expression" and len(node.named_children) == 1:
        return _resolve_include_expr(node.named_children[0], source_file)
    if node.type == "string":
        return node_text(node, source).strip("'\"")
    if node.type == "encapsed_string":
        if all(child.type == "string_content" for child in node.named_children):
            return node_text(node, source).strip('"')
        return None
    if node.type == "name":
        token = node_text(node, source)
        if token == "__DIR__":
            return "./"
        if token == "DIRECTORY_SEPARATOR":
            return "/"
        return None
    if node.type == "function_call_expression":
        fn_node = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        fn_name = node_text(fn_node, source) if fn_node else ""
        raw_args = args_node.named_children if args_node else ()
        args = [_unwrap_argument(child) for child in raw_args]
        if fn_name in {"dirname", "plugin_dir_path"} and len(args) == 1:
            arg = args[0]
            if arg.type == "name" and node_text(arg, source) == "__FILE__":
                return "./"
            if fn_name == "dirname":
                inner = _resolve_include_expr(arg, source_file)
                if inner is None:
                    return None
                trimmed = inner.rstrip("/")
                if trimmed in {"", "."}:
                    return "../"
                if all(part == ".." for part in trimmed.split("/")):
                    return f"{trimmed}/../"
                parent = str(PurePosixPath(trimmed).parent)
                return "./" if parent == "." else f"{parent}/"
        if fn_name in {"get_template_directory", "get_stylesheet_directory"} and not args:
            origin_parent = PurePosixPath(source_file.relative_path).parent
            depth = 0 if str(origin_parent) == "." else len(origin_parent.parts)
            return "../" * depth if depth else "./"
        if fn_name == "trailingslashit" and len(args) == 1:
            inner = _resolve_include_expr(args[0], source_file)
            return f"{inner.rstrip('/')}/" if inner is not None else None
        return None
    if node.type == "binary_expression":
        is_concat = any(
            not child.is_named and node_text(child, source) == "." for child in node.children
        )
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if not is_concat or left is None or right is None:
            return None
        left_val = _resolve_include_expr(left, source_file)
        right_val = _resolve_include_expr(right, source_file)
        if left_val is None or right_val is None:
            return None
        if left_val.endswith("/") and right_val.startswith("/"):
            return left_val + right_val.lstrip("/")
        return left_val + right_val
    return None


def _static_include_target(include_node: Node, source_file: SourceFile) -> str | None:
    """Extract a normalized static include target relative to the current file."""
    candidates = [child for child in include_node.named_children if child.type != "comment"]
    if len(candidates) != 1:
        return None
    resolved = _resolve_include_expr(candidates[0], source_file)
    if resolved is None:
        return None
    normalized = resolved.replace("\\", "/")
    while "//" in normalized and not normalized.startswith("//"):
        normalized = normalized.replace("//", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized or None


def index_file(view: ProjectIndex, source_file: SourceFile) -> None:
    """Populate PHP symbols, namespaces, and literal include targets."""
    source = source_file.source
    relative = source_file.relative_path
    for declaration in source_file.tree.root_node.named_children:
        if declaration.type == "namespace_definition":
            name = declaration.child_by_field_name("name")
            if name:
                source_file.namespaces.append((declaration.start_byte, node_text(name, source)))
    includes = []
    for node in descendants(source_file.tree.root_node):
        if node.type in {
            "class_declaration",
            "record_declaration",
            "interface_declaration",
            "trait_declaration",
            "enum_declaration",
        }:
            name_node = node.child_by_field_name("name")
            if name_node:
                name = node_text(name_node, source)
                namespace = _namespace(node, source_file)
                symbol = f"{namespace}\\{name}" if namespace else name
                view.classes.add(symbol)
                body = node.child_by_field_name("body")
                if body:
                    for declaration in body.named_children:
                        if declaration.type != "property_declaration":
                            continue
                        for item in descendants(declaration):
                            if item.type == "variable_name":
                                view.fields.setdefault(symbol, []).append(node_text(item, source))
        if node.type in {"function_definition", "method_declaration"}:
            name_node = node.child_by_field_name("name")
            body = node.child_by_field_name("body")
            if name_node and body:
                name = node_text(name_node, source)
                owner = _enclosing_class(node, source)
                local_symbol = f"{owner}.{name}" if owner else name
                namespace = _namespace(node, source_file)
                symbol = f"{namespace}\\{local_symbol}" if namespace else local_symbol
                parameters = node.child_by_field_name("parameters")
                names = []
                required_count = 0
                if parameters:
                    for child in parameters.named_children:
                        variable = next(
                            (item for item in descendants(child) if item.type == "variable_name"),
                            None,
                        )
                        if variable:
                            names.append(node_text(variable, source))
                            has_default = child.child_by_field_name("default_value") is not None
                            is_variadic = child.type == "variadic_parameter"
                            if not has_default and not is_variadic:
                                required_count += 1
                add_function(
                    view,
                    FunctionDef(
                        name,
                        symbol,
                        names,
                        body,
                        source_file,
                        owner,
                        min_arity=required_count,
                    ),
                    local_symbol,
                )
        if node.type in {
            "include_expression",
            "require_expression",
            "include_once_expression",
            "require_once_expression",
        }:
            target = _static_include_target(node, source_file)
            if target is not None:
                includes.append(target)
            else:
                view.diagnostics.append(
                    Diagnostic(
                        "index", "Dynamic include is unresolved", "warning", view.language, relative
                    )
                )
    view.includes[relative] = includes


def finalize_index(view: ProjectIndex) -> None:
    """Report literal include targets that are absent from the scanned project."""
    indexed = {item.relative_path for item in view.files}
    for origin, targets in view.includes.items():
        for target in targets:
            parts = (PurePosixPath(origin).parent / target).parts
            normalized: list[str] = []
            escaped = False
            for part in parts:
                if part == "..":
                    if normalized:
                        normalized.pop()
                    else:
                        escaped = True
                elif part != ".":
                    normalized.append(part)
            if escaped or "/".join(normalized) not in indexed:
                view.diagnostics.append(
                    Diagnostic(
                        "index",
                        "Static include target unresolved",
                        "warning",
                        view.language,
                        origin,
                    )
                )
