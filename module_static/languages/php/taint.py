"""PHP source, sink, sanitizer, WordPress API, and include-aware call strategy."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from tree_sitter import Node

from module_static.languages.index import (
    FunctionDef,
    ProjectIndex,
    SourceFile,
    descendants,
    node_text,
)
from module_static.languages.taint import Value, combine

Location = Callable[[Node, SourceFile, str], dict[str, Any]]
INPUT_SUPERGLOBALS = {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES"}
SERVER_SOURCE_KEYS = {"REQUEST_URI", "QUERY_STRING"}
MEMBER_CALL_TYPES = {"member_call_expression", "nullsafe_member_call_expression"}
REST_SOURCE_METHODS = {
    "get_param",
    "get_params",
    "get_query_params",
    "get_body_params",
    "get_json_params",
}
MEMBER_SQL_SINKS = {"query", "exec", "get_results", "get_row", "get_var", "get_col"}
SANITIZERS: dict[str, str] = {
    "htmlspecialchars": "CWE-79",
    "htmlentities": "CWE-79",
    "esc_html": "CWE-79",
    "esc_attr": "CWE-79",
    "esc_url": "CWE-79",
    "esc_js": "CWE-79",
    "esc_textarea": "CWE-79",
    "wp_kses": "CWE-79",
    "wp_kses_post": "CWE-79",
    "intval": "CWE-89",
    "absint": "CWE-89",
    "esc_sql": "CWE-89",
    "escapeshellarg": "CWE-78",
    "escapeshellcmd": "CWE-78",
    "basename": "CWE-22",
}
PASSTHROUGH_FUNCTIONS = {
    "trim",
    "ltrim",
    "rtrim",
    "strtolower",
    "strtoupper",
    "sprintf",
    "str_replace",
    "urldecode",
    "rawurldecode",
    "wp_unslash",
    "stripslashes",
    "stripslashes_deep",
    "sanitize_text_field",
    "realpath",
    "wp_parse_args",
    "shortcode_atts",
}
NON_PROPAGATING_CALLS = {
    "isset",
    "empty",
    "mysqli_stmt_bind_param",
    "strpos",
    "stripos",
    "strlen",
    "str_starts_with",
    "str_contains",
    "str_ends_with",
    "preg_match",
    "in_array",
    "is_string",
    "is_int",
    "is_numeric",
    "is_array",
    "file_exists",
    "is_file",
    "is_dir",
}
_SUPERGLOBAL_PARAM_RE = re.compile(r"^\$_(GET|POST|REQUEST)\s*\[\s*(['\"])([^'\"]+)\2\s*\]$")
_HTTP_METHODS = {"GET": "GET", "POST": "POST", "REQUEST": "ANY"}
_WPDB_PLACEHOLDER_RE = re.compile(r"(?<!%)%(?:\d+\$)?[sdfi]")
_REST_PARAM_RE = re.compile(r"->\s*get_param\s*\(\s*(['\"])([^'\"]+)\1\s*\)$")
_PARAM_HINT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_REST_SERVER_METHODS = {
    "READABLE": "GET",
    "CREATABLE": "POST",
    "EDITABLE": "ANY",
    "DELETABLE": "DELETE",
    "ALLMETHODS": "ANY",
}


@dataclass(frozen=True)
class RestEndpoint:
    """Line range of a `register_rest_route` callback and its HTTP metadata."""

    file_path: str
    start_line: int
    end_line: int
    route: str
    method: str


def _literal(node: Node, source: bytes) -> str | None:
    """Return the value of a PHP string literal without interpolation."""
    if node.type == "argument" and node.named_children:
        node = node.named_children[-1]
    if node.type not in {"string", "encapsed_string"}:
        return None
    if any(child.type not in {"string_content", "string_value"} for child in node.named_children):
        return None
    text = node_text(node, source)
    return text[1:-1] if len(text) >= 2 else None


def _array_items(node: Node) -> list[tuple[Node | None, Node]]:
    """Return `(key, value)` pairs from a PHP array literal."""
    if node.type == "argument" and node.named_children:
        node = node.named_children[-1]
    if node.type != "array_creation_expression":
        return []
    items: list[tuple[Node | None, Node]] = []
    for element in node.named_children:
        if element.type != "array_element_initializer" or not element.named_children:
            continue
        children = element.named_children
        items.append((children[0], children[-1]) if len(children) >= 2 else (None, children[0]))
    return items


def _rest_method(node: Node | None, source: bytes) -> str:
    """Normalize a `methods` route argument into GET, POST, another verb, or ANY."""
    if node is None:
        return "GET"
    if node.type == "class_constant_access_expression":
        constant = node_text(node, source).rsplit("::", 1)[-1].strip()
        return _REST_SERVER_METHODS.get(constant, "ANY")
    literal = _literal(node, source)
    if literal is not None:
        verbs = [item for item in re.split(r"[\s,|]+", literal) if item]
        return verbs[0].upper() if len(verbs) == 1 else "ANY"
    values = [_rest_method(value, source) for _, value in _array_items(node)]
    if len(values) == 1:
        return values[0]
    return "ANY"


def _rest_route(namespace: str, route: str) -> str:
    """Join a REST namespace and route below `/wp-json/` collapsing duplicate slashes."""
    return re.sub(r"/{2,}", "/", f"/wp-json/{namespace.strip('/')}/{route.lstrip('/')}")


class PhpTaintSemantics:
    """Interpret the PHP and WordPress constructs supported by the bounded taint engine."""

    def __init__(self, view: ProjectIndex) -> None:
        """Bind project symbols and literal include links."""
        self.view = view
        self._rest_endpoints: list[RestEndpoint] | None = None

    def top_level_nodes(self, source_file: SourceFile) -> Iterable[Node]:
        """Include executable PHP statements outside declared callables and types."""
        return (
            node
            for node in source_file.tree.root_node.named_children
            if node.type
            not in {
                "function_definition",
                "class_declaration",
                "interface_declaration",
                "trait_declaration",
                "enum_declaration",
                "php_tag",
            }
        )

    def source_expression(
        self, node: Node, source_file: SourceFile, location: Location
    ) -> Value | None:
        """Recognize PHP input superglobals and untrusted `$_SERVER` entries."""
        source = source_file.source
        if node.type == "subscript_expression" and node.named_children:
            base = node.named_children[0]
            base_name = node_text(base, source)
            if base_name in INPUT_SUPERGLOBALS:
                evidence = location(node, source_file, "source")
                return Value([evidence], [evidence])
            if base_name == "$_SERVER" and len(node.named_children) >= 2:
                index_node = node.named_children[1]
                if index_node.type in {"string", "encapsed_string"}:
                    key = node_text(index_node, source).strip("'\"")
                    if key.startswith("HTTP_") or key in SERVER_SOURCE_KEYS:
                        evidence = location(node, source_file, "source")
                        return Value([evidence], [evidence])
        if node.type == "variable_name" and node_text(node, source) in INPUT_SUPERGLOBALS:
            evidence = location(node, source_file, "source")
            return Value([evidence], [evidence])
        return None

    def source_call(
        self,
        name: str,
        receiver: str | None,
        node: Node,
        source_file: SourceFile,
        location: Location,
    ) -> Value | None:
        """Recognize WordPress `WP_REST_Request` parameter accessors as tainted sources."""
        if node.type in MEMBER_CALL_TYPES and name in REST_SOURCE_METHODS and receiver:
            evidence = location(node, source_file, "source")
            return Value([evidence], [evidence])
        return None

    def evaluate_call(
        self,
        name: str,
        receiver: str | None,
        arguments: list[Value],
        node_type: str,
        arg_texts: list[str] | None = None,
    ) -> Value | None:
        """Model `$wpdb->prepare` argument positions and non-propagating PHP predicates."""
        if (
            node_type in MEMBER_CALL_TYPES
            and name == "prepare"
            and receiver
            and "wpdb" in receiver.lower()
        ):
            if not arguments:
                return Value()
            value = combine(arguments)
            query_arg = arguments[0]
            if query_arg.sources and "CWE-89" not in query_arg.sanitized:
                value.sanitized.discard("CWE-89")
                return value
            if value.sources:
                query_text = arg_texts[0].strip() if arg_texts else ""
                has_placeholders = bool(_WPDB_PLACEHOLDER_RE.search(query_text))
                if len(arguments) >= 2 and has_placeholders:
                    value.sanitized.add("CWE-89")
                else:
                    value.sanitized.discard("CWE-89")
            return value
        if not receiver and name in NON_PROPAGATING_CALLS:
            return Value()
        if not receiver and name.lower() == "date" and arguments and not arguments[0].sources:
            return Value()
        return None

    def sanitizer(self, name: str) -> str | None:
        """Recognize context-specific PHP and WordPress escaping/sanitization APIs."""
        return SANITIZERS.get(name)

    def is_passthrough(self, name: str) -> bool:
        """Report whether a PHP or WordPress helper transforms text while retaining taint."""
        return name in PASSTHROUGH_FUNCTIONS

    def sink_cwe(self, name: str, receiver: str | None, node_type: str) -> str | None:
        """Map selected PHP and WordPress sink APIs to CWE families."""
        if name in {"system", "exec", "shell_exec", "passthru"} and not receiver:
            return "CWE-78"
        if name in {"mysqli_query", "mysql_query", "pg_query"} and not receiver:
            return "CWE-89"
        if node_type in MEMBER_CALL_TYPES and name in MEMBER_SQL_SINKS:
            return "CWE-89"
        if (
            node_type == "scoped_call_expression"
            and name in {"query", "exec"}
            and receiver
            and receiver.lstrip("\\").upper() == "PDO"
        ):
            return "CWE-89"
        if name in {"file_get_contents", "fopen", "readfile"} and not receiver:
            return "CWE-22"
        return None

    def entry_context(
        self, sources: list[dict[str, Any]], parameter_hints: Iterable[str] = ()
    ) -> dict[str, Any] | None:
        """Extract HTTP entry metadata from REST callbacks and direct superglobal accesses."""
        rest_matched: set[tuple[str, str, str | None]] = set()
        matched: set[tuple[str, str]] = set()
        for item in sources:
            expression = str(item.get("expression") or "").strip()
            endpoint = self._rest_endpoint(item)
            hit = _SUPERGLOBAL_PARAM_RE.match(expression)
            if hit:
                method = _HTTP_METHODS[hit.group(1)]
                if endpoint is not None:
                    if method == "ANY":
                        method = endpoint.method
                    rest_matched.add((endpoint.route, method, hit.group(3)))
                else:
                    matched.add((method, hit.group(3)))
                continue
            if endpoint is None:
                continue
            rest_hit = _REST_PARAM_RE.search(expression)
            rest_matched.add(
                (endpoint.route, endpoint.method, rest_hit.group(2) if rest_hit else None)
            )
        if rest_matched:
            named = {entry for entry in rest_matched if entry[2] is not None}
            candidates = named or rest_matched
            if len(candidates) != 1:
                return None
            route, method, parameter = next(iter(candidates))
            if parameter is not None:
                return {
                    "entry_type": "http",
                    "method": method,
                    "route": route,
                    "parameter": parameter,
                    "basis": "register_rest_route callback",
                }
            hints: list[str] = []
            for hint in parameter_hints:
                if (
                    isinstance(hint, str)
                    and _PARAM_HINT_RE.fullmatch(hint)
                    and hint not in hints
                ):
                    hints.append(hint)
            return {
                "entry_type": "http",
                "method": method,
                "route": route,
                "parameter": None,
                "parameter_mode": "dynamic",
                "parameter_candidates": hints,
                "basis": "register_rest_route callback",
            }
        if len(matched) != 1:
            return None
        method, parameter = next(iter(matched))
        return {
            "entry_type": "http",
            "method": method,
            "route": None,
            "parameter": parameter,
            "basis": "direct superglobal usage",
        }

    def _rest_endpoint(self, source: dict[str, Any]) -> RestEndpoint | None:
        """Return the innermost registered REST callback enclosing a source location."""
        file_path = source.get("file_path")
        line = source.get("line")
        if not isinstance(line, int):
            return None
        hits = [
            endpoint
            for endpoint in self._endpoints()
            if endpoint.file_path == file_path and endpoint.start_line <= line <= endpoint.end_line
        ]
        return min(hits, key=lambda item: item.end_line - item.start_line) if hits else None

    def _endpoints(self) -> list[RestEndpoint]:
        """Index `register_rest_route` callbacks across the project once."""
        if self._rest_endpoints is None:
            self._rest_endpoints = [
                endpoint
                for source_file in self.view.files
                for node in descendants(source_file.tree.root_node)
                if node.type == "function_call_expression"
                for endpoint in self._register_route(node, source_file)
            ]
        return self._rest_endpoints

    def _register_route(self, node: Node, source_file: SourceFile) -> list[RestEndpoint]:
        """Record endpoints declared by one literal `register_rest_route` call."""
        source = source_file.source
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if function is None or arguments is None:
            return []
        if node_text(function, source).lstrip("\\").lower() != "register_rest_route":
            return []
        args = [child for child in arguments.named_children if child.type == "argument"]
        if len(args) < 3:
            return []
        namespace, route = _literal(args[0], source), _literal(args[1], source)
        if namespace is None or route is None:
            return []
        endpoints: list[RestEndpoint] = []
        full_route = _rest_route(namespace, route)
        options = _array_items(args[2])
        groups = [options]
        if options and all(key is None for key, _ in options):
            groups = [_array_items(value) for _, value in options]
        for group in groups:
            keyed = {_literal(key, source): value for key, value in group if key is not None}
            callback = keyed.get("callback")
            if callback is None:
                continue
            method = _rest_method(keyed.get("methods"), source)
            for start, end, path in self._callback_ranges(callback, source_file):
                endpoints.append(RestEndpoint(path, start, end, full_route, method))
        return endpoints

    def _callback_ranges(
        self, callback: Node, source_file: SourceFile
    ) -> list[tuple[int, int, str]]:
        """Resolve a REST callback expression into source line ranges."""
        source = source_file.source
        if callback.type in {
            "anonymous_function",
            "anonymous_function_creation_expression",
            "arrow_function",
        }:
            return [
                (
                    callback.start_point.row + 1,
                    callback.end_point.row + 1,
                    source_file.relative_path,
                )
            ]
        name = _literal(callback, source)
        class_hint: str | None = None
        if name is None:
            items = _array_items(callback)
            if len(items) != 2:
                return []
            name = _literal(items[1][1], source)
            owner = items[0][1]
            class_hint = _literal(owner, source)
            if class_hint is None and owner.type == "class_constant_access_expression":
                class_hint = node_text(owner, source).split("::", 1)[0]
            if name is None:
                return []
        if "::" in name:
            class_hint, name = name.split("::", 1)
        short_class = class_hint.lstrip("\\").rsplit("\\", 1)[-1] if class_hint else None
        definitions = [
            definition
            for group in self.view.functions.values()
            for definition in group
            if definition.name.lower() == name.lstrip("\\").rsplit("\\", 1)[-1].lower()
            and (
                short_class is None
                or definition.class_name is None
                or definition.class_name.rsplit("\\", 1)[-1] == short_class
            )
        ]
        local = [
            item for item in definitions if item.file.relative_path == source_file.relative_path
        ]
        return [
            (
                item.body.start_point.row + 1,
                item.body.end_point.row + 1,
                item.file.relative_path,
            )
            for item in (local or definitions)
        ]

    def _included_files(self, origin: str) -> set[str]:
        """Resolve transitive literal includes relative to each origin file."""
        reached = {origin}
        pending = [origin]
        while pending:
            current = pending.pop()
            for target in self.view.includes.get(current, []):
                joined = PurePosixPath(current).parent / target
                parts: list[str] = []
                for part in joined.parts:
                    if part == "..":
                        if parts:
                            parts.pop()
                    elif part != ".":
                        parts.append(part)
                resolved = "/".join(parts)
                if resolved not in reached:
                    reached.add(resolved)
                    pending.append(resolved)
        return reached

    def resolve_call(
        self,
        name: str,
        receiver: str | None,
        source_file: SourceFile,
        caller_symbol: str,
        arity: int,
        call_type: str,
    ) -> list[FunctionDef]:
        """Resolve PHP calls only within literal include reachability."""
        included = self._included_files(source_file.relative_path)
        if call_type in MEMBER_CALL_TYPES:
            if receiver == "$this" and "." in caller_symbol:
                owner = caller_symbol.rsplit(".", 1)[0]
                definitions = self.view.resolve(f"{owner}.{name}", arity)
            else:
                definitions = []
            return [item for item in definitions if item.file.relative_path in included]
        if call_type == "scoped_call_expression":
            namespace = caller_symbol.rsplit("\\", 1)[0] if "\\" in caller_symbol else ""
            qualified = f"{namespace}\\{receiver}.{name}" if namespace else f"{receiver}.{name}"
            definitions = self.view.resolve(qualified, arity) or self.view.resolve(
                f"{receiver}.{name}", arity
            )
            return [item for item in definitions if item.file.relative_path in included]
        if "\\" in caller_symbol and "\\" not in name:
            namespace = caller_symbol.rsplit("\\", 1)[0]
            definitions = self.view.resolve(f"{namespace}\\{name}", arity)
        else:
            definitions = []
        if not definitions:
            definitions = [
                item
                for item in self.view.resolve(name, arity)
                if "\\" in name or item.symbol == name
            ]
        if not definitions and "\\" not in name:
            lowered = name.lower()
            definitions = [
                item
                for key, group in self.view.functions.items()
                if key.lower() == lowered
                for item in group
                if item.symbol.lower() == lowered
                and (
                    (item.min_arity if item.min_arity is not None else len(item.parameters))
                    <= arity
                    <= len(item.parameters)
                )
            ]
        return [
            item
            for item in definitions
            if item.file.relative_path in included and item.class_name is None
        ]
