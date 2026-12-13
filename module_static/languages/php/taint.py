"""PHP source, sink, sanitizer, WordPress API, and include-aware call strategy."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from pathlib import PurePosixPath
from typing import Any

from tree_sitter import Node

from module_static.languages.index import FunctionDef, ProjectIndex, SourceFile, node_text
from module_static.languages.taint import Value, combine

Location = Callable[[Node, SourceFile, str], dict[str, Any]]
INPUT_SUPERGLOBALS = {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES"}
SERVER_SOURCE_KEYS = {"REQUEST_URI", "QUERY_STRING"}
MEMBER_CALL_TYPES = {"member_call_expression", "nullsafe_member_call_expression"}
REST_SOURCE_METHODS = {"get_param", "get_params", "get_json_params"}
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
}
NON_PROPAGATING_CALLS = {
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


class PhpTaintSemantics:
    """Interpret the PHP and WordPress constructs supported by the bounded taint engine."""

    def __init__(self, view: ProjectIndex) -> None:
        """Bind project symbols and literal include links."""
        self.view = view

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

    def entry_context(self, sources: list[dict[str, Any]]) -> dict[str, Any] | None:
        """Extract HTTP entry metadata from direct PHP superglobal accesses."""
        matched: set[tuple[str, str]] = set()
        for item in sources:
            expression = str(item.get("expression") or "").strip()
            hit = _SUPERGLOBAL_PARAM_RE.match(expression)
            if hit:
                matched.add((_HTTP_METHODS[hit.group(1)], hit.group(3)))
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
        return [
            item
            for item in definitions
            if item.file.relative_path in included and item.class_name is None
        ]
