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
from module_static.languages.php.specs_loader import PhpRuleSpec, load_php_specs
from module_static.languages.taint import Value, combine

_DEFAULT_SPEC: PhpRuleSpec = load_php_specs()
Location = Callable[[Node, SourceFile, str], dict[str, Any]]
INPUT_SUPERGLOBALS = _DEFAULT_SPEC.input_superglobals
SERVER_SOURCE_KEYS = _DEFAULT_SPEC.server_source_keys
MEMBER_CALL_TYPES = {"member_call_expression", "nullsafe_member_call_expression"}
REST_SOURCE_METHODS = _DEFAULT_SPEC.rest_source_methods
MEMBER_SQL_SINKS = frozenset(
    name for name, cwe in _DEFAULT_SPEC.member_sinks.items() if cwe == "CWE-89"
)
SANITIZERS: dict[str, str] = _DEFAULT_SPEC.sanitizers
PASSTHROUGH_FUNCTIONS = _DEFAULT_SPEC.passthrough_functions
NON_PROPAGATING_CALLS = _DEFAULT_SPEC.non_propagating_calls
_SUPERGLOBAL_PARAM_RE = re.compile(r"^\$_(GET|POST|REQUEST)\s*\[\s*(['\"])([^'\"]+)\2\s*\]$")
_HTTP_METHODS = {"GET": "GET", "POST": "POST", "REQUEST": "ANY"}
_WPDB_PLACEHOLDER_RE = re.compile(r"(?<!%)%(?:\d+\$)?[sdfi]")
_REST_PARAM_RE = re.compile(r"->\s*get_param\s*\(\s*(['\"])([^'\"]+)\1\s*\)$")
_WRAPPER_PARAM_RE = re.compile(
    r"(?:->|::)\s*(?:getVar|get|getString|getCmd|getWord|getArray|getRaw|getUserStateFromRequest)"
    r"\s*\(\s*(['\"])([^'\"]+)\1"
)
_PARAM_HINT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\[\]]{0,63}$")
_INPUT_RECEIVER_HINTS = ("input", "req", "request")
_INPUT_GETTER_METHODS = {
    "get",
    "getvar",
    "getstring",
    "getcmd",
    "getword",
    "getarray",
    "getraw",
    "getuserstatefromrequest",
}
_DB_RECEIVER_HINTS = ("db", "dbo", "wpdb", "pdo", "conn", "database")
_SQL_QUERY_BUILDER_SINKS = {"setquery", "where", "andwhere", "orwhere", "order"}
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


@dataclass(frozen=True)
class AjaxEndpoint:
    """Line range of a `wp_ajax_*` or `wp_ajax_nopriv_*` callback and its HTTP metadata."""

    file_path: str
    start_line: int
    end_line: int
    action: str | None
    method: str
    auth_required: bool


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

    def __init__(self, view: ProjectIndex, spec: PhpRuleSpec | None = None) -> None:
        """Bind project symbols, declarative specs, literal include links, and inferred wrappers."""
        self.view = view
        self.spec = spec or load_php_specs()
        self._rest_endpoints: list[RestEndpoint] | None = None
        self._ajax_endpoints_cache: list[AjaxEndpoint] | None = None
        self._wp_hook_seeds_cache: dict[tuple[str, int], list[int]] | None = None
        self._wp_html_return_entrypoints_cache: set[tuple[str, int]] | None = None
        self._source_wrappers: set[tuple[str | None, str]] = set()
        self._sql_sink_wrappers: set[tuple[str | None, str]] = set()
        self._init_wrapper_summaries()

    def seed_entry_arguments(self, function: FunctionDef, location: Location) -> list[Value]:
        """Seed tainted parameters for WordPress shortcode, content/comment filter, and block callbacks."""
        seeds = self._wp_hook_seeds()
        key = (function.file.relative_path, function.body.start_point.row + 1)
        tainted_indices = seeds.get(key)
        if not tainted_indices or not function.parameters:
            return []
        evidence = location(function.body, function.file, "source")
        result: list[Value] = []
        for idx, _param in enumerate(function.parameters):
            if idx in tainted_indices:
                result.append(Value([evidence], [evidence]))
            else:
                result.append(Value())
        return result

    def is_html_return_entrypoint(self, function: FunctionDef) -> bool:
        """Report whether a WordPress shortcode or block render callback returns rendered HTML."""
        self._wp_hook_seeds()
        key = (function.file.relative_path, function.body.start_point.row + 1)
        return key in (self._wp_html_return_entrypoints_cache or set())

    def _wp_hook_seeds(self) -> dict[tuple[str, int], list[int]]:
        """Index WordPress filter, shortcode, and block render callbacks to their tainted param indices."""
        if self._wp_hook_seeds_cache is not None:
            return self._wp_hook_seeds_cache
        mapping: dict[tuple[str, int], set[int]] = {}
        html_returns: set[tuple[str, int]] = set()
        for source_file in self.view.files:
            source = source_file.source
            for node in descendants(source_file.tree.root_node):
                if node.type != "function_call_expression":
                    continue
                fn_node = node.child_by_field_name("function")
                args_node = node.child_by_field_name("arguments")
                if fn_node is None or args_node is None:
                    continue
                fn_name = node_text(fn_node, source).lstrip("\\").lower()
                args = [child for child in args_node.named_children if child.type == "argument"]
                tainted_params: list[int] = []
                callback: Node | None = None
                is_html_return = False
                if fn_name == "add_filter" and len(args) >= 2:
                    hook = _literal(args[0], source)
                    if hook and hook in self.spec.wp_filter_entrypoints:
                        tainted_params = list(
                            self.spec.wp_filter_entrypoints[hook].get("tainted_params", [0])
                        )
                        callback = args[1]
                elif fn_name == "add_shortcode" and len(args) >= 2 and self.spec.wp_shortcode_entrypoint:
                    tainted_params = list(
                        self.spec.wp_shortcode_entrypoint.get("tainted_params", [0, 1])
                    )
                    callback = args[1]
                    is_html_return = True
                elif (
                    fn_name == "register_block_type"
                    and len(args) >= 2
                    and self.spec.wp_block_entrypoint
                ):
                    for key_node, val_node in _array_items(args[1]):
                        if key_node is not None and _literal(key_node, source) == "render_callback":
                            tainted_params = list(
                                self.spec.wp_block_entrypoint.get("tainted_params", [0, 1])
                            )
                            callback = val_node
                            is_html_return = True
                            break
                if callback is None or not tainted_params:
                    continue
                if callback.type == "argument" and callback.named_children:
                    callback = callback.named_children[-1]
                for start_line, _end_line, path in self._callback_ranges(callback, source_file):
                    mapping.setdefault((path, start_line), set()).update(tainted_params)
                    if is_html_return:
                        html_returns.add((path, start_line))
        self._wp_hook_seeds_cache = {key: sorted(val) for key, val in mapping.items()}
        self._wp_html_return_entrypoints_cache = html_returns
        return self._wp_hook_seeds_cache

    def _init_wrapper_summaries(self) -> None:
        """Infer intra-project request-input source wrappers and SQL sink wrappers once."""
        direct_sql_names = MEMBER_SQL_SINKS | {"mysqli_query", "mysql_query", "pg_query", "setquery"}
        all_defs = [
            definition
            for group in self.view.functions.values()
            for definition in group
        ]
        # Pass 1: direct superglobal source wrappers and direct SQL sink wrappers.
        for definition in all_defs:
            body_text = node_text(definition.body, definition.file.source)
            short_cls = (
                definition.class_name.rsplit("\\", 1)[-1].lower()
                if definition.class_name
                else None
            )
            method_lower = definition.name.lower()
            # Source wrapper: reads superglobals and has a return statement (excluding setters/sanitizers).
            if (
                "return " in body_text
                and not method_lower.startswith(("set", "is", "has", "check", "verify", "sanitize", "esc"))
                and any(sg in body_text for sg in ("$_GET", "$_POST", "$_REQUEST"))
            ):
                if short_cls is not None and any(
                    hint in short_cls for hint in ("req", "request", "input", "param")
                ):
                    self._source_wrappers.add((short_cls, method_lower))
                elif short_cls is None and any(
                    hint in method_lower for hint in ("get_var", "getvar", "get_param", "get_input", "request")
                ):
                    self._source_wrappers.add((None, method_lower))

            # Direct SQL sink wrapper: takes >= 1 param and invokes a direct SQL sink (not just prepare).
            if definition.parameters and method_lower not in {"prepare", "escape", "esc_sql", "quote", "q", "qn"}:
                if any(
                    f"->{sink}(" in body_text or f"->{sink} (" in body_text
                    for sink in ("query", "get_results", "get_row", "get_var", "get_col", "setQuery")
                ):
                    if short_cls is not None and any(
                        hint in short_cls for hint in ("db", "dbo", "table", "model", "dao", "store", "repo")
                    ):
                        self._sql_sink_wrappers.add((short_cls, method_lower))
                    elif short_cls is None and any(
                        hint in method_lower for hint in ("query", "sql", "db_")
                    ):
                        self._sql_sink_wrappers.add((None, method_lower))

        # Pass 2: one-hop transitive SQL sink wrappers (e.g., Table::get -> Db::get).
        if self._sql_sink_wrappers:
            extra_sinks: set[tuple[str | None, str]] = set()
            for definition in all_defs:
                if not definition.parameters:
                    continue
                short_cls = (
                    definition.class_name.rsplit("\\", 1)[-1].lower()
                    if definition.class_name
                    else None
                )
                method_lower = definition.name.lower()
                if (short_cls, method_lower) in self._sql_sink_wrappers:
                    continue
                if short_cls is None or not any(
                    hint in short_cls for hint in ("db", "dbo", "table", "model", "dao")
                ):
                    continue
                body_text = node_text(definition.body, definition.file.source).lower()
                if any(
                    (f"{cls}::{meth}(" in body_text or f"self::{meth}(" in body_text)
                    for cls, meth in self._sql_sink_wrappers
                    if cls is not None and meth not in direct_sql_names
                ):
                    extra_sinks.add((short_cls, method_lower))
            self._sql_sink_wrappers.update(extra_sinks)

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
            if (
                len(node.named_children) >= 2
                and base_name.startswith("$_FILES")
                and node_text(node.named_children[1], source).strip("'\"") == "tmp_name"
            ):
                evidence = location(node, source_file, "source")
                return Value([evidence], [evidence])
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
        """Recognize WordPress `WP_REST_Request`, CMS input objects, and inferred source wrappers."""
        if node.type in MEMBER_CALL_TYPES and name in REST_SOURCE_METHODS and receiver:
            evidence = location(node, source_file, "source")
            return Value([evidence], [evidence])
        lowered_name = name.lower()
        short_receiver = (
            receiver.lstrip("\\$").rsplit("\\", 1)[-1].lower() if receiver else None
        )
        if node.type == "scoped_call_expression" and short_receiver:
            if (short_receiver, lowered_name) in self._source_wrappers:
                evidence = location(node, source_file, "source")
                return Value([evidence], [evidence])
        if node.type in MEMBER_CALL_TYPES and short_receiver:
            if (short_receiver, lowered_name) in self._source_wrappers:
                evidence = location(node, source_file, "source")
                return Value([evidence], [evidence])
            if lowered_name in _INPUT_GETTER_METHODS and any(
                hint in short_receiver for hint in _INPUT_RECEIVER_HINTS
            ):
                evidence = location(node, source_file, "source")
                return Value([evidence], [evidence])
            if lowered_name == "getuserstatefromrequest":
                evidence = location(node, source_file, "source")
                return Value([evidence], [evidence])
        if not receiver and (None, lowered_name) in self._source_wrappers:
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
        if (
            not receiver
            and name.lower() in {"file_get_contents", "file"}
            and arguments
            and arguments[0].sources
            and all(
                "$_FILES" in str(src.get("expression") or "")
                and "tmp_name" in str(src.get("expression") or "")
                for src in arguments[0].sources
            )
        ):
            src_val = arguments[0]
            return Value(
                src_val.sources[:],
                src_val.steps[:],
                sanitized=src_val.sanitized - {"CWE-22"},
                incomplete=src_val.incomplete,
                parameter_hints=src_val.parameter_hints[:],
                branch_guarded=src_val.branch_guarded,
            )
        if not receiver and name in NON_PROPAGATING_CALLS:
            return Value()
        if not receiver and name.lower() == "date" and arguments and not arguments[0].sources:
            return Value()
        return None

    def sanitizer(self, name: str) -> str | None:
        """Recognize context-specific PHP and WordPress escaping/sanitization APIs."""
        return self.spec.sanitizers.get(name)

    def is_passthrough(self, name: str) -> bool:
        """Report whether a PHP or WordPress helper transforms text while retaining taint."""
        return name in self.spec.passthrough_functions

    def sink_cwe(self, name: str, receiver: str | None, node_type: str) -> str | None:
        """Map declarative spec PHP/WordPress sinks and inferred wrappers to CWE families."""
        if not receiver:
            spec_cwe = self.spec.function_sinks.get(name)
            if spec_cwe:
                return spec_cwe
        if node_type in MEMBER_CALL_TYPES:
            member_cwe = self.spec.member_sinks.get(name)
            if member_cwe:
                return member_cwe
        lowered_name = name.lower()
        short_receiver = (
            receiver.lstrip("\\$").rsplit("\\", 1)[-1].lower() if receiver else None
        )
        if node_type in MEMBER_CALL_TYPES and short_receiver:
            if lowered_name == "setquery" and any(
                hint in short_receiver for hint in _DB_RECEIVER_HINTS
            ):
                return "CWE-89"
            if lowered_name in _SQL_QUERY_BUILDER_SINKS and short_receiver in {"q", "query", "sql"}:
                return "CWE-89"
            if (short_receiver, lowered_name) in self._sql_sink_wrappers:
                return "CWE-89"
        if node_type == "scoped_call_expression" and receiver:
            if name in {"query", "exec"} and receiver.lstrip("\\").upper() == "PDO":
                return "CWE-89"
            if short_receiver and (short_receiver, lowered_name) in self._sql_sink_wrappers:
                return "CWE-89"
        if not receiver and (None, lowered_name) in self._sql_sink_wrappers:
            return "CWE-89"
        return None

    def entry_context(
        self, sources: list[dict[str, Any]], parameter_hints: Iterable[str] = ()
    ) -> dict[str, Any] | None:
        """Extract HTTP entry metadata from REST, wp_ajax callbacks, and direct superglobal accesses."""
        rest_matched: set[tuple[str, str, str | None]] = set()
        ajax_matched: list[tuple[AjaxEndpoint, str, str | None]] = []
        matched: set[tuple[str, str]] = set()
        for item in sources:
            expression = str(item.get("expression") or "").strip()
            endpoint = self._rest_endpoint(item)
            ajax_ep = self._ajax_endpoint(item) if endpoint is None else None
            hit = _SUPERGLOBAL_PARAM_RE.match(expression)
            if hit:
                method = _HTTP_METHODS[hit.group(1)]
                if endpoint is not None:
                    if method == "ANY":
                        method = endpoint.method
                    rest_matched.add((endpoint.route, method, hit.group(3)))
                elif ajax_ep is not None:
                    ajax_matched.append((ajax_ep, method if method != "ANY" else ajax_ep.method, hit.group(3)))
                else:
                    matched.add((method, hit.group(3)))
                continue
            wrapper_hit = _WRAPPER_PARAM_RE.search(expression)
            if endpoint is not None:
                rest_hit = _REST_PARAM_RE.search(expression)
                param = rest_hit.group(2) if rest_hit else (wrapper_hit.group(2) if wrapper_hit else None)
                rest_matched.add((endpoint.route, endpoint.method, param))
                continue
            if ajax_ep is not None:
                param = wrapper_hit.group(2) if wrapper_hit else None
                ajax_matched.append((ajax_ep, ajax_ep.method, param))
                continue
            if wrapper_hit:
                matched.add(("ANY", wrapper_hit.group(2)))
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
        if ajax_matched:
            unique_ajax = {
                (ep.action, ep.auth_required, method, param)
                for ep, method, param in ajax_matched
            }
            named_ajax = {entry for entry in unique_ajax if entry[3] is not None}
            chosen_set = named_ajax or unique_ajax
            if len(chosen_set) != 1:
                return None
            action, auth_required, method, parameter = next(iter(chosen_set))
            basis = "wp_ajax_nopriv callback" if not auth_required else "wp_ajax callback"
            ctx: dict[str, Any] = {
                "entry_type": "http",
                "method": method,
                "route": "/wp-admin/admin-ajax.php",
                "parameter": parameter,
                "auth_required": auth_required,
                "basis": basis,
            }
            if action:
                ctx["fixed_params"] = {"action": action}
            if parameter is None:
                hints = []
                for hint in parameter_hints:
                    if (
                        isinstance(hint, str)
                        and _PARAM_HINT_RE.fullmatch(hint)
                        and hint not in hints
                    ):
                        hints.append(hint)
                ctx["parameter_mode"] = "dynamic"
                ctx["parameter_candidates"] = hints
            return ctx
        if len(matched) != 1:
            return None
        method, parameter = next(iter(matched))
        # Front-controller AJAX dispatch fallback: when a project registers one unique global
        # wp_ajax[_nopriv]_<slug> dispatcher and the source sits in a controller/view/model layer.
        unique_global_actions = {
            (ep.action, ep.auth_required)
            for ep in self._ajax_endpoints()
            if ep.action
        }
        if len(unique_global_actions) == 1:
            action, auth_required = next(iter(unique_global_actions))
            if any(
                any(
                    seg in str(item.get("file_path") or "").lower()
                    for seg in ("controllers/", "views/", "models/")
                )
                for item in sources
            ):
                return {
                    "entry_type": "http",
                    "method": "POST" if method == "ANY" else method,
                    "route": "/wp-admin/admin-ajax.php",
                    "parameter": parameter,
                    "fixed_params": {"action": action},
                    "auth_required": auth_required,
                    "basis": "wp_ajax front-controller dispatch",
                }
        return {
            "entry_type": "http",
            "method": method,
            "route": None,
            "parameter": parameter,
            "basis": "direct superglobal usage",
        }

    def _ajax_endpoint(self, source: dict[str, Any]) -> AjaxEndpoint | None:
        """Return the innermost registered wp_ajax callback enclosing a source location."""
        file_path = source.get("file_path")
        line = source.get("line")
        if not isinstance(line, int):
            return None
        hits = [
            endpoint
            for endpoint in self._ajax_endpoints()
            if endpoint.file_path == file_path and endpoint.start_line <= line <= endpoint.end_line
        ]
        return min(hits, key=lambda item: item.end_line - item.start_line) if hits else None

    def _ajax_endpoints(self) -> list[AjaxEndpoint]:
        """Index `add_action('wp_ajax_...', ...)` callbacks across the project once."""
        if self._ajax_endpoints_cache is None:
            raw: list[AjaxEndpoint] = [
                endpoint
                for source_file in self.view.files
                for node in descendants(source_file.tree.root_node)
                if node.type == "function_call_expression"
                for endpoint in self._register_ajax_hook(node, source_file)
            ]
            # Merge wp_ajax_ and wp_ajax_nopriv_ on identical callback spans so nopriv clears auth_required.
            merged: dict[tuple[str, int, int, str | None], AjaxEndpoint] = {}
            for ep in raw:
                key = (ep.file_path, ep.start_line, ep.end_line, ep.action)
                existing = merged.get(key)
                if existing is None or (existing.auth_required and not ep.auth_required):
                    merged[key] = ep
            self._ajax_endpoints_cache = list(merged.values())
        return self._ajax_endpoints_cache

    def _register_ajax_hook(self, node: Node, source_file: SourceFile) -> list[AjaxEndpoint]:
        """Record endpoints declared by `add_action('wp_ajax[_nopriv]_...', callback)`."""
        source = source_file.source
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if function is None or arguments is None:
            return []
        if node_text(function, source).lstrip("\\").lower() != "add_action":
            return []
        args = [child for child in arguments.named_children if child.type == "argument"]
        if len(args) < 2:
            return []
        hook_lit = _literal(args[0], source)
        action: str | None = None
        auth_required = True
        if hook_lit is not None:
            if hook_lit.startswith("wp_ajax_nopriv_"):
                action = hook_lit[len("wp_ajax_nopriv_") :]
                auth_required = False
            elif hook_lit.startswith("wp_ajax_"):
                action = hook_lit[len("wp_ajax_") :]
                auth_required = True
            else:
                return []
        else:
            hook_text = node_text(args[0], source)
            if "wp_ajax_nopriv_" in hook_text:
                auth_required = False
            elif "wp_ajax_" in hook_text:
                auth_required = True
            else:
                return []
        callback = args[1]
        if callback.type == "argument" and callback.named_children:
            callback = callback.named_children[-1]
        return [
            AjaxEndpoint(path, start, end, action, "POST", auth_required)
            for start, end, path in self._callback_ranges(callback, source_file)
        ]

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
            in_scope = [item for item in definitions if item.file.relative_path in included]
            return in_scope or (definitions if len(definitions) == 1 else [])
        if call_type == "scoped_call_expression":
            namespace = caller_symbol.rsplit("\\", 1)[0] if "\\" in caller_symbol else ""
            qualified = f"{namespace}\\{receiver}.{name}" if namespace else f"{receiver}.{name}"
            definitions = self.view.resolve(qualified, arity) or self.view.resolve(
                f"{receiver}.{name}", arity
            )
            in_scope = [item for item in definitions if item.file.relative_path in included]
            return in_scope or (definitions if len(definitions) == 1 else [])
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
