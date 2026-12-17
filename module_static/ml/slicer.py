"""VulEye-inspired sink-driven backward code slicing for PHP ML feature extraction."""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass

from tree_sitter import Node

from module_static.languages.index import descendants, node_text

_THREAD_LOCAL = threading.local()

_PHP_SINK_FUNCTIONS = frozenset(
    {
        # SQLi (CWE-89)
        "mysqli_query",
        "mysql_query",
        "pg_query",
        "pg_query_params",
        "pg_send_query",
        "odbc_exec",
        "sqlsrv_query",
        "mysql_db_query",
        "mysql_unbuffered_query",
        # OS Command Injection (CWE-78)
        "system",
        "exec",
        "shell_exec",
        "passthru",
        "popen",
        "proc_open",
        "pcntl_exec",
        # File / Path (CWE-22 / CWE-98)
        "file_get_contents",
        "file_put_contents",
        "fopen",
        "readfile",
        "file",
        "unlink",
        "copy",
        "rename",
        "move_uploaded_file",
        # Code / Deserialization / Regex (CWE-94 / CWE-502 / CWE-116)
        "eval",
        "assert",
        "create_function",
        "unserialize",
        "preg_replace",
        # Output / XSS / Redirect (CWE-79 / CWE-601)
        "printf",
        "vprintf",
        "print_r",
        "var_dump",
        "header",
        "wp_redirect",
        # SSRF (CWE-918)
        "curl_exec",
        "wp_remote_get",
        "wp_remote_post",
        "wp_remote_request",
        "wp_remote_head",
        # LDAP / XML (SARD CWE-90 / CWE-91)
        "ldap_search",
        "ldap_bind",
        "ldap_list",
        "ldap_read",
        "simplexml_load_string",
    }
)

_PHP_SINK_METHODS = frozenset(
    {
        "query",
        "exec",
        "get_results",
        "get_row",
        "get_var",
        "get_col",
        "setquery",
        "xpath",
        "loadxml",
    }
)

_SINK_NODE_TYPES = frozenset(
    {
        "echo_statement",
        "print_intrinsic",
        "shell_command_expression",
        "include_expression",
        "include_once_expression",
        "require_expression",
        "require_once_expression",
        "eval_expression",
    }
)

_STATEMENT_TYPES = frozenset(
    {
        "expression_statement",
        "echo_statement",
        "return_statement",
        "unset_statement",
        "global_declaration",
        "if_statement",
        "else_if_clause",
        "switch_statement",
        "for_statement",
        "foreach_statement",
        "while_statement",
        "do_statement",
        "try_statement",
    }
)

_CONTROL_TYPES = frozenset(
    {
        "if_statement",
        "else_if_clause",
        "switch_statement",
        "for_statement",
        "foreach_statement",
        "while_statement",
        "do_statement",
    }
)

_HTML_HINT_RE = re.compile(r"<[a-zA-Z/]|class=|href=|src=|data-|style=|value=|placeholder=", re.I)


@dataclass(frozen=True)
class CodeSlice:
    """One sink-anchored backward slice extracted from a PHP function or script."""

    source: str
    sink_line: int
    sink_end_line: int
    sink_kind: str
    sink_expression: str
    statement_count: int


@dataclass(frozen=True)
class _StmtInfo:
    index: int
    node: Node
    start_line: int
    end_line: int
    text: str
    defined_vars: frozenset[str]
    used_vars: frozenset[str]
    is_control: bool
    condition_text: str
    sink_kind: str | None
    has_dynamic_expr: bool


def _get_php_parser():
    parser = getattr(_THREAD_LOCAL, "php_parser", None)
    if parser is None:
        from module_static.registry import LanguageRegistry

        plugin = LanguageRegistry.discover().get("php")
        parser = (plugin, plugin.create_parser())
        _THREAD_LOCAL.php_parser = parser
    return parser


def _vars_in_subtree(node: Node, encoded: bytes) -> set[str]:
    result: set[str] = set()
    for sub in descendants(node):
        if sub.type == "variable_name":
            name = node_text(sub, encoded)
            if name and name != "$this":
                result.add(name)
    return result


def _defined_vars_in_stmt(stmt: Node, encoded: bytes) -> set[str]:
    defined: set[str] = set()
    for sub in descendants(stmt):
        if sub.type in {"assignment_expression", "augmented_assignment_expression"}:
            left = sub.child_by_field_name("left")
            if left is not None:
                if left.type == "variable_name":
                    name = node_text(left, encoded)
                    if name != "$this":
                        defined.add(name)
                elif left.type == "subscript_expression" and left.named_children:
                    base = left.named_children[0]
                    if base.type == "variable_name":
                        name = node_text(base, encoded)
                        if name != "$this":
                            defined.add(name)
        elif sub.type == "foreach_statement":
            for child in sub.named_children:
                if child.type == "variable_name":
                    defined.add(node_text(child, encoded))
    return defined


def _sink_kind_in_stmt(stmt: Node, encoded: bytes, html_context: bool) -> tuple[str | None, bool]:
    """Identify whether a statement directly invokes a sensitive sink with non-constant data."""
    if stmt.type == "echo_statement":
        used = _vars_in_subtree(stmt, encoded)
        has_call = any(
            sub.type in {"function_call_expression", "member_call_expression", "scoped_call_expression"}
            for sub in descendants(stmt)
        )
        return ("echo", bool(used or has_call))

    if stmt.type == "return_statement" and html_context:
        used = _vars_in_subtree(stmt, encoded)
        stmt_text = node_text(stmt, encoded)
        has_html = bool(_HTML_HINT_RE.search(stmt_text))
        has_call = any(
            sub.type in {"function_call_expression", "member_call_expression", "scoped_call_expression"}
            for sub in descendants(stmt)
        )
        # Only treat return as a sink slice anchor when it returns dynamic HTML or composed output.
        if used and (has_html or has_call or "output" in stmt_text.lower() or "html" in stmt_text.lower() or "form" in stmt_text.lower()):
            return ("return_html", True)
        return (None, False)

    if stmt.type in _CONTROL_TYPES:
        return (None, False)

    for sub in descendants(stmt):
        if sub.type in _SINK_NODE_TYPES:
            used = _vars_in_subtree(sub, encoded)
            has_call = any(
                c.type in {"function_call_expression", "member_call_expression", "scoped_call_expression"}
                for c in descendants(sub)
            )
            return (sub.type, bool(used or has_call))
        if sub.type == "function_call_expression":
            fn = sub.child_by_field_name("function")
            if fn is not None:
                fname = node_text(fn, encoded).lstrip("\\").rsplit("\\", 1)[-1].lower()
                if fname in _PHP_SINK_FUNCTIONS:
                    args = sub.child_by_field_name("arguments")
                    has_dyn = bool(args and (_vars_in_subtree(args, encoded) or any(
                        c.type in {"function_call_expression", "member_call_expression", "scoped_call_expression"}
                        for c in descendants(args)
                    )))
                    return (f"call:{fname}", has_dyn)
        elif sub.type in {"member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression"}:
            name_node = sub.child_by_field_name("name")
            if name_node is not None:
                mname = node_text(name_node, encoded).lower()
                if mname in _PHP_SINK_METHODS:
                    args = sub.child_by_field_name("arguments")
                    has_dyn = bool(args and (_vars_in_subtree(args, encoded) or any(
                        c.type in {"function_call_expression", "member_call_expression", "scoped_call_expression"}
                        for c in descendants(args)
                    )))
                    return (f"mcall:{mname}", has_dyn)
    return (None, False)


def _control_header(node: Node, encoded: bytes) -> str:
    cond = node.child_by_field_name("condition")
    if cond is not None:
        return f"{node.type.split('_')[0]} {node_text(cond, encoded)}"
    text = node_text(node, encoded)
    brace = text.find("{")
    return text[:brace].strip() if brace > 0 else text.splitlines()[0].strip()


def _collect_statements(root: Node, encoded: bytes, html_context: bool) -> list[_StmtInfo]:
    """Collect executable statements and control headers in source order."""
    stmts: list[_StmtInfo] = []

    def _walk(node: Node) -> None:
        if node.type in _STATEMENT_TYPES:
            is_ctrl = node.type in _CONTROL_TYPES
            if is_ctrl:
                cond = node.child_by_field_name("condition")
                used = _vars_in_subtree(cond, encoded) if cond is not None else set()
                defined = _defined_vars_in_stmt(node, encoded) if node.type == "foreach_statement" else set()
                header = _control_header(node, encoded)
                stmts.append(
                    _StmtInfo(
                        index=len(stmts),
                        node=node,
                        start_line=node.start_point.row + 1,
                        end_line=node.end_point.row + 1,
                        text=header,
                        defined_vars=frozenset(defined),
                        used_vars=frozenset(used),
                        is_control=True,
                        condition_text=header,
                        sink_kind=None,
                        has_dynamic_expr=False,
                    )
                )
                for child in node.named_children:
                    _walk(child)
                return
            sink_kind, has_dyn = _sink_kind_in_stmt(node, encoded, html_context)
            stmts.append(
                _StmtInfo(
                    index=len(stmts),
                    node=node,
                    start_line=node.start_point.row + 1,
                    end_line=node.end_point.row + 1,
                    text=node_text(node, encoded).strip(),
                    defined_vars=frozenset(_defined_vars_in_stmt(node, encoded)),
                    used_vars=frozenset(_vars_in_subtree(node, encoded)),
                    is_control=False,
                    condition_text="",
                    sink_kind=sink_kind,
                    has_dynamic_expr=has_dyn,
                )
            )
            return
        for child in node.named_children:
            _walk(child)

    _walk(root)
    return stmts


def extract_php_sink_slices(
    source: str,
    *,
    base_line: int = 1,
    max_statements: int = 24,
) -> list[CodeSlice]:
    """Extract backward data/control-dependent code slices anchored at each dynamic sink."""
    plugin, parser = _get_php_parser()
    prepared = plugin.prepare_ml_source(source)
    added_tag = prepared.startswith("<?php\n") and not source.lstrip().startswith("<?")
    line_offset = (base_line - 1) - (1 if added_tag else 0)
    encoded = prepared.encode("utf-8")
    tree = parser.parse(encoded)
    html_context = bool(_HTML_HINT_RE.search(source)) or "shortcode_atts" in source or "wp_parse_args" in source

    stmts = _collect_statements(tree.root_node, encoded, html_context)
    sink_stmts = [s for s in stmts if s.sink_kind is not None and s.has_dynamic_expr]
    if not sink_stmts:
        return []

    slices: list[CodeSlice] = []
    seen_slice_texts: set[str] = set()

    for sink in sink_stmts:
        selected: set[int] = {sink.index}
        tracked_vars: set[str] = set(sink.used_vars)

        # Bounded backward data-dependence + enclosing control-dependence closure.
        for _ in range(4):
            changed = False
            min_selected_line = min(stmts[i].start_line for i in selected)
            max_selected_idx = max(selected)
            for candidate in stmts[: max_selected_idx + 1]:
                if candidate.index in selected:
                    continue
                if candidate.is_control:
                    # Include enclosing control guard if it wraps any selected statement.
                    if any(
                        candidate.start_line <= stmts[i].start_line <= candidate.end_line
                        for i in selected
                    ):
                        selected.add(candidate.index)
                        tracked_vars.update(candidate.used_vars)
                        changed = True
                else:
                    if candidate.start_line <= sink.start_line and (
                        candidate.defined_vars & tracked_vars
                        or (candidate.text.startswith("global ") and candidate.used_vars & tracked_vars)
                    ):
                        selected.add(candidate.index)
                        tracked_vars.update(candidate.used_vars)
                        changed = True
            if not changed or len(selected) >= max_statements:
                break

        ordered = sorted(selected)
        if len(ordered) > max_statements:
            # Keep earliest definitions + closest statements to sink.
            ordered = ordered[: max_statements // 2] + ordered[-(max_statements - max_statements // 2) :]
            ordered = sorted(set(ordered))

        lines = [stmts[i].text for i in ordered]
        slice_source = "<?php\n" + "\n".join(lines) + "\n"
        if slice_source in seen_slice_texts:
            continue
        seen_slice_texts.add(slice_source)
        slices.append(
            CodeSlice(
                source=slice_source,
                sink_line=max(1, sink.start_line + line_offset),
                sink_end_line=max(1, sink.end_line + line_offset),
                sink_kind=sink.sink_kind or "sink",
                sink_expression=sink.text[:160],
                statement_count=len(ordered),
            )
        )
    return slices


def slice_php_for_training(source: str) -> str:
    """Return concatenated sink slices for a training PHP file, falling back to full source."""
    slices = extract_php_sink_slices(source, base_line=1, max_statements=24)
    if not slices:
        return source
    if len(slices) == 1:
        return slices[0].source
    merged_lines = ["<?php"]
    for item in slices[:3]:
        body = item.source.removeprefix("<?php\n").strip()
        if body:
            merged_lines.append(body)
    return "\n".join(merged_lines) + "\n"
