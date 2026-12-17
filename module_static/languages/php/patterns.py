"""Declarative AST pattern rules for PHP & WordPress CWEs beyond pure source-to-sink taint."""

from __future__ import annotations

import re
from typing import Any

from tree_sitter import Node

from module_static.core.contracts import AnalysisResult, Finding
from module_static.languages.index import (
    FunctionDef,
    ProjectIndex,
    descendants,
    node_text,
)

PATTERN_CWES: tuple[str, ...] = (
    "CWE-22",
    "CWE-74",
    "CWE-79",
    "CWE-116",
    "CWE-400",
    "CWE-862",
)

_FILE_READ_SINKS = frozenset({"file_get_contents", "fopen", "readfile", "file"})
_PRIVILEGED_WP_MUTATIONS = frozenset(
    {"update_option", "delete_option", "wp_delete_post", "wp_insert_user", "wp_update_user"}
)
_BACKREF_LITERAL_RE = re.compile(r"['\"][^'\"]*(?:\$[0-9]|\\[0-9])[^'\"]*['\"]")
_PREFIX_BYPASS_RE = re.compile(
    r"(?:strncmp\s*\(\s*(\$[A-Za-z_]\w*)\s*,\s*(\$[A-Za-z_]\w*)\s*,\s*strlen\s*\(\s*\1\s*\)\s*\)"
    r"|strpos\s*\(\s*(\$[A-Za-z_]\w*)\s*,\s*(\$[A-Za-z_]\w*)\s*\)\s*===?\s*0)"
)
_RANGE_LOOP_RE = re.compile(
    r"for\s*\(\s*(\$[A-Za-z_]\w*)\s*=\s*(\$[A-Za-z_]\w*)\s*;\s*\1\s*<=?\s*(\$[A-Za-z_]\w*)\s*;"
)
_SPRINTF_RAW_KEY_RE = re.compile(
    r"sprintf\s*\(\s*['\"]\s*%s\s*=\s*(?:\\\"|')%s(?:\\\"|')['\"]\s*,\s*(\$[A-Za-z_]\w*)\s*,"
)


def _make_finding(
    *,
    file_path: str,
    start_line: int,
    end_line: int,
    symbol: str,
    cwe: str,
    rule_id: str,
    confidence: float,
    expression: str,
    reason: str,
    entry_context: dict[str, Any] | None = None,
) -> Finding:
    """Build a Candidate V2 compatible static pattern Finding."""
    return Finding(
        language="php",
        anchor={
            "file_path": file_path,
            "start_line": start_line,
            "end_line": end_line,
            "symbol": symbol,
            "granularity": "sink",
        },
        cwe_hypotheses=[{"cwe": cwe, "score": confidence, "score_type": "rule_confidence"}],
        analysis_status="suspected",
        signals=[
            {
                "backend_id": "php-static",
                "kind": "static",
                "rule_id": rule_id,
                "score": confidence,
                "score_type": "rule_confidence",
                "calibrated": False,
            }
        ],
        evidence=[
            {
                "kind": "pattern_match",
                "file_path": file_path,
                "line": start_line,
                "expression": expression[:160],
                "detail": reason,
            }
        ],
        entry_context=entry_context,
        provenance=[
            {
                "backend_id": "php-static",
                "backend_version": "0.1.0",
                "rule_id": rule_id,
                "model_id": None,
            }
        ],
    )


def _iter_functions(view: ProjectIndex) -> list[FunctionDef]:
    """Return deduplicated indexed PHP functions in deterministic order."""
    seen: set[tuple[str, str, int]] = set()
    ordered: list[FunctionDef] = []
    for definitions in view.functions.values():
        for fn in definitions:
            key = (fn.file.relative_path, fn.symbol, fn.body.start_point.row)
            if key not in seen:
                seen.add(key)
                ordered.append(fn)
    return ordered


def _call_name_and_args(node: Node, source: bytes) -> tuple[str, list[Node]]:
    """Extract function call name and argument nodes from a PHP call expression."""
    fn_node = node.child_by_field_name("function")
    args_node = node.child_by_field_name("arguments")
    if fn_node is None or args_node is None:
        return "", []
    name = node_text(fn_node, source).lstrip("\\").lower()
    args = [child for child in args_node.named_children if child.type == "argument"]
    return name, args


def _arg_expr(arg: Node) -> Node:
    """Unwrap an AST `argument` node to its inner expression."""
    return arg.named_children[-1] if arg.type == "argument" and arg.named_children else arg


def _literal_str(node: Node, source: bytes) -> str | None:
    """Return literal string contents if node is a simple PHP string."""
    inner = _arg_expr(node)
    if inner.type not in {"string", "encapsed_string"}:
        return None
    if any(c.type not in {"string_content", "string_value"} for c in inner.named_children):
        return None
    text = node_text(inner, source)
    return text[1:-1] if len(text) >= 2 else None


def _literal_int(node: Node, source: bytes) -> int | None:
    """Return integer value if node is a simple integer or unary +/- integer."""
    text = node_text(_arg_expr(node), source).strip()
    if re.fullmatch(r"[+-]?\d+", text):
        return int(text)
    return None


def _check_cwe22_prefix_bypass(functions: list[FunctionDef], result: AnalysisResult) -> None:
    """Detect realpath + strncmp/strpos prefix validation missing trailing DIRECTORY_SEPARATOR."""
    for fn in functions:
        body_text = node_text(fn.body, fn.file.source)
        if "realpath" not in body_text:
            continue
        if not any(f"{sink}(" in body_text for sink in _FILE_READ_SINKS):
            continue
        match = _PREFIX_BYPASS_RE.search(body_text)
        if not match:
            continue
        base_var = match.group(1) or match.group(4)
        # Safe if DIRECTORY_SEPARATOR or trailing '/' is appended to base_var before comparison.
        sep_pattern = re.compile(
            rf"{re.escape(base_var)}\s*(?:\.\s*(?:DIRECTORY_SEPARATOR|['\"]/['\"])|\.=\s*(?:DIRECTORY_SEPARATOR|['\"]/['\"])|=\s*rtrim\([^)]*\)\s*\.\s*(?:DIRECTORY_SEPARATOR|['\"]/['\"]))"
        )
        if sep_pattern.search(body_text):
            continue
        # Find exact line of the strncmp/strpos call
        line_offset = body_text[: match.start()].count("\n")
        start_line = fn.body.start_point.row + 1 + line_offset
        result.findings.append(
            _make_finding(
                file_path=fn.file.relative_path,
                start_line=start_line,
                end_line=start_line,
                symbol=fn.symbol,
                cwe="CWE-22",
                rule_id="php-pattern:cwe22-prefix-bypass",
                confidence=0.88,
                expression=match.group(0),
                reason=(
                    f"Path prefix check on {base_var} after realpath() lacks trailing "
                    "DIRECTORY_SEPARATOR (sibling directory traversal / false-baseDir bypass)"
                ),
            )
        )


def _check_cwe79_wp_kses_bypass(view: ProjectIndex, result: AnalysisResult) -> None:
    """Detect pre_comment_content filters registered before wp_filter_kses (<10) and restored (>10)."""
    for source_file in view.files:
        source = source_file.source
        early_hooks: list[tuple[Node, int]] = []
        late_hooks: list[tuple[Node, int]] = []
        for node in descendants(source_file.tree.root_node):
            if node.type != "function_call_expression":
                continue
            name, args = _call_name_and_args(node, source)
            if name != "add_filter" or len(args) < 3:
                continue
            hook_name = _literal_str(args[0], source)
            if hook_name != "pre_comment_content":
                continue
            prio = _literal_int(args[2], source)
            if prio is None:
                continue
            if prio < 10:
                early_hooks.append((node, prio))
            elif prio > 10:
                late_hooks.append((node, prio))
        if early_hooks and late_hooks:
            node, prio = early_hooks[0]
            result.findings.append(
                _make_finding(
                    file_path=source_file.relative_path,
                    start_line=node.start_point.row + 1,
                    end_line=node.end_point.row + 1,
                    symbol="<top-level>",
                    cwe="CWE-79",
                    rule_id="php-pattern:cwe79-wp-kses-bypass",
                    confidence=0.85,
                    expression=node_text(node, source).strip(),
                    reason=(
                        f"Filter on pre_comment_content at priority {prio} (<10) paired with "
                        "late restore filter (>10) bypasses WordPress wp_filter_kses sanitization"
                    ),
                    entry_context={
                        "entry_type": "wordpress_hook",
                        "hook": "pre_comment_content",
                        "auth_required": False,
                        "basis": "pre_comment_content KSES bypass pair",
                    },
                )
            )


def _check_cwe116_preg_replace_backref(
    functions: list[FunctionDef], result: AnalysisResult
) -> None:
    """Detect dynamic variable concatenated with PCRE backreference inside preg_replace replacement."""
    for fn in functions:
        source = fn.file.source
        for node in descendants(fn.body):
            if node.type != "function_call_expression":
                continue
            name, args = _call_name_and_args(node, source)
            if name != "preg_replace" or len(args) < 3:
                continue
            repl = _arg_expr(args[1])
            if repl.type != "binary_expression":
                continue
            repl_text = node_text(repl, source)
            # Must contain a backreference literal ($0-$9 or \1-\9) AND a variable concatenated into it
            if not _BACKREF_LITERAL_RE.search(repl_text):
                continue
            has_var = any(child.type == "variable_name" for child in descendants(repl))
            if not has_var:
                continue
            # Ignore if replacement escapes '$' or '\\'
            if "str_replace" in repl_text or "preg_quote" in repl_text:
                continue
            result.findings.append(
                _make_finding(
                    file_path=fn.file.relative_path,
                    start_line=node.start_point.row + 1,
                    end_line=node.end_point.row + 1,
                    symbol=fn.symbol,
                    cwe="CWE-116",
                    rule_id="php-pattern:cwe116-preg-replace-backref",
                    confidence=0.80,
                    expression=node_text(node, source).strip(),
                    reason=(
                        "Dynamic variable concatenated into preg_replace() replacement string "
                        "alongside PCRE backreferences without escaping '$' / '\\'"
                    ),
                )
            )


def _check_cwe400_unbounded_range_loop(
    functions: list[FunctionDef], result: AnalysisResult
) -> None:
    """Detect unbounded numeric range loops populated from explode() that grow an array."""
    for fn in functions:
        body_text = node_text(fn.body, fn.file.source)
        if "explode(" not in body_text:
            continue
        match = _RANGE_LOOP_RE.search(body_text)
        if not match:
            continue
        to_var = match.group(3)
        # Check if the loop body pushes into an array
        after_header = body_text[match.end() : match.end() + 260]
        if (
            "array_push(" not in after_header
            and "[] =" not in after_header
            and "[]=" not in after_header
        ):
            continue
        # Check whether to_var is clamped via min(...)
        if re.search(rf"{re.escape(to_var)}\s*=\s*min\s*\(", body_text):
            continue
        line_offset = body_text[: match.start()].count("\n")
        start_line = fn.body.start_point.row + 1 + line_offset
        result.findings.append(
            _make_finding(
                file_path=fn.file.relative_path,
                start_line=start_line,
                end_line=start_line,
                symbol=fn.symbol,
                cwe="CWE-400",
                rule_id="php-pattern:cwe400-unbounded-range-loop",
                confidence=0.82,
                expression=match.group(0),
                reason=(
                    f"Unbounded range loop up to {to_var} derived from explode() appends to an "
                    "array without an upper-bound cap (CPU/memory DoS)"
                ),
            )
        )


def _check_cwe74_shortcode_key_injection(
    functions: list[FunctionDef], result: AnalysisResult
) -> None:
    """Detect shortcode attribute builders escaping values with esc_attr while leaving keys raw."""
    for fn in functions:
        body_text = node_text(fn.body, fn.file.source)
        if "esc_attr(" not in body_text:
            continue
        match = _SPRINTF_RAW_KEY_RE.search(body_text)
        if not match:
            continue
        key_var = match.group(1)
        # Skip if key_var is sanitized before sprintf
        prefix = body_text[: match.start()]
        if re.search(
            rf"{re.escape(key_var)}\s*=\s*(?:sanitize_key|esc_attr|preg_replace)\s*\(", prefix
        ):
            continue
        line_offset = prefix.count("\n")
        start_line = fn.body.start_point.row + 1 + line_offset
        result.findings.append(
            _make_finding(
                file_path=fn.file.relative_path,
                start_line=start_line,
                end_line=start_line,
                symbol=fn.symbol,
                cwe="CWE-74",
                rule_id="php-pattern:cwe74-shortcode-key-injection",
                confidence=0.78,
                expression=match.group(0),
                reason=(
                    f"Attribute key {key_var} is interpolated unescaped into shortcode/HTML "
                    "attribute string while only the value is escaped"
                ),
            )
        )


def _check_cwe862_wp_missing_auth(
    view: ProjectIndex, functions: list[FunctionDef], result: AnalysisResult
) -> None:
    """Detect privileged WP mutations in admin_post/ajax hooks or file reads from comment_text without auth."""
    # 1. Check if project hooks comment_text to a filter callback
    has_comment_text_hook = False
    for source_file in view.files:
        text = source_file.source.decode("utf-8", errors="ignore")
        if "add_filter" in text and "comment_text" in text:
            has_comment_text_hook = True
            break

    if has_comment_text_hook:
        for fn in functions:
            body_text = node_text(fn.body, fn.file.source)
            if "current_user_can(" in body_text:
                continue
            for sink in _FILE_READ_SINKS:
                sink_match = re.search(rf"\b{re.escape(sink)}\s*\(", body_text)
                if sink_match is None:
                    continue
                idx = sink_match.start()
                # Only flag when reading a dynamic variable path inside a content/highlight handler
                if "wp_upload_dir(" in body_text or "path_join(" in body_text:
                    line_offset = body_text[:idx].count("\n")
                    start_line = fn.body.start_point.row + 1 + line_offset
                    result.findings.append(
                        _make_finding(
                            file_path=fn.file.relative_path,
                            start_line=start_line,
                            end_line=start_line,
                            symbol=fn.symbol,
                            cwe="CWE-862",
                            rule_id="php-pattern:cwe862-comment-file-read",
                            confidence=0.84,
                            expression=f"{sink}(...)",
                            reason=(
                                f"File read via {sink}() reachable from comment_text filter "
                                "without current_user_can() authorization check"
                            ),
                            entry_context={
                                "entry_type": "wordpress_hook",
                                "hook": "comment_text",
                                "auth_required": False,
                                "basis": "WordPress comment_text filter without capability check",
                            },
                        )
                    )
                    break

    # 2. Check admin_post_nopriv_* / wp_ajax_nopriv_* callbacks performing state mutations without auth
    for source_file in view.files:
        source = source_file.source
        for node in descendants(source_file.tree.root_node):
            if node.type != "function_call_expression":
                continue
            name, args = _call_name_and_args(node, source)
            if name != "add_action" or len(args) < 2:
                continue
            hook = _literal_str(args[0], source) or ""
            if not hook.startswith(("admin_post_nopriv_", "wp_ajax_nopriv_")):
                continue
            cb_text = node_text(_arg_expr(args[1]), source)
            for fn in functions:
                if fn.name not in cb_text:
                    continue
                body_text = node_text(fn.body, fn.file.source)
                if "current_user_can(" in body_text or "check_admin_referer(" in body_text:
                    continue
                for mut in _PRIVILEGED_WP_MUTATIONS:
                    idx = body_text.find(f"{mut}(")
                    if idx != -1:
                        line_offset = body_text[:idx].count("\n")
                        start_line = fn.body.start_point.row + 1 + line_offset
                        result.findings.append(
                            _make_finding(
                                file_path=fn.file.relative_path,
                                start_line=start_line,
                                end_line=start_line,
                                symbol=fn.symbol,
                                cwe="CWE-862",
                                rule_id="php-pattern:cwe862-nopriv-state-mutation",
                                confidence=0.86,
                                expression=f"{mut}(...)",
                                reason=(
                                    f"Unauthenticated hook '{hook}' invokes {mut}() without "
                                    "current_user_can() or nonce verification"
                                ),
                            )
                        )
                        break


def _check_cwe400_unauth_image_render(functions: list[FunctionDef], result: AnalysisResult) -> None:
    """Detect unauthenticated GD/TrueType PNG rendering triggered directly from REQUEST_URI."""
    for fn in functions:
        body_text = node_text(fn.body, fn.file.source)
        if "REQUEST_URI" not in body_text:
            continue
        if "imagecreatetruecolor(" not in body_text or "imagettftext(" not in body_text:
            continue
        if "current_user_can(" in body_text or "is_user_logged_in(" in body_text:
            continue
        idx = body_text.find("imagecreatetruecolor(")
        line_offset = body_text[:idx].count("\n")
        start_line = fn.body.start_point.row + 1 + line_offset
        detail = (
            "Unauthenticated dynamic PNG rendering (imagecreatetruecolor/imagettftext) "
            "triggered from REQUEST_URI without rate limiting"
        )
        if "md5(get_bloginfo(" in body_text:
            detail += " and guarded only by predictable md5(get_bloginfo()) route hash (CWE-328)"
        result.findings.append(
            _make_finding(
                file_path=fn.file.relative_path,
                start_line=start_line,
                end_line=start_line,
                symbol=fn.symbol,
                cwe="CWE-400",
                rule_id="php-pattern:cwe400-unauth-image-render",
                confidence=0.78,
                expression="imagecreatetruecolor(...) / imagettftext(...)",
                reason=detail,
                entry_context={
                    "entry_type": "http",
                    "method": "GET",
                    "route": "/<md5(site_url)>/<token_or_email>",
                    "auth_required": False,
                    "basis": "REQUEST_URI image endpoint on init hook",
                },
            )
        )


def run_php_pattern_rules(view: ProjectIndex) -> AnalysisResult:
    """Execute all modular PHP/WordPress AST pattern rules over the indexed project."""
    result = AnalysisResult()
    functions = _iter_functions(view)
    _check_cwe22_prefix_bypass(functions, result)
    _check_cwe79_wp_kses_bypass(view, result)
    _check_cwe116_preg_replace_backref(functions, result)
    _check_cwe400_unbounded_range_loop(functions, result)
    _check_cwe74_shortcode_key_injection(functions, result)
    _check_cwe862_wp_missing_auth(view, functions, result)
    _check_cwe400_unauth_image_render(functions, result)
    return result
