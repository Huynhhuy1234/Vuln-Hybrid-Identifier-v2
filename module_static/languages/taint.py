"""Bounded AST-based taint engine with pluggable language semantics."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from tree_sitter import Node

from module_static.core.contracts import AnalysisResult, Diagnostic, Finding
from module_static.languages.index import (
    FunctionDef,
    ProjectIndex,
    SourceFile,
    descendants,
    node_text,
)

MAX_CALL_DEPTH = 6
_EXTRACTED_ENV_KEY = "__extracted__"
_PARAM_HINT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


@dataclass
class Value:
    """A tracked symbolic value carrying actual source evidence."""

    sources: list[dict[str, Any]] = field(default_factory=list)
    steps: list[dict[str, Any]] = field(default_factory=list)
    sanitized: set[str] = field(default_factory=set)
    incomplete: bool = False
    parameter_hints: list[str] = field(default_factory=list)
    branch_guarded: bool = False

    def with_step(self, step: dict[str, Any]) -> Value:
        """Append a real call or return site to the evidence trail."""
        return Value(
            self.sources[:],
            [*self.steps, step],
            self.sanitized.copy(),
            self.incomplete,
            self.parameter_hints[:],
            self.branch_guarded,
        )


def combine(values: list[Value]) -> Value:
    """Join expression inputs while preserving uncertain or unsanitized branches."""
    tainted = [value for value in values if value.sources]
    if not tainted:
        return Value(
            incomplete=any(value.incomplete for value in values),
            branch_guarded=any(value.branch_guarded for value in values),
        )
    sources = []
    steps = []
    hints: list[str] = []
    for value in tainted:
        for source in value.sources:
            if source not in sources:
                sources.append(source)
        for step in value.steps:
            if step not in steps:
                steps.append(step)
        for hint in value.parameter_hints:
            if hint not in hints:
                hints.append(hint)
    safe = set.intersection(*(value.sanitized for value in tainted))
    return Value(
        sources,
        steps,
        safe,
        any(value.incomplete for value in values),
        hints,
        any(value.branch_guarded for value in values),
    )


def _is_short_echo(node: Node, source: bytes) -> bool:
    """Report whether an expression statement immediately follows a `<?=` short echo tag."""
    previous = node.prev_named_sibling
    while previous is not None and previous.type == "comment":
        previous = previous.prev_named_sibling
    return (
        previous is not None
        and previous.type in {"php_tag", "text_interpolation"}
        and node_text(previous, source).rstrip().endswith("<?=")
    )


class TaintAnalyzer:
    """Interpret supported AST constructs with bounded function calls."""

    def __init__(
        self, view: ProjectIndex, *, semantics: Any = None, deadline: float | None = None
    ) -> None:
        """Bind the language project index and result collector."""
        from module_static.registry import LanguageRegistry

        self.view = view
        self.semantics = semantics or LanguageRegistry.discover().get(
            view.language
        ).create_taint_semantics(view)
        self.deadline = deadline
        self.result = AnalysisResult()
        self._diagnostic_keys: set[tuple[str, int, str]] = set()
        self._timed_out = False
        self._scope_globals: list[set[str]] = []
        self._html_return_entry_stack: list[bool] = []

    def _check_deadline(self) -> bool:
        """Stop gracefully once the scan timeout deadline has elapsed."""
        if self.deadline is not None and time.monotonic() > self.deadline:
            if not self._timed_out:
                self._timed_out = True
                self.result.diagnostics.append(
                    Diagnostic(
                        "analysis",
                        "Project scan timeout",
                        "warning",
                        self.view.language,
                        impact="Analysis omitted",
                    )
                )
            return True
        return False

    def analyze(self) -> AnalysisResult:
        """Analyze all indexed functions and PHP top-level statements."""
        visited: set[tuple[str, str]] = set()
        for definitions in self.view.functions.values():
            for function in definitions:
                if self._check_deadline():
                    return self.result
                key = (function.file.relative_path, function.symbol)
                if key not in visited:
                    visited.add(key)
                    seed_fn = getattr(self.semantics, "seed_entry_arguments", None)
                    seeded = seed_fn(function, self._location) if callable(seed_fn) else []
                    self._function(function, seeded, (), False)
        for source_file in self.view.files:
            if self._check_deadline():
                return self.result
            environment: dict[str, Value] = {}
            self._scope_globals.append(set())
            try:
                for node in self.semantics.top_level_nodes(source_file):
                    if self._check_deadline():
                        return self.result
                    self._statement(node, environment, source_file, "<top-level>", (), False)
            finally:
                self._scope_globals.pop()
        return self.result

    def _location(self, node: Node, source_file: SourceFile, kind: str) -> dict[str, Any]:
        """Locate a real AST node in the project."""
        return {
            "kind": kind,
            "file_path": source_file.relative_path,
            "line": node.start_point.row + 1,
            "expression": node_text(node, source_file.source).strip()[:160],
        }

    def _diagnose(self, node: Node, source_file: SourceFile, reason: str) -> None:
        """Report a limitation once per source location and reason."""
        key = (source_file.relative_path, node.start_byte, reason)
        if key in self._diagnostic_keys:
            return
        self._diagnostic_keys.add(key)
        self.result.diagnostics.append(
            Diagnostic("analysis", reason, "warning", self.view.language, source_file.relative_path)
        )

    def _function(
        self,
        function: FunctionDef,
        arguments: list[Value],
        stack: tuple[str, ...],
        uncertain: bool,
        branch_guarded: bool = False,
    ) -> Value:
        """Analyze a concrete function body with tainted argument bindings."""
        if function.symbol in stack or len(stack) >= MAX_CALL_DEPTH:
            self._diagnose(function.body, function.file, "Recursion or call-depth limit reached")
            return Value(incomplete=True)
        environment = {
            parameter: argument
            for parameter, argument in zip(function.parameters, arguments, strict=False)
        }
        self._scope_globals.append(set())
        is_html_return = False
        if not stack:
            html_return_fn = getattr(self.semantics, "is_html_return_entrypoint", None)
            if callable(html_return_fn):
                is_html_return = bool(html_return_fn(function))
        self._html_return_entry_stack.append(is_html_return)
        try:
            return self._statement(
                function.body,
                environment,
                function.file,
                function.symbol,
                (*stack, function.symbol),
                uncertain,
                branch_guarded,
            )
        finally:
            self._html_return_entry_stack.pop()
            self._scope_globals.pop()

    def _statement(
        self,
        node: Node,
        environment: dict[str, Value],
        source_file: SourceFile,
        symbol: str,
        stack: tuple[str, ...],
        uncertain: bool,
        branch_guarded: bool = False,
    ) -> Value:
        """Process statements and join supported branches conservatively."""
        if node.type == "return_statement":
            values = [
                self._expression(
                    child, environment, source_file, symbol, stack, uncertain, branch_guarded
                )
                for child in node.named_children
            ]
            returned = combine(values).with_step(self._location(node, source_file, "return"))
            returned.incomplete = returned.incomplete or uncertain
            returned.branch_guarded = returned.branch_guarded or branch_guarded
            if (
                self._html_return_entry_stack
                and self._html_return_entry_stack[-1]
                and returned.sources
            ):
                self._sink(
                    node, source_file, symbol, "CWE-79", returned, uncertain, branch_guarded
                )
            return returned
        if node.type == "if_statement":
            condition_nodes = [
                child
                for child in node.named_children
                if child.type in {"parenthesized_expression", "binary_expression"}
            ]
            condition_vars = {
                node_text(item, source_file.source)
                for cond in condition_nodes
                for item in descendants(cond)
                if item.type == "variable_name"
            }
            branches = [
                child
                for child in node.named_children
                if child.type not in {"parenthesized_expression", "binary_expression"}
            ]
            results = []
            for branch in branches:
                branch_environment = environment.copy()
                results.append(
                    self._statement(
                        branch, branch_environment, source_file, symbol, stack, uncertain, True
                    )
                )
                for name, value in branch_environment.items():
                    prior = environment.get(name)
                    if (
                        prior is None
                        and name in condition_vars
                        and name != _EXTRACTED_ENV_KEY
                        and self.view.language == "php"
                        and _EXTRACTED_ENV_KEY in environment
                        and name.startswith("$")
                        and name != "$this"
                        and not name.startswith("$_")
                        and name not in (self._scope_globals[-1] if self._scope_globals else set())
                    ):
                        base = environment[_EXTRACTED_ENV_KEY]
                        hints = base.parameter_hints[:]
                        if _PARAM_HINT_RE.fullmatch(name[1:]) and name[1:] not in hints:
                            hints.append(name[1:])
                        prior = Value(
                            base.sources[:],
                            base.steps[:],
                            base.sanitized.copy(),
                            base.incomplete,
                            hints,
                            base.branch_guarded,
                        )
                    joined = combine([prior if prior is not None else Value(), value])
                    joined.branch_guarded = True
                    environment[name] = joined
            joined = combine(results)
            joined.branch_guarded = True
            return joined
        if node.type in {"block", "compound_statement", "program", "class_body"}:
            returns = []
            for child in node.named_children:
                returns.append(
                    self._statement(
                        child, environment, source_file, symbol, stack, uncertain, branch_guarded
                    )
                )
                if child.type == "return_statement":
                    break
            return combine(returns)
        if node.type == "local_variable_declaration":
            for declarator in node.named_children:
                if declarator.type != "variable_declarator":
                    continue
                name = declarator.child_by_field_name("name")
                value = declarator.child_by_field_name("value")
                if name and value:
                    environment[node_text(name, source_file.source)] = self._expression(
                        value, environment, source_file, symbol, stack, uncertain, branch_guarded
                    )
            return Value()
        if node.type in {"expression_statement", "echo_statement", "print_intrinsic"}:
            if node.type in {"echo_statement", "print_intrinsic"} or _is_short_echo(
                node, source_file.source
            ):
                values = [
                    self._expression(
                        child, environment, source_file, symbol, stack, uncertain, branch_guarded
                    )
                    for child in node.named_children
                ]
                self._sink(
                    node, source_file, symbol, "CWE-79", combine(values), uncertain, branch_guarded
                )
                return Value()
            for child in node.named_children:
                self._expression(
                    child, environment, source_file, symbol, stack, uncertain, branch_guarded
                )
            return Value()
        if node.type in {
            "function_definition",
            "method_declaration",
            "class_declaration",
            "interface_declaration",
            "record_declaration",
            "trait_declaration",
            "enum_declaration",
        }:
            return Value()
        if node.type == "global_declaration":
            if self._scope_globals:
                for item in descendants(node):
                    if item.type == "variable_name":
                        self._scope_globals[-1].add(node_text(item, source_file.source))
            return Value()
        if node.type in {"while_statement", "for_statement", "foreach_statement"}:
            self._diagnose(node, source_file, "Loop dataflow is conservatively incomplete")
            for child in node.named_children:
                self._statement(
                    child, environment, source_file, symbol, stack, True, branch_guarded
                )
            return Value(incomplete=True)
        return combine(
            [
                self._statement(
                    child, environment, source_file, symbol, stack, uncertain, branch_guarded
                )
                for child in node.named_children
            ]
        )

    def _expression(
        self,
        node: Node,
        environment: dict[str, Value],
        source_file: SourceFile,
        symbol: str,
        stack: tuple[str, ...],
        uncertain: bool,
        branch_guarded: bool = False,
    ) -> Value:
        """Evaluate a supported expression without executing target code."""
        source = source_file.source
        if node.type in {"identifier", "variable_name"}:
            variable = node_text(node, source)
            if variable in environment:
                return environment[variable]
        source_value = self.semantics.source_expression(node, source_file, self._location)
        if source_value is not None:
            return source_value
        if node.type in {"identifier", "variable_name"}:
            if (
                node.type == "variable_name"
                and self.view.language == "php"
                and _EXTRACTED_ENV_KEY in environment
            ):
                variable = node_text(node, source)
                scope_globals = self._scope_globals[-1] if self._scope_globals else set()
                if (
                    variable.startswith("$")
                    and variable != "$this"
                    and not variable.startswith("$_")
                    and variable not in scope_globals
                ):
                    base = environment[_EXTRACTED_ENV_KEY]
                    param_name = variable[1:]
                    hints = base.parameter_hints[:]
                    if _PARAM_HINT_RE.fullmatch(param_name) and param_name not in hints:
                        hints.append(param_name)
                    return Value(
                        base.sources[:],
                        base.steps[:],
                        base.sanitized.copy(),
                        base.incomplete,
                        hints,
                        base.branch_guarded,
                    )
            return Value()
        if node.type == "subscript_expression" and len(node.named_children) >= 2:
            base_val = self._expression(
                node.named_children[0],
                environment,
                source_file,
                symbol,
                stack,
                uncertain,
                branch_guarded,
            )
            key_node = node.named_children[1]
            key_val = self._expression(
                key_node, environment, source_file, symbol, stack, uncertain, branch_guarded
            )
            combined = combine([base_val, key_val])
            if base_val.sources and key_node.type in {"string", "encapsed_string"}:
                key_text = node_text(key_node, source).strip("'\"")
                if _PARAM_HINT_RE.fullmatch(key_text) and key_text not in combined.parameter_hints:
                    combined.parameter_hints.append(key_text)
            return combined
        if node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left and right:
                target = node_text(left, source)
                value = self._expression(
                    right, environment, source_file, symbol, stack, uncertain, branch_guarded
                )
                is_augmented = any(
                    not child.is_named and node_text(child, source) != "="
                    for child in node.children
                )
                if is_augmented:
                    value = combine([environment.get(target, Value()), value])
                environment[target] = value
                return value
        if node.type == "augmented_assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left and right:
                target = node_text(left, source)
                right_value = self._expression(
                    right, environment, source_file, symbol, stack, uncertain, branch_guarded
                )
                value = combine([environment.get(target, Value()), right_value])
                environment[target] = value
                return value
        if node.type in {"anonymous_function", "arrow_function"}:
            return self._closure(
                node, environment, source_file, symbol, stack, uncertain, branch_guarded
            )
        if node.type == "print_intrinsic":
            values = [
                self._expression(
                    child, environment, source_file, symbol, stack, uncertain, branch_guarded
                )
                for child in node.named_children
            ]
            self._sink(
                node, source_file, symbol, "CWE-79", combine(values), uncertain, branch_guarded
            )
            return Value()
        if node.type in {
            "method_invocation",
            "function_call_expression",
            "member_call_expression",
            "nullsafe_member_call_expression",
            "scoped_call_expression",
        }:
            return self._call(
                node, environment, source_file, symbol, stack, uncertain, branch_guarded
            )
        if node.type == "eval_expression":
            self._diagnose(node, source_file, "Dynamic eval semantics are unresolved")
            return Value(incomplete=True)
        if node.type in {
            "include_expression",
            "require_expression",
            "include_once_expression",
            "require_once_expression",
        }:
            values = [
                self._expression(
                    child, environment, source_file, symbol, stack, uncertain, branch_guarded
                )
                for child in node.named_children
            ]
            value = combine(values)
            self._sink(node, source_file, symbol, "CWE-22", value, True, branch_guarded)
            return value
        return combine(
            [
                self._expression(
                    child, environment, source_file, symbol, stack, uncertain, branch_guarded
                )
                for child in node.named_children
            ]
        )

    def _closure(
        self,
        node: Node,
        environment: dict[str, Value],
        source_file: SourceFile,
        symbol: str,
        stack: tuple[str, ...],
        uncertain: bool,
        branch_guarded: bool = False,
        seeded_params: list[Value] | None = None,
    ) -> Value:
        """Analyze a closure or arrow function body without tainting the callback object."""
        source = source_file.source
        if node.type == "arrow_function":
            closure_env = environment.copy()
        else:
            closure_env = {}
            for child in node.named_children:
                if child.type == "anonymous_function_use_clause":
                    for item in child.named_children:
                        var_node = (
                            item
                            if item.type == "variable_name"
                            else next(
                                (sub for sub in item.named_children if sub.type == "variable_name"),
                                None,
                            )
                        )
                        if var_node is not None:
                            var_name = node_text(var_node, source)
                            if var_name in environment:
                                closure_env[var_name] = environment[var_name]
        parameters = node.child_by_field_name("parameters")
        if parameters is not None:
            param_index = 0
            for parameter in parameters.named_children:
                param_name = parameter.child_by_field_name("name")
                if param_name is not None:
                    seeded = (
                        seeded_params[param_index]
                        if seeded_params and param_index < len(seeded_params)
                        else Value()
                    )
                    closure_env[node_text(param_name, source)] = seeded
                    param_index += 1
        body = node.child_by_field_name("body")
        if body is not None:
            if node.type == "arrow_function":
                self._expression(
                    body, closure_env, source_file, symbol, stack, uncertain, branch_guarded
                )
            else:
                self._statement(
                    body, closure_env, source_file, symbol, stack, uncertain, branch_guarded
                )
        return Value()

    def _call_name(self, node: Node, source: bytes) -> tuple[str, str | None]:
        """Read a call target from AST fields, including Java receivers."""
        if node.type == "method_invocation":
            name = node.child_by_field_name("name")
            obj = node.child_by_field_name("object")
            return (
                node_text(name, source) if name else "",
                node_text(obj, source) if obj else None,
            )
        function = node.child_by_field_name("function") or node.child_by_field_name("name")
        receiver = node.child_by_field_name("object") or node.child_by_field_name("scope")
        return (
            node_text(function, source) if function else "",
            node_text(receiver, source) if receiver else None,
        )

    def _resolve_call(
        self,
        name: str,
        receiver: str | None,
        source_file: SourceFile,
        caller_symbol: str,
        arity: int,
        call_type: str,
    ) -> list[FunctionDef]:
        """Resolve a call through the selected language strategy."""
        return self.semantics.resolve_call(
            name, receiver, source_file, caller_symbol, arity, call_type
        )

    def _call(
        self,
        node: Node,
        environment: dict[str, Value],
        source_file: SourceFile,
        symbol: str,
        stack: tuple[str, ...],
        uncertain: bool,
        branch_guarded: bool = False,
    ) -> Value:
        """Propagate taint through real calls and record matching sinks."""
        source = source_file.source
        name, receiver = self._call_name(node, source)
        arguments_node = node.child_by_field_name("arguments")
        arguments = (
            [
                self._expression(
                    child, environment, source_file, symbol, stack, uncertain, branch_guarded
                )
                for child in arguments_node.named_children
            ]
            if arguments_node
            else []
        )
        if (
            self.view.language == "php"
            and not receiver
            and name.lower() == "preg_replace_callback"
            and arguments_node is not None
            and len(arguments) >= 3
            and arguments[2].sources
        ):
            raw_args = list(arguments_node.named_children)
            if len(raw_args) >= 2:
                cb_arg = raw_args[1]
                cb_expr = cb_arg.named_children[-1] if cb_arg.type == "argument" and cb_arg.named_children else cb_arg
                if cb_expr.type in {
                    "anonymous_function",
                    "anonymous_function_creation_expression",
                    "arrow_function",
                }:
                    self._closure(
                        cb_expr,
                        environment,
                        source_file,
                        symbol,
                        stack,
                        uncertain,
                        branch_guarded,
                        seeded_params=[arguments[2]],
                    )
        source_value = self.semantics.source_call(name, receiver, node, source_file, self._location)
        if source_value is not None:
            return source_value
        if (
            self.view.language == "php"
            and not receiver
            and name.lower() == "extract"
            and arguments
        ):
            if arguments[0].sources:
                step = self._location(node, source_file, "call")
                extracted = arguments[0].with_step(step)
                arg_texts = (
                    [node_text(child, source) for child in arguments_node.named_children]
                    if arguments_node
                    else []
                )
                skip_existing = len(arg_texts) >= 2 and "EXTR_SKIP" in arg_texts[1]
                if not skip_existing:
                    for key in [
                        k
                        for k, val in environment.items()
                        if k != _EXTRACTED_ENV_KEY and not val.sources
                    ]:
                        del environment[key]
                environment[_EXTRACTED_ENV_KEY] = combine(
                    [environment.get(_EXTRACTED_ENV_KEY, Value()), extracted]
                )
            return Value()
        evaluate_call = getattr(self.semantics, "evaluate_call", None)
        if callable(evaluate_call):
            arg_texts = (
                [node_text(child, source) for child in arguments_node.named_children]
                if arguments_node
                else []
            )
            modeled = evaluate_call(name, receiver, arguments, node.type, arg_texts)
            if modeled is not None:
                return modeled
        sanitizer = self.semantics.sanitizer(name)
        if sanitizer and arguments:
            value = combine(arguments)
            value.sanitized.add(sanitizer)
            return value
        is_passthrough = getattr(self.semantics, "is_passthrough", None)
        if callable(is_passthrough) and not receiver and is_passthrough(name):
            return combine(arguments)
        cwe = self.semantics.sink_cwe(name, receiver, node.type)
        if cwe:
            self._sink(
                node, source_file, symbol, cwe, combine(arguments), uncertain, branch_guarded
            )
        qualified = f"{receiver}.{name}" if receiver else name
        definitions = self._resolve_call(
            name, receiver, source_file, symbol, len(arguments), node.type
        )
        if len(definitions) > 1:
            self._diagnose(node, source_file, f"Ambiguous call: {qualified}")
            joined = combine(arguments)
            joined.incomplete = True
            return joined
        if definitions:
            step = self._location(node, source_file, "call")
            passed = [
                argument.with_step(step) if argument.sources else argument for argument in arguments
            ]
            return self._function(definitions[0], passed, stack, uncertain, branch_guarded)
        if not cwe and any(argument.sources for argument in arguments):
            self._diagnose(node, source_file, f"Unresolved call with tainted input: {qualified}")
            step = self._location(node, source_file, "call")
            joined = combine(
                [
                    argument.with_step(step) if argument.sources else argument
                    for argument in arguments
                ]
            )
            joined.incomplete = True
            return joined
        return Value()

    def _sink(
        self,
        node: Node,
        source_file: SourceFile,
        symbol: str,
        cwe: str,
        value: Value,
        uncertain: bool,
        branch_guarded: bool = False,
    ) -> None:
        """Emit a candidate only when a real source reaches a recognized sink."""
        if not value.sources:
            return
        if cwe == "CWE-79":
            prefix = source_file.source[: node.start_byte].decode("utf-8", errors="replace").lower()
            sink_text = node_text(node, source_file.source).lower()
            inside_script = (
                prefix.rfind("<script") > prefix.rfind("</script") or "<script" in sink_text
            )
            if "CWE-79" in value.sanitized and not inside_script:
                return
        elif cwe in value.sanitized:
            return
        location = self._location(node, source_file, "sink")
        truly_incomplete = uncertain or value.incomplete
        is_branch_guarded = branch_guarded or value.branch_guarded
        incomplete = truly_incomplete or is_branch_guarded
        if truly_incomplete:
            unresolved = [{"reason": "unresolved_call_or_limit", **location}]
        elif is_branch_guarded:
            unresolved = [{"reason": "conditional_branch_guard", **location}]
        else:
            unresolved = []
        entry_context_fn = getattr(self.semantics, "entry_context", None)
        entry_context = None
        if callable(entry_context_fn):
            sink_expr = str(location.get("expression") or "")
            step_exprs = [str(step.get("expression") or "") for step in reversed(value.steps)]

            def _hint_rank(item: tuple[int, str]) -> tuple[int, int]:
                idx, hint = item
                if hint and (f"${hint}" in sink_expr or hint in sink_expr):
                    return (0, idx)
                for step_pos, expr in enumerate(step_exprs, 1):
                    if hint and (f"${hint}" in expr or hint in expr):
                        return (step_pos, idx)
                return (len(step_exprs) + 1, idx)

            ranked_hints = [
                hint for _, hint in sorted(enumerate(value.parameter_hints), key=_hint_rank)
            ]
            try:
                entry_context = entry_context_fn(value.sources, ranked_hints)
            except TypeError:
                entry_context = entry_context_fn(value.sources)
        self.result.findings.append(
            Finding(
                language=self.view.language,
                anchor={
                    "file_path": source_file.relative_path,
                    "start_line": location["line"],
                    "end_line": node.end_point.row + 1,
                    "symbol": symbol,
                    "granularity": "sink",
                },
                cwe_hypotheses=[{"cwe": cwe, "score": None, "score_type": None}],
                analysis_status="incomplete" if incomplete else "suspected",
                signals=[
                    {
                        "backend_id": f"{self.view.language}-static",
                        "kind": "static",
                        "score": None,
                        "score_type": None,
                        "calibrated": False,
                    }
                ],
                evidence=[*value.sources, location],
                paths=[{"steps": [*value.steps, location], "complete": not incomplete}],
                unresolved=unresolved,
                entry_context=entry_context,
                provenance=[
                    {
                        "backend_id": f"{self.view.language}-static",
                        "backend_version": "0.1.0",
                        "rule_id": f"{self.view.language}-{cwe.lower()}",
                        "model_id": None,
                    }
                ],
            )
        )
