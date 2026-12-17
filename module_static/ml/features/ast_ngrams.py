"""Versioned Tree-sitter node-type and semantic token n-grams for method-level classification."""

from __future__ import annotations

import re
import threading
from collections import Counter

from module_static.languages.index import descendants, node_text

FEATURE_SCHEMA_VERSION = "ast-node-ngram-v2"
FEATURE_SCHEMA_VERSION_V3 = "ast-node-ngram-v3"
SUPPORTED_FEATURE_SCHEMAS = frozenset({FEATURE_SCHEMA_VERSION, FEATURE_SCHEMA_VERSION_V3})

_PHP_SUPERGLOBALS = frozenset({"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER", "$_FILES"})
_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")
_THREAD_LOCAL = threading.local()


def _get_plugin_and_parser(language: str):
    """Return a cached thread-local (plugin, parser) pair for fast repeated extraction."""
    cache = getattr(_THREAD_LOCAL, "parsers", None)
    if cache is None:
        cache = {}
        _THREAD_LOCAL.parsers = cache
    pair = cache.get(language)
    if pair is None:
        from module_static.registry import LanguageRegistry

        plugin = LanguageRegistry.discover().get(language)
        pair = (plugin, plugin.create_parser())
        cache[language] = pair
    return pair


def extract_features(source: str, language: str) -> str:
    """Return deterministic 1–3 gram AST node-type tokens (v2 schema)."""
    return extract_features_with_status(source, language)[0]


def extract_features_with_status(source: str, language: str) -> tuple[str, bool]:
    """Extract v2 AST node-type n-grams and report Tree-sitter syntax errors."""
    plugin, parser = _get_plugin_and_parser(language)
    parsed_source = plugin.prepare_ml_source(source)
    tree = parser.parse(parsed_source.encode("utf-8"))
    types = [
        node.type
        for node in descendants(tree.root_node)
        if node.type not in {"comment", "text", "text_interpolation"}
    ]
    counts: Counter[str] = Counter()
    for size in (1, 2, 3):
        for offset in range(len(types) - size + 1):
            counts[f"n{size}:{'>'.join(types[offset : offset + size])}"] += 1
    # CountVectorizer tokenizes by spaces; repeating a token preserves count.
    return " ".join(token for token in sorted(counts) for _ in range(counts[token])), (
        tree.root_node.has_error
    )


def extract_features_v3(source: str, language: str) -> str:
    """Return deterministic AST node-type 1–3 grams plus semantic API/source/sink tokens (v3)."""
    return extract_features_v3_with_status(source, language)[0]


def extract_features_v3_with_status(source: str, language: str) -> tuple[str, bool]:
    """Extract v3 AST + semantic tokens (calls, member calls, superglobals, casts, stmts)."""
    plugin, parser = _get_plugin_and_parser(language)
    parsed_source = plugin.prepare_ml_source(source)
    encoded = parsed_source.encode("utf-8")
    tree = parser.parse(encoded)
    all_nodes = list(descendants(tree.root_node))
    types = [
        node.type
        for node in all_nodes
        if node.type not in {"comment", "text", "text_interpolation"}
    ]
    counts: Counter[str] = Counter()
    for size in (1, 2, 3):
        for offset in range(len(types) - size + 1):
            counts[f"n{size}:{'>'.join(types[offset : offset + size])}"] += 1

    # Semantic tokens: preserve security-relevant API names, superglobals, casts, and key stmts.
    for node in all_nodes:
        ntype = node.type
        if ntype == "variable_name":
            text = node_text(node, encoded)
            if text in _PHP_SUPERGLOBALS:
                counts[f"src:{text}"] += 1
        elif ntype == "function_call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None:
                name = node_text(fn, encoded).lstrip("\\").rsplit("\\", 1)[-1].lower()
                if _IDENT_RE.fullmatch(name):
                    counts[f"call:{name}"] += 1
        elif ntype in {
            "member_call_expression",
            "nullsafe_member_call_expression",
            "scoped_call_expression",
        }:
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                name = node_text(name_node, encoded).lower()
                if _IDENT_RE.fullmatch(name):
                    counts[f"mcall:{name}"] += 1
        elif ntype == "echo_statement":
            counts["stmt:echo"] += 1
        elif ntype in {"include_expression", "include_once_expression"}:
            counts["stmt:include"] += 1
        elif ntype in {"require_expression", "require_once_expression"}:
            counts["stmt:require"] += 1
        elif ntype == "shell_command_expression":
            counts["stmt:shell_backtick"] += 1
        elif ntype == "cast_expression":
            cast_type = node.child_by_field_name("type")
            if cast_type is not None:
                cname = node_text(cast_type, encoded).strip().lower()
                if _IDENT_RE.fullmatch(cname):
                    counts[f"cast:{cname}"] += 1

    return " ".join(token for token in sorted(counts) for _ in range(counts[token])), (
        tree.root_node.has_error
    )


def extract_features_for_schema(source: str, language: str, schema_version: str) -> str:
    """Dispatch feature extraction based on the model's declared `feature_schema_version`."""
    if schema_version == FEATURE_SCHEMA_VERSION_V3:
        return extract_features_v3(source, language)
    if schema_version == FEATURE_SCHEMA_VERSION:
        return extract_features(source, language)
    raise ValueError(f"Unsupported feature schema: {schema_version}")
