"""Versioned Tree-sitter node-type n-grams for method-level classification."""

from __future__ import annotations

from collections import Counter

from module_static.languages.index import _parser, descendants

FEATURE_SCHEMA_VERSION = "ast-node-ngram-v2"


def extract_features(source: str, language: str) -> str:
    """Return deterministic 1–3 gram tokens from a method/function snippet."""

    return extract_features_with_status(source, language)[0]


def extract_features_with_status(source: str, language: str) -> tuple[str, bool]:
    """Extract features and report Tree-sitter syntax errors."""
    
    from module_static.registry import LanguageRegistry

    plugin = LanguageRegistry.discover().get(language)
    parsed_source = plugin.prepare_ml_source(source)
    tree = _parser(language).parse(parsed_source.encode("utf-8"))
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
