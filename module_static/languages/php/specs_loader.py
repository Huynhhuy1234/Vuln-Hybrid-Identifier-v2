"""Declarative JSON specification loader for PHP/framework SAST rules."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

SPECS_DIR = Path(__file__).parent / "specs"


@dataclass(frozen=True)
class PhpRuleSpec:
    """Merged PHP core and framework dataflow specification."""

    input_superglobals: frozenset[str]
    server_source_keys: frozenset[str]
    rest_source_methods: frozenset[str]
    sanitizers: dict[str, str]
    passthrough_functions: frozenset[str]
    non_propagating_calls: frozenset[str]
    function_sinks: dict[str, str]
    member_sinks: dict[str, str]
    wp_filter_entrypoints: dict[str, dict[str, Any]]
    wp_shortcode_entrypoint: dict[str, Any]
    wp_block_entrypoint: dict[str, Any]
    supported_cwes: tuple[str, ...]


@lru_cache(maxsize=4)
def load_php_specs(specs_dir: Path = SPECS_DIR) -> PhpRuleSpec:
    """Load and merge all JSON spec files under `specs_dir` deterministically."""
    input_superglobals: set[str] = set()
    server_source_keys: set[str] = set()
    rest_source_methods: set[str] = set()
    sanitizers: dict[str, str] = {}
    passthrough_functions: set[str] = set()
    non_propagating_calls: set[str] = set()
    function_sinks: dict[str, str] = {}
    member_sinks: dict[str, str] = {}
    wp_filter_entrypoints: dict[str, dict[str, Any]] = {}
    wp_shortcode_entrypoint: dict[str, Any] = {}
    wp_block_entrypoint: dict[str, Any] = {}
    cwes: set[str] = {"CWE-79", "CWE-89", "CWE-78", "CWE-22"}

    for spec_path in sorted(specs_dir.glob("*.json")):
        payload = json.loads(spec_path.read_text(encoding="utf-8"))
        input_superglobals.update(payload.get("input_superglobals", ()))
        server_source_keys.update(payload.get("server_source_keys", ()))
        rest_source_methods.update(payload.get("rest_source_methods", ()))
        sanitizers.update(payload.get("sanitizers", {}))
        passthrough_functions.update(payload.get("passthrough_functions", ()))
        non_propagating_calls.update(payload.get("non_propagating_calls", ()))
        for cwe, names in payload.get("function_sinks", {}).items():
            cwes.add(cwe)
            for name in names:
                function_sinks[name] = cwe
        for cwe, names in payload.get("member_sinks", {}).items():
            cwes.add(cwe)
            for name in names:
                member_sinks[name] = cwe
        wp_hooks = payload.get("wp_hook_entrypoints", {})
        wp_filter_entrypoints.update(wp_hooks.get("filters", {}))
        if "shortcodes" in wp_hooks:
            wp_shortcode_entrypoint = dict(wp_hooks["shortcodes"])
        if "block_render_callbacks" in wp_hooks:
            wp_block_entrypoint = dict(wp_hooks["block_render_callbacks"])

    return PhpRuleSpec(
        input_superglobals=frozenset(input_superglobals),
        server_source_keys=frozenset(server_source_keys),
        rest_source_methods=frozenset(rest_source_methods),
        sanitizers=sanitizers,
        passthrough_functions=frozenset(passthrough_functions),
        non_propagating_calls=frozenset(non_propagating_calls),
        function_sinks=function_sinks,
        member_sinks=member_sinks,
        wp_filter_entrypoints=wp_filter_entrypoints,
        wp_shortcode_entrypoint=wp_shortcode_entrypoint,
        wp_block_entrypoint=wp_block_entrypoint,
        supported_cwes=tuple(sorted(cwes)),
    )
