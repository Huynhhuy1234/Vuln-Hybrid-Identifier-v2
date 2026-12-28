"""Tests for config-driven PHP specs, WordPress entrypoints, and AST pattern rules."""

from __future__ import annotations

from pathlib import Path

from module_static.orchestrator import scan_project


def _scan_php(tmp_path: Path, files: dict[str, str]) -> dict:
    for rel, content in files.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return scan_project(tmp_path, sast_only=True)


def test_config_driven_multi_cwe_dataflow_sinks(tmp_path: Path) -> None:
    """Declarative PHP/WP specs detect CWE-94, CWE-502, CWE-601, and CWE-918 without engine bloat."""
    report = _scan_php(
        tmp_path,
        {
            "vuln.php": """<?php
function handle() {
    $a = $_GET['code'];
    eval($a);
    $b = $_POST['payload'];
    unserialize($b);
    $c = $_GET['next'];
    wp_redirect($c);
    $d = $_GET['url'];
    wp_remote_get($d);
}
"""
        },
    )
    cwes = {h["cwe"] for c in report["candidates"] for h in c["cwe_hypotheses"]}
    assert {"CWE-94", "CWE-502", "CWE-601", "CWE-918"}.issubset(cwes)


def test_wp_shortcode_entrypoint_taints_content_and_atts(tmp_path: Path) -> None:
    """Callbacks registered via add_shortcode receive tainted $atts and $content."""
    report = _scan_php(
        tmp_path,
        {
            "plugin.php": """<?php
add_shortcode('demo', 'demo_shortcode');
function demo_shortcode($atts, $content) {
    $file = $atts['file'];
    return file_get_contents($file);
}
"""
        },
    )
    cwes = {h["cwe"] for c in report["candidates"] for h in c["cwe_hypotheses"]}
    assert "CWE-22" in cwes


def test_cwe22_prefix_bypass_pattern_and_safe_variant(tmp_path: Path) -> None:
    """Flag strncmp prefix check missing DIRECTORY_SEPARATOR; ignore safe variant with separator."""
    vuln = _scan_php(
        tmp_path / "vuln",
        {
            "bad.php": """<?php
function read_upload($rel) {
    $baseDir = realpath('/var/uploads');
    $filePath = realpath(path_join($baseDir, $rel));
    if (false === $filePath || 0 !== strncmp($baseDir, $filePath, strlen($baseDir))) {
        return '';
    }
    return file_get_contents($filePath);
}
"""
        },
    )
    vuln_rules = {p.get("rule_id") for c in vuln["candidates"] for p in c.get("provenance", [])}
    assert "php-pattern:cwe22-prefix-bypass" in vuln_rules

    safe = _scan_php(
        tmp_path / "safe",
        {
            "good.php": """<?php
function read_upload($rel) {
    $baseDir = realpath('/var/uploads');
    $baseDir .= DIRECTORY_SEPARATOR;
    $filePath = realpath(path_join($baseDir, $rel));
    if (false === $filePath || 0 !== strncmp($baseDir, $filePath, strlen($baseDir))) {
        return '';
    }
    return file_get_contents($filePath);
}
"""
        },
    )
    safe_rules = {p.get("rule_id") for c in safe["candidates"] for p in c.get("provenance", [])}
    assert "php-pattern:cwe22-prefix-bypass" not in safe_rules


def test_wp_kses_bypass_and_unbounded_loop_and_backref_patterns(tmp_path: Path) -> None:
    """Detect KSES bypass, preg_replace backreference injection, unbounded range loop, and raw key."""
    report = _scan_php(
        tmp_path,
        {
            "sample.php": """<?php
add_filter('pre_comment_content', 'before_protect', -1000);
add_filter('pre_comment_content', 'after_protect', 1000);

function add_class($tag, $class) {
    return preg_replace('/(class=")(.*?)(")/i', '$1$2 ' . $class . '$3', $tag, 1);
}

function parse_ranges($raw) {
    $parts = explode(',', $raw);
    $out = array();
    foreach ($parts as $v) {
        list($from, $to) = explode('-', $v, 2);
        for ($i = $from; $i <= $to; $i++) {
            array_push($out, $i);
        }
    }
    return $out;
}

function build_atts($args) {
    $s = '';
    foreach ($args as $key => $value) {
        $s .= sprintf(" %s=\\"%s\\"", $key, esc_attr($value));
    }
    return $s;
}
"""
        },
    )
    rules = {p.get("rule_id") for c in report["candidates"] for p in c.get("provenance", [])}
    assert "php-pattern:cwe79-wp-kses-bypass" in rules
    assert "php-pattern:cwe116-preg-replace-backref" in rules
    assert "php-pattern:cwe400-unbounded-range-loop" in rules
    assert "php-pattern:cwe74-shortcode-key-injection" in rules


def test_ast_ngram_v3_extracts_semantic_tokens() -> None:
    """v3 schema preserves security-relevant calls, member calls, superglobals, casts, and stmts."""
    from module_static.ml.features.ast_ngrams import (
        FEATURE_SCHEMA_VERSION,
        FEATURE_SCHEMA_VERSION_V3,
        extract_features_for_schema,
    )

    snippet = """<?php
function demo($wpdb) {
    $x = $_GET['id'];
    $y = (int) $x;
    $wpdb->query($y);
    echo htmlspecialchars($x);
}
"""
    v2 = extract_features_for_schema(snippet, "php", FEATURE_SCHEMA_VERSION)
    v3 = extract_features_for_schema(snippet, "php", FEATURE_SCHEMA_VERSION_V3)
    assert "call:htmlspecialchars" not in v2
    assert "src:$_GET" in v3
    assert "call:htmlspecialchars" in v3
    assert "mcall:query" in v3
    assert "stmt:echo" in v3
    assert "cast:int" in v3


def test_shortcode_return_emits_cwe79_and_respects_escaping(tmp_path: Path) -> None:
    """WordPress shortcode callbacks returning unsanitized attributes emit CWE-79; escaped returns do not."""
    report = _scan_php(
        tmp_path,
        {
            "plugin.php": """<?php
add_shortcode('bad_sc', 'render_bad_sc');
add_shortcode('good_sc', 'render_good_sc');

function render_bad_sc($atts) {
    $atts = shortcode_atts(array('cls' => ''), $atts);
    return '<div class="' . $atts['cls'] . '">hi</div>';
}

function render_good_sc($atts) {
    $atts = shortcode_atts(array('cls' => ''), $atts);
    return '<div class="' . esc_attr($atts['cls']) . '">hi</div>';
}
"""
        },
    )
    cwe79 = [
        c
        for c in report["candidates"]
        if any(h["cwe"] == "CWE-79" for h in c["cwe_hypotheses"])
    ]
    symbols = {c["anchor"]["symbol"] for c in cwe79}
    assert "render_bad_sc" in symbols
    assert "render_good_sc" not in symbols


def test_files_tmp_name_file_get_contents_flows_to_cwe502_without_cwe22_fp(tmp_path: Path) -> None:
    """Reading $_FILES[...]['tmp_name'] propagates content taint to unserialize (CWE-502) without CWE-22 FP."""
    report = _scan_php(
        tmp_path,
        {
            "upload.php": """<?php
function import_settings() {
    $raw = file_get_contents($_FILES['cfg']['tmp_name']);
    $obj = unserialize($raw);
    return $obj;
}

function read_user_path() {
    return file_get_contents($_GET['path']);
}
"""
        },
    )
    by_sym_cwe = {
        (c["anchor"]["symbol"], h["cwe"])
        for c in report["candidates"]
        for h in c["cwe_hypotheses"]
    }
    assert ("import_settings", "CWE-502") in by_sym_cwe
    assert ("import_settings", "CWE-22") not in by_sym_cwe
    assert ("read_user_path", "CWE-22") in by_sym_cwe


def test_v4_sink_slicer_skips_benign_getters_and_slices_dynamic_sinks() -> None:
    """Sink-driven slicer skips sinkless getters and extracts compact slices + v4 context tokens."""
    from module_static.ml.features.ast_ngrams import (
        FEATURE_SCHEMA_VERSION_V4,
        extract_features_for_schema,
    )
    from module_static.ml.slicer import extract_php_sink_slices

    getter = "<?php\nfunction getVersion() {\n    return $this->version;\n}\n"
    assert extract_php_sink_slices(getter) == []

    handler = """<?php
function handle_req($atts) {
    $unrelated = 1 + 2;
    $msg = $_GET['q'];
    $out = '<div class="' . $msg . '">hi</div>';
    echo $out;
}
"""
    slices = extract_php_sink_slices(handler, base_line=1)
    assert len(slices) == 1
    assert "$unrelated" not in slices[0].source
    assert "$msg" in slices[0].source
    assert "echo $out;" in slices[0].source
    feats = extract_features_for_schema(slices[0].source, "php", FEATURE_SCHEMA_VERSION_V4)
    assert "src:$_GET" in feats
    assert "stmt:echo" in feats
    assert "ctx:no_sanitizer" in feats



