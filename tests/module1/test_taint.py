"""Cross-file interprocedural SAST smoke tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from module_static.languages.index import build_index
from module_static.languages.taint import TaintAnalyzer

FIXTURES = Path(__file__).parent / "fixtures"


def _scan(language: str, extension: str) -> list:
    """Analyze a fresh project view for one fixture language."""
    root = FIXTURES / language
    view = build_index(root, list(root.glob(f"*{extension}")), language)
    return TaintAnalyzer(view).analyze().findings


def test_java_cross_file_command_taint() -> None:
    """A source in A flows through B to the command sink in C."""
    findings = _scan("java", ".java")
    assert any(item.anchor["file_path"] == "C.java" for item in findings)
    assert any(item.cwe_hypotheses[0]["cwe"] == "CWE-78" for item in findings)


def test_php_cross_file_command_taint() -> None:
    """PHP global input flows through a helper to another file's sink."""
    findings = _scan("php", ".php")
    assert any(item.anchor["file_path"] == "c.php" for item in findings)
    assert any(item.cwe_hypotheses[0]["cwe"] == "CWE-78" for item in findings)


@pytest.mark.parametrize(
    ("language", "extension", "sink", "cwe"),
    [
        ("java", ".java", "response.getWriter().print(x);", "CWE-79"),
        ("java", ".java", "stmt.executeQuery(x);", "CWE-89"),
        ("java", ".java", "Runtime.getRuntime().exec(x);", "CWE-78"),
        ("java", ".java", "Files.readString(x);", "CWE-22"),
        ("php", ".php", "echo $x;", "CWE-79"),
        ("php", ".php", "mysqli_query($db, $x);", "CWE-89"),
        ("php", ".php", "system($x);", "CWE-78"),
        ("php", ".php", "file_get_contents($x);", "CWE-22"),
    ],
)
def test_cwe_positive_negative_uncertain(
    tmp_path: Path, language: str, extension: str, sink: str, cwe: str
) -> None:
    """Each CWE has a positive, safe, and branch-uncertain fixture."""
    source = 'request.getParameter("x")' if language == "java" else "$_GET['x']"
    assignment = f"String x = {source};" if language == "java" else f"$x = {source};"
    safe = 'String x = "safe";' if language == "java" else '$x = "safe";'

    def run(statement: str, body: str) -> list:
        """Write and analyze a new temporary synthetic project."""
        if language == "java":
            code = f"class Sample {{ void run(Request request) {{ {statement} {body} }} }}"
        else:
            code = f"<?php function run() {{ {statement} {body} }}"
        path = tmp_path / f"sample{extension}"
        path.write_text(code, encoding="utf-8")
        view = build_index(tmp_path, [path], language)
        return TaintAnalyzer(view).analyze().findings

    findings = run(assignment, sink)
    assert any(item.cwe_hypotheses[0]["cwe"] == cwe for item in findings)
    assert not run(safe, sink)
    uncertain = run(assignment, f"if (true) {{ {sink} }}")
    assert any(item.analysis_status == "incomplete" for item in uncertain)


@pytest.mark.parametrize(
    ("language", "extension", "sink", "cwe"),
    [
        ("java", ".java", "response.getWriter().print(value);", "CWE-79"),
        ("java", ".java", "stmt.executeQuery(value);", "CWE-89"),
        ("java", ".java", "Runtime.getRuntime().exec(value);", "CWE-78"),
        ("java", ".java", "Files.readString(value);", "CWE-22"),
        ("php", ".php", "echo $value;", "CWE-79"),
        ("php", ".php", "mysqli_query($db, $value);", "CWE-89"),
        ("php", ".php", "system($value);", "CWE-78"),
        ("php", ".php", "file_get_contents($value);", "CWE-22"),
    ],
)
def test_each_cwe_crosses_three_files(
    tmp_path: Path, language: str, extension: str, sink: str, cwe: str
) -> None:
    """Source, helper, and sink are resolved across three source files."""
    if language == "java":
        files = {
            "A.java": 'class A { void go(Request request) { B.help(request.getParameter("x")); } }',
            "B.java": "class B { static void help(String value) { C.sink(value); } }",
            "C.java": f"class C {{ static void sink(String value) {{ {sink} }} }}",
        }
    else:
        files = {
            "a.php": "<?php require 'b.php'; function go() { help($_GET['x']); }",
            "b.php": "<?php require 'c.php'; function help($value) { sink($value); }",
            "c.php": f"<?php function sink($value) {{ {sink} }}",
        }
    for name, content in files.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    view = build_index(tmp_path, list(tmp_path.glob(f"*{extension}")), language)
    findings = TaintAnalyzer(view).analyze().findings
    assert any(item.cwe_hypotheses[0]["cwe"] == cwe for item in findings)
    assert any(len(item.paths[0]["steps"]) >= 4 for item in findings)


def test_php_unincluded_function_is_not_connected(tmp_path: Path) -> None:
    """A same-named function in an unlinked file cannot complete a PHP path."""
    (tmp_path / "a.php").write_text("<?php function go() { helper($_GET['x']); }", encoding="utf-8")
    (tmp_path / "b.php").write_text(
        "<?php function helper($value) { system($value); }", encoding="utf-8"
    )
    view = build_index(tmp_path, list(tmp_path.glob("*.php")), "php")
    result = TaintAnalyzer(view).analyze()
    assert not result.findings
    assert any("Unresolved call" in item.reason for item in result.diagnostics)


def test_php_contextual_html_sanitizer(tmp_path: Path) -> None:
    """HTML encoding suppresses only the modeled HTML echo sink."""
    path = tmp_path / "safe.php"
    path.write_text(
        "<?php function run() { $x = htmlspecialchars($_GET['x']); echo $x; }",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    assert not TaintAnalyzer(view).analyze().findings


def test_php_html_sanitizer_does_not_clear_script_context(tmp_path: Path) -> None:
    """HTML escaping alone does not prove a JavaScript string safe."""
    path = tmp_path / "script.php"
    path.write_text(
        "<script><?php function run() { $x = htmlspecialchars($_GET['x']); echo $x; } ?></script>",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    assert TaintAnalyzer(view).analyze().findings


def test_php_dynamic_include_diagnostic(tmp_path: Path) -> None:
    """Dynamic includes are visible limitations rather than safe paths."""
    path = tmp_path / "dynamic.php"
    path.write_text("<?php include $_GET['file'];", encoding="utf-8")
    view = build_index(tmp_path, [path], "php")
    assert any("Dynamic include" in item.reason for item in view.diagnostics)


def test_branch_taint_after_join_is_incomplete(tmp_path: Path) -> None:
    """A source introduced on one branch cannot yield a complete path."""
    path = tmp_path / "branch.php"
    path.write_text(
        "<?php function run() { if (true) { $x = $_GET['x']; } system($x); }",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    findings = TaintAnalyzer(view).analyze().findings
    assert findings and findings[0].analysis_status == "incomplete"
    assert findings[0].paths[0]["complete"] is False


def test_return_value_requires_actual_return(tmp_path: Path) -> None:
    """Only an explicit return can carry taint into a caller's assignment."""
    path = tmp_path / "returns.php"
    path.write_text(
        "<?php function helper($x) { $y = $x; } "
        "function run() { $z = helper($_GET['x']); system($z); }",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    assert not TaintAnalyzer(view).analyze().findings
    path.write_text(
        "<?php function helper($x) { return $x; } "
        "function run() { $z = helper($_GET['x']); system($z); }",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    assert TaintAnalyzer(view).analyze().findings


def test_php_this_method_resolution(tmp_path: Path) -> None:
    """A `$this` call resolves the current class method without a global alias."""
    path = tmp_path / "handler.php"
    path.write_text(
        "<?php class Handler { function go() { $this->sink($_GET['x']); } "
        "function sink($value) { system($value); } }",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    findings = TaintAnalyzer(view).analyze().findings
    assert any(item.anchor["symbol"] == "Handler.sink" for item in findings)


def test_java_import_resolves_qualified_cross_package_call(tmp_path: Path) -> None:
    """An imported class carries taint to a method in another package."""
    app = tmp_path / "A.java"
    tool = tmp_path / "B.java"
    app.write_text(
        "package app; import tools.B; class A { void go(Request request) { "
        'B.sink(request.getParameter("x")); } }',
        encoding="utf-8",
    )
    tool.write_text(
        "package tools; class B { static void sink(String value) { "
        "Runtime.getRuntime().exec(value); } }",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [app, tool], "java")
    findings = TaintAnalyzer(view).analyze().findings
    assert any(item.anchor["symbol"] == "tools.B.sink" for item in findings)


def test_php_unrelated_namespace_is_not_resolved(tmp_path: Path) -> None:
    """An unqualified call cannot target a function in another namespace."""
    path = tmp_path / "namespaces.php"
    path.write_text(
        "<?php namespace One; function go() { helper($_GET['x']); } "
        "namespace Two; function helper($value) { system($value); }",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    assert not TaintAnalyzer(view).analyze().findings


def test_recursive_call_is_bounded(tmp_path: Path) -> None:
    """Recursion produces a diagnostic instead of infinite analysis."""
    path = tmp_path / "recursive.php"
    path.write_text(
        "<?php function loop($x) { loop($x); } function run() { loop($_GET['x']); }",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    result = TaintAnalyzer(view).analyze()
    assert any("Recursion" in item.reason for item in result.diagnostics)


def test_same_arity_overload_is_ambiguous(tmp_path: Path) -> None:
    """An unresolved overload cannot be presented as a proven call path."""
    path = tmp_path / "Ambiguous.java"
    path.write_text(
        "class Ambiguous { void go(Request request) { "
        'target(request.getParameter("x")); } '
        "void target(String x) { Runtime.getRuntime().exec(x); } "
        "void target(Object x) { Runtime.getRuntime().exec(x); } }",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "java")
    result = TaintAnalyzer(view).analyze()
    assert any("Ambiguous call" in item.reason for item in result.diagnostics)


def test_php_top_level_concat_short_echo_and_entry_context(tmp_path: Path) -> None:
    """Share top-level state, propagate `.=`, detect `<?=`, and record entry_context."""
    path = tmp_path / "view.php"
    path.write_text(
        "<?php\n$msg = 'Hello ';\n$msg .= $_GET['user'];\n?><span><?= $msg ?></span>",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    findings = TaintAnalyzer(view).analyze().findings
    assert len(findings) == 1
    assert findings[0].cwe_hypotheses[0]["cwe"] == "CWE-79"
    assert findings[0].entry_context == {
        "entry_type": "http",
        "method": "GET",
        "route": None,
        "parameter": "user",
        "basis": "direct superglobal usage",
    }


def test_php_passthrough_and_unresolved_call_preserve_taint(tmp_path: Path) -> None:
    """Keep clean taint across passthroughs and incomplete taint across unknown calls."""
    passthrough = tmp_path / "passthrough.php"
    passthrough.write_text(
        "<?php\n"
        "$name = sanitize_text_field(wp_unslash($_POST['name']));\n"
        "echo '<script>const n = \"' . $name . '\";</script>';\n",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [passthrough], "php")
    res_pass = TaintAnalyzer(view).analyze()
    assert len(res_pass.findings) == 1
    assert res_pass.findings[0].analysis_status == "suspected"
    assert not res_pass.diagnostics
    assert res_pass.findings[0].entry_context is not None
    assert res_pass.findings[0].entry_context["method"] == "POST"

    unknown = tmp_path / "unknown.php"
    unknown.write_text(
        "<?php\n$val = custom_mystery_transform($_REQUEST['payload']);\nsystem($val);\n",
        encoding="utf-8",
    )
    view_unknown = build_index(tmp_path, [unknown], "php")
    res_unknown = TaintAnalyzer(view_unknown).analyze()
    assert len(res_unknown.findings) == 1
    assert res_unknown.findings[0].analysis_status == "incomplete"
    assert res_unknown.findings[0].paths[0]["complete"] is False
    assert any("Unresolved call" in item.reason for item in res_unknown.diagnostics)


def test_php_non_xss_sanitizers_and_inline_script_escape_bypass(tmp_path: Path) -> None:
    """Suppress sanitized CWE-78/89/22 sinks while flagging HTML-escaped inline script."""
    safe = tmp_path / "safe_all.php"
    safe.write_text(
        "<?php\n"
        "system('ls ' . escapeshellarg($_GET['dir']));\n"
        "mysql_query('SELECT * FROM t WHERE id=' . absint($_GET['id']));\n"
        "readfile('/var/data/' . basename($_GET['file']));\n"
        "echo esc_html($_GET['title']);\n",
        encoding="utf-8",
    )
    view_safe = build_index(tmp_path, [safe], "php")
    assert not TaintAnalyzer(view_safe).analyze().findings

    script_bypass = tmp_path / "inline_script.php"
    script_bypass.write_text(
        "<?php echo '<script>let x = \"' . esc_html($_GET['x']) . '\";</script>';",
        encoding="utf-8",
    )
    view_bypass = build_index(tmp_path, [script_bypass], "php")
    assert len(TaintAnalyzer(view_bypass).analyze().findings) == 1


def test_wordpress_wpdb_prepare_sources_closures_nullsafe_and_includes(tmp_path: Path) -> None:
    """Cover WordPress `$wpdb`, REST/server/file sources, closures, `?->`, and `__DIR__`."""
    inc = tmp_path / "includes"
    inc.mkdir()
    (inc / "db.php").write_text(
        "<?php\n"
        "function run_wp_queries($wpdb, $req) {\n"
        "    $id = $req->get_param('id');\n"
        "    $safe = $wpdb->prepare('SELECT * FROM wp_users WHERE id = %d', $id);\n"
        "    $wpdb->get_row($safe);\n"
        "    $tbl = $req->get_param('tbl');\n"
        "    $bad = $wpdb->prepare('SELECT * FROM ' . $tbl . ' WHERE id = %d', 1);\n"
        "    $wpdb?->get_results($bad);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "plugin.php").write_text(
        "<?php\n"
        "require_once plugin_dir_path(__FILE__) . 'includes/db.php';\n"
        "add_action('rest_api_init', function() {\n"
        "    echo $_SERVER['HTTP_USER_AGENT'];\n"
        "    echo $_SERVER['SERVER_NAME'];\n"
        "});\n"
        "$uploaded = $_FILES['doc']['tmp_name'];\n"
        "add_action('init', fn() => readfile($uploaded));\n",
        encoding="utf-8",
    )
    files = [tmp_path / "plugin.php", inc / "db.php"]
    view = build_index(tmp_path, files, "php")
    result = TaintAnalyzer(view).analyze()
    assert not result.diagnostics
    cwes = [item.cwe_hypotheses[0]["cwe"] for item in result.findings]
    assert sorted(cwes) == ["CWE-22", "CWE-79", "CWE-89"]


def test_wpdb_prepare_requires_valid_placeholders_and_bound_args(tmp_path: Path) -> None:
    """`$wpdb->prepare()` only sanitizes CWE-89 with untainted query + valid placeholders."""
    safe = tmp_path / "safe_prepare.php"
    safe.write_text(
        "<?php\n"
        "function ok($wpdb, $req) {\n"
        "    $id = $req->get_param('id');\n"
        "    $col = $req->get_param('col');\n"
        "    $wpdb->get_row($wpdb->prepare('SELECT * FROM wp_users WHERE id = %d', $id));\n"
        "    $wpdb->get_row($wpdb->prepare('SELECT %i FROM wp_users', $col));\n"
        "}\n",
        encoding="utf-8",
    )
    assert not TaintAnalyzer(build_index(tmp_path, [safe], "php")).analyze().findings

    no_placeholder = tmp_path / "no_placeholder.php"
    no_placeholder.write_text(
        "<?php\n"
        "function bad($wpdb, $req) {\n"
        "    $id = $req->get_param('id');\n"
        "    $wpdb->get_row($wpdb->prepare('SELECT * FROM wp_users', $id));\n"
        "}\n",
        encoding="utf-8",
    )
    findings = TaintAnalyzer(build_index(tmp_path, [no_placeholder], "php")).analyze().findings
    assert len(findings) == 1
    assert findings[0].cwe_hypotheses[0]["cwe"] == "CWE-89"


def test_php_rest_route_entry_context_for_get_param(tmp_path: Path) -> None:
    """A `register_rest_route` callback gives `get_param` sources route, method and name."""
    path = tmp_path / "rest.php"
    path.write_text(
        "<?php\n"
        "function ns_register() {\n"
        "    register_rest_route('ns/v1', '/item', [\n"
        "        'methods' => 'GET',\n"
        "        'callback' => 'ns_item_handler',\n"
        "        'permission_callback' => '__return_true',\n"
        "    ]);\n"
        "}\n"
        "add_action('rest_api_init', 'ns_register');\n"
        "function ns_item_handler(WP_REST_Request $request) {\n"
        "    global $wpdb;\n"
        "    $id = $request->get_param('id');\n"
        '    return $wpdb->get_results("SELECT * FROM t WHERE id = " . $id);\n'
        "}\n",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    findings = TaintAnalyzer(view).analyze().findings
    assert len(findings) == 1
    context = findings[0].entry_context
    assert context["route"] == "/wp-json/ns/v1/item"
    assert context["method"] == "GET"
    assert context["parameter"] == "id"
    assert set(context) == {"entry_type", "method", "route", "parameter", "basis"}


def test_php_rest_route_request_superglobal_with_isset_guard(tmp_path: Path) -> None:
    """Multi-method routes map `$_REQUEST` to ANY and `isset` guards stay complete."""
    path = tmp_path / "any.php"
    path.write_text(
        "<?php\n"
        "add_action('rest_api_init', function () {\n"
        "    register_rest_route('ns/v1/', '//any', [\n"
        "        'methods' => ['GET', 'POST'],\n"
        "        'callback' => 'ns_any_handler',\n"
        "    ]);\n"
        "});\n"
        "function ns_any_handler($request) {\n"
        "    global $wpdb;\n"
        "    $item = isset($_REQUEST['item']) ? $_REQUEST['item'] : '';\n"
        "    $missing = empty($_REQUEST['item']);\n"
        '    return $wpdb->get_var("SELECT 1 FROM t WHERE n = \'" . $item . "\'");\n'
        "}\n",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    result = TaintAnalyzer(view).analyze()
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.analysis_status == "suspected"
    assert finding.entry_context["route"] == "/wp-json/ns/v1/any"
    assert finding.entry_context["method"] == "ANY"
    assert finding.entry_context["parameter"] == "item"
    assert not any("isset" in str(item) or "empty" in str(item) for item in result.diagnostics)


@pytest.mark.parametrize(
    ("methods", "expected"),
    [
        ("'post'", "POST"),
        ("'GET, POST'", "ANY"),
        ("WP_REST_Server::READABLE", "GET"),
        ("WP_REST_Server::CREATABLE", "POST"),
    ],
)
def test_php_rest_route_method_normalization(tmp_path: Path, methods: str, expected: str) -> None:
    """Route `methods` strings, lists and WordPress constants normalize to one verb or ANY."""
    path = tmp_path / "methods.php"
    path.write_text(
        "<?php\n"
        f"register_rest_route('ns/v1', '/m', ['methods' => {methods}, 'callback' => 'ns_m']);\n"
        "function ns_m($request) {\n"
        "    system($request->get_param('cmd'));\n"
        "}\n",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    findings = TaintAnalyzer(view).analyze().findings
    assert findings[0].entry_context["method"] == expected
    assert findings[0].entry_context["parameter"] == "cmd"


def test_php_rest_route_interprocedural_extract_and_wpdb_sink(tmp_path: Path) -> None:
    """WP REST `get_params()` flows 2 hops through `wp_parse_args`/`extract` to `$wpdb`."""
    (tmp_path / "helpers.php").write_text(
        "<?php\n"
        "function fetch_items($args = '', $extra = true) {\n"
        "    global $wpdb;\n"
        "    $defaults = ['filter_key' => 'default'];\n"
        "    $options = wp_parse_args($args, $defaults);\n"
        "    extract($options);\n"
        '    $sql = "SELECT * FROM wp_items WHERE col = \'$filter_key\'";\n'
        "    return $wpdb->get_results($sql);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "plugin.php").write_text(
        "<?php\n"
        "include_once 'helpers.php';\n"
        "function dispatch_items($params, $unused = false) {\n"
        "    return fetch_items($params);\n"
        "}\n"
        "function rest_items_cb(WP_REST_Request $request) {\n"
        "    $params = $request->get_params();\n"
        "    return dispatch_items($params);\n"
        "}\n"
        "add_action('rest_api_init', function () {\n"
        "    register_rest_route('demo/v1', '/items', [\n"
        "        'callback' => 'rest_items_cb',\n"
        "        'permission_callback' => '__return_true',\n"
        "    ]);\n"
        "});\n",
        encoding="utf-8",
    )
    files = [tmp_path / "plugin.php", tmp_path / "helpers.php"]
    view = build_index(tmp_path, files, "php")
    result = TaintAnalyzer(view).analyze()
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.cwe_hypotheses[0]["cwe"] == "CWE-89"
    assert finding.analysis_status == "suspected"
    assert finding.paths[0]["complete"] is True
    ctx = finding.entry_context
    assert ctx is not None
    assert ctx["route"] == "/wp-json/demo/v1/items"
    assert ctx["method"] == "GET"
    assert ctx["parameter"] is None
    assert ctx["parameter_mode"] == "dynamic"
    assert "filter_key" in ctx["parameter_candidates"]


def test_php_rest_query_and_body_params_subscript_hints(tmp_path: Path) -> None:
    """`get_query_params()` and `get_body_params()` record subscripted parameter hints."""
    path = tmp_path / "rest_bags.php"
    path.write_text(
        "<?php\n"
        "register_rest_route('demo/v1', '/search', [\n"
        "    'methods' => 'POST',\n"
        "    'callback' => 'demo_search_cb',\n"
        "]);\n"
        "function demo_search_cb(WP_REST_Request $request) {\n"
        "    global $wpdb;\n"
        "    $body = $request->get_body_params();\n"
        "    $col = $body['sort_col'];\n"
        '    return $wpdb->query("SELECT * FROM wp_posts ORDER BY " . $col);\n'
        "}\n",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    findings = TaintAnalyzer(view).analyze().findings
    assert len(findings) == 1
    ctx = findings[0].entry_context
    assert ctx is not None
    assert ctx["route"] == "/wp-json/demo/v1/search"
    assert ctx["method"] == "POST"
    assert ctx["parameter_mode"] == "dynamic"
    assert ctx["parameter_candidates"] == ["sort_col"]


def test_php_ml_prepare_source_parses_bare_function() -> None:
    """Bare PHP function snippets receive a `<?php` prefix so Tree-sitter emits PHP AST tokens."""
    from module_static.ml.features.ast_ngrams import extract_features

    features = extract_features("function demo($x) { return $x; }", "php")
    assert "n1:function_definition" in features
    assert "n1:return_statement" in features


def test_php_extract_filters_unrelated_and_derived_locals_from_parameter_candidates(
    tmp_path: Path,
) -> None:
    """Only true input-origin parameters reaching the sink appear in parameter_candidates."""
    path = tmp_path / "filter_hints.php"
    path.write_text(
        "<?php\n"
        "register_rest_route('demo/v1', '/filter', [\n"
        "    'methods' => 'GET',\n"
        "    'callback' => 'demo_filter_cb',\n"
        "]);\n"
        "function demo_filter_cb(WP_REST_Request $request) {\n"
        "    global $wpdb;\n"
        "    $options = $request->get_params();\n"
        "    extract($options);\n"
        "    $ignored = strlen($a_unrelated);\n"
        "    if ($real_param == 'preset') {\n"
        "        $queryPart = \"'preset'\";\n"
        "    } else {\n"
        "        $queryPart = \"'$real_param'\";\n"
        "    }\n"
        "    if ($showFlag) {\n"
        '        $sql = "SELECT * FROM wp_items WHERE k IN ($queryPart)";\n'
        "        return $wpdb->get_results($sql);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    view = build_index(tmp_path, [path], "php")
    findings = TaintAnalyzer(view).analyze().findings
    assert len(findings) == 1
    finding = findings[0]
    assert finding.cwe_hypotheses[0]["cwe"] == "CWE-89"
    ctx = finding.entry_context
    assert ctx is not None
    assert ctx["parameter_candidates"] == ["real_param"]
    assert "a_unrelated" not in ctx["parameter_candidates"]
    assert "queryPart" not in ctx["parameter_candidates"]
    assert finding.unresolved
    assert all(item["reason"] == "conditional_branch_guard" for item in finding.unresolved)
