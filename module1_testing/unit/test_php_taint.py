"""Controlled PHP source-to-sink tests for the bounded taint engine."""

from module_static.languages.php.plugin import PhpPlugin


def _analyze(php_project, source: str):
    """Parse and statically analyze one isolated PHP program."""
    root, path = php_project(source)
    plugin = PhpPlugin()
    return plugin.analyze(plugin.build_index(root, [path]))


def _cwes(result) -> set[str]:
    """Extract CWE hypotheses from static findings."""
    return {h["cwe"] for f in result.findings for h in f.cwe_hypotheses}


def test_get_input_reaches_echo_as_xss(php_project) -> None:
    """Direct GET output must produce CWE-79 with source and sink evidence."""
    result = _analyze(php_project, "<?php echo $_GET['q'];")
    assert "CWE-79" in _cwes(result)
    assert {e["kind"] for e in result.findings[0].evidence} >= {"source", "sink"}


def test_post_input_reaches_echo_through_assignment(php_project) -> None:
    """An assigned POST value must retain taint at the output sink."""
    assert "CWE-79" in _cwes(_analyze(php_project, "<?php $x = $_POST['q']; echo $x;"))


def test_variable_alias_reaches_echo(php_project) -> None:
    """Variable-to-variable propagation must keep the original source."""
    result = _analyze(php_project, "<?php $a = $_GET['x']; $b = $a; echo $b;")
    assert "CWE-79" in _cwes(result)


def test_concat_reaches_echo(php_project) -> None:
    """String concatenation must propagate taint into HTML output."""
    result = _analyze(php_project, "<?php $a = $_GET['x']; echo 'Hi ' . $a;")
    assert "CWE-79" in _cwes(result)


def test_htmlspecialchars_suppresses_html_text_xss(php_project) -> None:
    """HTML text escaping must prevent the modeled CWE-79 warning."""
    result = _analyze(php_project, "<?php echo htmlspecialchars($_GET['x']);")
    assert "CWE-79" not in _cwes(result)


def test_static_text_has_no_xss_finding(php_project) -> None:
    """A constant output has no untrusted source and must not be flagged."""
    assert not _analyze(php_project, "<?php echo 'hello';").findings


def test_request_input_reaches_sql_sink(php_project) -> None:
    """Untrusted query text in mysqli_query must be classified CWE-89."""
    result = _analyze(php_project, "<?php mysqli_query($db, $_REQUEST['id']);")
    assert "CWE-89" in _cwes(result)


def test_get_input_reaches_command_sink(php_project) -> None:
    """A direct system call on GET input must be classified CWE-78."""
    assert "CWE-78" in _cwes(_analyze(php_project, "<?php system($_GET['cmd']);"))


def test_cookie_input_reaches_file_sink(php_project) -> None:
    """A cookie-selected file passed to readfile must be classified CWE-22."""
    assert "CWE-22" in _cwes(_analyze(php_project, "<?php readfile($_COOKIE['f']);"))


def test_constant_command_has_no_taint_finding(php_project) -> None:
    """A fixed command must not be flagged merely for using system()."""
    assert not _analyze(php_project, "<?php system('whoami');").findings


def test_function_argument_flow_reaches_echo(php_project) -> None:
    """A tainted actual argument must bind to a local PHP parameter."""
    result = _analyze(php_project, "<?php function show($x) { echo $x; } show($_GET['x']);")
    assert "CWE-79" in _cwes(result)


def test_function_return_flow_reaches_echo(php_project) -> None:
    """A returned tainted argument must reach the caller's echo operation."""
    result = _analyze(php_project, "<?php function keep($x) { return $x; } echo keep($_GET['x']);")
    assert "CWE-79" in _cwes(result)


def test_unknown_call_reports_unresolved_diagnostic(php_project) -> None:
    """An unmodeled call with tainted input must report analysis uncertainty."""
    result = _analyze(php_project, "<?php unknown_api($_GET['x']);")
    assert any("Unresolved call" in d.reason for d in result.diagnostics)


def test_conditional_flow_is_marked_incomplete(php_project) -> None:
    """A conditional taint path should be reported as incomplete if emitted."""
    result = _analyze(php_project, "<?php if ($flag) { echo $_GET['x']; }")
    assert any(f.analysis_status == "incomplete" for f in result.findings)
