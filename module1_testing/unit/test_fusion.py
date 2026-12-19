"""Exact sink deduplication and method-warning isolation tests."""

from module_static.core.contracts import Finding
from module_static.core.fusion import fuse


def _finding(cwe="CWE-79", line=2, file="a.php", granularity="sink", kind="static"):
    """Build one minimal valid finding for fusion behavior."""
    return Finding(language="php", anchor={"file_path": file, "start_line": line,
            "end_line": line, "symbol": "demo", "granularity": granularity},
            cwe_hypotheses=[{"cwe": cwe, "score": None, "score_type": None}] if cwe else [],
            signals=[{"backend_id": f"php-{kind}", "kind": kind, "score": None}],
            provenance=[{"backend_id": f"php-{kind}", "backend_version": "1",
                         "rule_id": None, "model_id": None}])


def test_single_static_finding_is_preserved() -> None:
    """A lone static sink must survive fusion unchanged."""
    finding = _finding()
    assert fuse([finding]) == [finding]


def test_single_ml_finding_is_preserved() -> None:
    """A CWE-agnostic method warning must survive fusion."""
    finding = _finding(cwe=None, granularity="method", kind="ml")
    assert fuse([finding]) == [finding]


def test_duplicate_static_sink_is_merged() -> None:
    """Identical static anchors and CWE hypotheses must deduplicate."""
    assert len(fuse([_finding(), _finding()])) == 1


def test_merged_sink_preserves_distinct_evidence() -> None:
    """Two duplicate sink signals must retain distinct source evidence."""
    first, second = _finding(), _finding()
    first.evidence = [{"kind": "source", "line": 1}]
    second.evidence = [{"kind": "source", "line": 3}]
    assert len(fuse([first, second])[0].evidence) == 2


def test_merged_sink_preserves_distinct_signals() -> None:
    """Compatible duplicate sinks must retain backend provenance."""
    first, second = _finding(), _finding()
    second.signals[0]["backend_id"] = "alternate-static"
    assert len(fuse([first, second])[0].signals) == 2


def test_merged_sink_preserves_provenance() -> None:
    """Duplicate sinks from separate static rules must retain both rule origins."""
    first, second = _finding(), _finding()
    second.provenance[0]["rule_id"] = "alternate-rule"
    assert len(fuse([first, second])[0].provenance) == 2


def test_incomplete_duplicate_marks_merge_incomplete() -> None:
    """An incomplete duplicate must keep the merged result incomplete."""
    first, second = _finding(), _finding()
    second.analysis_status = "incomplete"
    assert fuse([first, second])[0].analysis_status == "incomplete"


def test_different_cwes_do_not_merge() -> None:
    """Same sink location with different CWE hypotheses must stay distinct."""
    assert len(fuse([_finding("CWE-79"), _finding("CWE-89")])) == 2


def test_different_files_do_not_merge() -> None:
    """Same line in two files must remain two findings."""
    assert len(fuse([_finding(file="a.php"), _finding(file="b.php")])) == 2


def test_different_lines_do_not_merge() -> None:
    """Distinct sink locations in one file must remain distinct."""
    assert len(fuse([_finding(line=2), _finding(line=3)])) == 2


def test_ml_method_does_not_confirm_static_cwe() -> None:
    """Method-level ML cannot be merged into a CWE-specific sink."""
    static = _finding()
    ml = _finding(cwe=None, granularity="method", kind="ml")
    assert len(fuse([static, ml])) == 2


def test_fusion_order_is_deterministic() -> None:
    """Input order must not change output identity ordering."""
    first, second = _finding(file="a.php"), _finding(file="b.php")
    assert [f.anchor for f in fuse([first, second])] == [
        f.anchor for f in fuse([second, first])]


def test_distinct_ml_provenance_stays_distinct() -> None:
    """Two method predictions from different models must remain separable."""
    first = _finding(cwe=None, granularity="method", kind="ml")
    second = _finding(cwe=None, granularity="method", kind="ml")
    second.provenance[0]["model_id"] = "other"
    assert len(fuse([first, second])) == 2
