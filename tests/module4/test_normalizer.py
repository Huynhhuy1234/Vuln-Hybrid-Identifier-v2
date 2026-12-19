"""Lossless semantics and bounded text normalization tests."""

from module_sandbox.schemas.contracts import (
    EvidenceItem,
    ExecutionRecord,
    RequestObservation,
    ResponseObservation,
)
from module_verification.evidence.normalizer import MAX_EXCERPT, normalize, sanitize_text


def test_redaction_and_truncation() -> None:
    """Keep capture limitations without leaking common secrets."""
    record = ExecutionRecord(
        plan_id="p",
        candidate_id="c",
        test_id="t",
        role="probe",
        sequence_index=1,
        status="completed",
        request=RequestObservation(method="GET", path="/p", parameter="id"),
        response=ResponseObservation(
            status_code=500,
            elapsed_ms=2,
            body_bytes=5,
            body_sha256="abc",
            excerpt="password=secretvalue SQL syntax error",
            truncated=True,
        ),
        evidence_ids=["log-1"],
    )
    evidence = {
        "log-1": EvidenceItem(
            evidence_id="log-1", kind="application_log", excerpt="token=xyz", truncated=False
        )
    }
    observation = normalize(record, evidence)
    assert observation.truncated
    assert "secretvalue" not in observation.response_excerpt
    assert "xyz" not in observation.log_excerpts[0]
    assert observation.body_bytes == 5
    assert observation.body_sha256 == "abc"


def test_missing_response_stays_missing() -> None:
    """A skipped test has no inferred HTTP or body content."""
    record = ExecutionRecord(
        plan_id="p", candidate_id="c", test_id="t", role="probe", sequence_index=1, status="skipped"
    )
    observation = normalize(record, {})
    assert observation.status_code is None
    assert observation.response_excerpt is None
    assert sanitize_text("GET /p?token=hidden") == "GET /p?[REDACTED]"


def test_local_clipping_sets_truncated_flag() -> None:
    """Clipping an unflagged >512-char response or log excerpt must set truncated=True."""
    base_response = ResponseObservation(
        status_code=200,
        elapsed_ms=1.0,
        body_bytes=600,
        body_sha256="abc",
        excerpt="ok",
        truncated=False,
    )
    long_response = base_response.model_copy(update={"excerpt": "a" * 600, "truncated": False})
    record = ExecutionRecord(
        plan_id="p",
        candidate_id="c",
        test_id="t",
        role="probe",
        sequence_index=1,
        status="completed",
        request=RequestObservation(method="GET", path="/p", parameter="id"),
        response=long_response,
    )
    observation = normalize(record, {})
    assert observation.truncated
    assert observation.response_excerpt is not None
    assert len(observation.response_excerpt) == MAX_EXCERPT

    short_record = record.model_copy(update={"response": base_response, "evidence_ids": ["log-1"]})
    base_log = EvidenceItem(
        evidence_id="log-1", kind="application_log", excerpt="ok", truncated=False
    )
    long_log = base_log.model_copy(update={"excerpt": "L" * 600, "truncated": False})
    log_observation = normalize(short_record, {"log-1": long_log})
    assert log_observation.truncated
    assert len(log_observation.log_excerpts[0]) == MAX_EXCERPT


def test_multipart_auth_cookie_json_and_xss_query_sanitization() -> None:
    """Redact Bearer/Basic/Cookie/JSON secrets while preserving reflected XSS tags."""
    bearer = sanitize_text("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig SQL syntax")
    assert "eyJhbGci" not in bearer
    assert "SQL syntax" in bearer
    basic = sanitize_text("Authorization: Basic dXNlcjpwYXNzd29yZA==")
    assert "dXNlcjpw" not in basic
    cookie = sanitize_text("Cookie: sid=firstsecret; HttpOnly; csrf_token=secondsecret")
    assert "firstsecret" not in cookie
    assert "secondsecret" not in cookie
    json_secret = sanitize_text('{"password": "my secret pass", "api_key": "sk-live-123"}')
    assert "my secret pass" not in json_secret
    assert "sk-live-123" not in json_secret
    reflected = sanitize_text('<a href="/index.php?id=<script>alert(1)</script>">link</a>')
    assert "<script>alert(1)</script>" in reflected
