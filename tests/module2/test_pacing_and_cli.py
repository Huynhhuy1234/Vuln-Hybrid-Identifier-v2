"""Offline unit tests for RequestPacer, CLI config precedence, errors, and prompt hardening."""

from __future__ import annotations

import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from module_ai_agent.agents.generation import GENERATION_INSTRUCTIONS
from module_ai_agent.cli import _build_parser, resolve_llm_settings
from module_ai_agent.core.pipeline import run_pipeline
from module_ai_agent.llm.pacing import (
    RequestBudgetExhaustedError,
    RequestPacer,
    classify_and_format_api_error,
    strip_markdown_fences,
)
from module_ai_agent.llm.providers import (
    GeminiProvider,
    MockProvider,
    OpenAIProvider,
    ProviderError,
)
from module_ai_agent.schemas import ReasoningResult
from tests.module2.test_contracts import _envelope


def _reasoning_json() -> str:
    return json.dumps(
        {
            "summary": "Candidate requires controlled review; no runtime verification performed",
            "observed_facts": ["sink at ev-001"],
            "supporting_evidence_ids": ["ev-001"],
            "hypotheses": [{"cwe": "CWE-89", "origin": "static"}],
            "assumptions": [],
            "uncertainties": [],
            "missing_context": [],
            "disposition": "uncertain",
        }
    )


def _draft_json() -> str:
    return json.dumps(
        {
            "target": {"method": None, "route": None, "parameter": None},
            "prerequisites": [],
            "test_cases": [],
            "diagnostics": [],
        }
    )


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def test_pacer_disabled_by_default_does_not_sleep_or_cap() -> None:
    """Default RequestPacer(0, 0) never sleeps and never caps requests."""
    clock = _FakeClock()
    pacer = RequestPacer(clock=clock.time, sleep_fn=clock.sleep)
    for idx in range(1, 6):
        assert pacer.acquire("gemini", "gemini-2.5-flash") == idx
    assert clock.sleeps == []
    assert not pacer.is_exhausted
    assert pacer.remaining is None


def test_pacer_enforces_min_interval_across_retries(capsys: pytest.CaptureFixture[str]) -> None:
    """min_request_interval is enforced between consecutive attempts including retries."""
    clock = _FakeClock()
    pacer = RequestPacer(min_request_interval=5.0, clock=clock.time, sleep_fn=clock.sleep)

    attempts = 0

    class Transient503(RuntimeError):
        code = 503
        message = "service overloaded"

    class Models:
        def generate_content(self, **kwargs: object) -> SimpleNamespace:
            nonlocal attempts
            del kwargs
            attempts += 1
            if attempts == 1:
                raise Transient503("try again")
            return SimpleNamespace(parsed=None, text=_reasoning_json())

    provider = GeminiProvider(
        "gemini-2.5-flash",
        max_retries=2,
        client=SimpleNamespace(models=Models()),
        pacer=pacer,
    )
    result = provider.complete("inst", "payload", ReasoningResult)
    assert result.disposition == "uncertain"
    assert attempts == 2
    assert pacer.requests_made == 2
    # Backoff sleep occurred first, then pacer ensured >= 5.0s elapsed before retry acquire.
    assert sum(clock.sleeps) == pytest.approx(5.0)
    stderr = capsys.readouterr().err
    assert "[M2][RateLimit]" in stderr
    assert "[M2][APIError]" in stderr


def test_max_requests_marks_remaining_candidates_needs_context(tmp_path: Path) -> None:
    """Exhausting --max-requests mid-run gracefully marks remaining candidates needs_context."""
    (tmp_path / "a.php").write_text("<?php echo $_GET['x'];", encoding="utf-8")
    report = _envelope()
    second = json.loads(json.dumps(report["candidates"][0]))
    second["id"] = "CAND-FFFFFFFFFFFFFFFF"
    report["candidates"].append(second)
    candidates_path = tmp_path / "candidates.json"
    candidates_path.write_text(json.dumps(report), encoding="utf-8")

    clock = _FakeClock()
    # Allow 2 live requests: candidate 1 (reasoning + generation) succeeds; candidate 2 defers.
    pacer = RequestPacer(max_requests=2, clock=clock.time, sleep_fn=clock.sleep)
    responses = [_reasoning_json(), _draft_json()]

    class Models:
        def generate_content(self, **kwargs: object) -> SimpleNamespace:
            del kwargs
            return SimpleNamespace(parsed=None, text=responses.pop(0))

    provider = GeminiProvider(
        "gemini-2.5-flash",
        max_retries=0,
        client=SimpleNamespace(models=Models()),
        pacer=pacer,
    )
    envelope = run_pipeline(candidates_path, tmp_path, provider)
    plans_by_id = {plan.candidate_id: plan for plan in envelope.plans}
    assert len(plans_by_id) == 2
    assert pacer.requests_made == 2
    assert pacer.is_exhausted

    deferred = plans_by_id["CAND-FFFFFFFFFFFFFFFF"]
    assert deferred.readiness == "needs_context"
    assert any("request_budget_exhausted" in item for item in deferred.diagnostics)
    assert "request_budget_exhausted" in deferred.reasoning.missing_context

    with pytest.raises(RequestBudgetExhaustedError, match="request_budget_exhausted"):
        pacer.acquire("gemini", "gemini-2.5-flash")


def test_cli_precedence_flags_config_env_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Precedence is strictly: CLI flag > --llm-config JSON > env vars > defaults."""
    parser = _build_parser()
    base = ["--candidates", "c.json", "--project", ".", "--output", "o.json"]

    # 1. Defaults when nothing is set
    for var in ("VH_MIN_REQUEST_INTERVAL", "VH_MAX_REQUESTS", "VH_REQUEST_TIMEOUT"):
        monkeypatch.delenv(var, raising=False)
    defaults = resolve_llm_settings(parser.parse_args(["run", *base]))
    assert defaults.provider == "mock"
    assert defaults.model is None
    assert defaults.min_request_interval == 0.0
    assert defaults.max_requests == 0
    assert defaults.request_timeout == 0.0

    # 2. Env vars beat defaults
    monkeypatch.setenv("VH_MIN_REQUEST_INTERVAL", "2.5")
    monkeypatch.setenv("VH_MAX_REQUESTS", "40")
    monkeypatch.setenv("VH_REQUEST_TIMEOUT", "45.0")
    from_env = resolve_llm_settings(parser.parse_args(["run", *base]))
    assert from_env.min_request_interval == 2.5
    assert from_env.max_requests == 40
    assert from_env.request_timeout == 45.0

    # 3. --llm-config JSON beats env vars
    cfg_path = tmp_path / "llm.json"
    cfg_path.write_text(
        json.dumps(
            {
                "provider": "gemini",
                "model": "gemini-3.5-flash-lite",
                "min_request_interval": 4.0,
                "max_requests": 20,
                "request_timeout": 60.0,
            }
        ),
        encoding="utf-8",
    )
    from_cfg = resolve_llm_settings(
        parser.parse_args(["run", *base, "--llm-config", str(cfg_path)])
    )
    assert from_cfg.provider == "gemini"
    assert from_cfg.model == "gemini-3.5-flash-lite"
    assert from_cfg.min_request_interval == 4.0
    assert from_cfg.max_requests == 20
    assert from_cfg.request_timeout == 60.0

    # 4. Explicit CLI flags beat --llm-config JSON
    from_cli = resolve_llm_settings(
        parser.parse_args(
            [
                "run",
                *base,
                "--llm-config",
                str(cfg_path),
                "--provider",
                "openai",
                "--model",
                "gpt-4.1-mini",
                "--min-request-interval",
                "1.5",
                "--max-requests",
                "10",
                "--request-timeout",
                "25.0",
            ]
        )
    )
    assert from_cli.provider == "openai"
    assert from_cli.model == "gpt-4.1-mini"
    assert from_cli.min_request_interval == 1.5
    assert from_cli.max_requests == 10
    assert from_cli.request_timeout == 25.0


@pytest.mark.parametrize(
    ("status_code", "message", "expected_retryable", "expected_category"),
    [
        (401, "Invalid API key sk-secret1234567890", False, "auth_error"),
        (402, "Insufficient balance on account", False, "quota_exhausted"),
        (403, "Permission denied for Bearer tok_abcdef123456", False, "auth_error"),
        (404, "Model not found", False, "invalid_request"),
        (422, "Unprocessable entity", False, "invalid_request"),
        (429, "You exceeded your current quota, check billing", False, "quota_exhausted"),
        (429, "insufficient_quota", False, "quota_exhausted"),
        (429, "credit balance is too low", False, "quota_exhausted"),
        (429, "enforced_spend_limit_reached", False, "quota_exhausted"),
        (429, "Rate limit exceeded (RPM)", True, "rate_limit"),
        (503, "Service unavailable", True, "server_error"),
        (504, "Deadline expired", True, "server_error"),
        (529, "Overloaded", True, "server_error"),
    ],
)
def test_error_classification_and_sanitized_logging(
    status_code: int,
    message: str,
    expected_retryable: bool,
    expected_category: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Every HTTP status and quota vs rate-limit 429 is classified and logged safely."""

    class FakeHTTPError(RuntimeError):
        pass

    err = FakeHTTPError(message)
    err.status_code = status_code  # type: ignore[attr-defined]
    info = classify_and_format_api_error(err, provider="gemini", model="test-model")
    assert info.retryable is expected_retryable
    assert info.category == expected_category
    assert f"[status={status_code}]" in info.formatted
    assert f"[retryable={'true' if expected_retryable else 'false'}]" in info.formatted
    assert "sk-secret" not in info.formatted
    assert "tok_abcdef" not in info.formatted
    stderr = capsys.readouterr().err
    assert "[M2][APIError]" in stderr
    assert "sk-secret" not in stderr


def test_rate_limit_429_honors_retry_after_header() -> None:
    """Transient 429 retries and honors Retry-After response header."""
    clock = _FakeClock()
    pacer = RequestPacer(clock=clock.time, sleep_fn=clock.sleep)
    calls = 0

    class RateLimitedError(RuntimeError):
        status_code = 429
        message = "Too many requests per minute"
        response = SimpleNamespace(status_code=429, headers={"Retry-After": "7"})

    class Responses:
        def parse(self, **kwargs: object) -> SimpleNamespace:
            nonlocal calls
            del kwargs
            calls += 1
            if calls == 1:
                raise RateLimitedError("rpm limit")
            return SimpleNamespace(
                output_parsed=json.loads(_reasoning_json()),
                status="completed",
            )

    provider = OpenAIProvider(
        "gpt-4.1-mini",
        max_retries=2,
        client=SimpleNamespace(responses=Responses()),
        pacer=pacer,
    )
    result = provider.complete("inst", "payload", ReasoningResult)
    assert result.disposition == "uncertain"
    assert calls == 2
    assert any(delay >= 7.0 for delay in clock.sleeps)


def test_network_timeout_is_retryable_and_unknown_exception_is_not() -> None:
    """TimeoutError retries; unrecognized exceptions stop immediately without blind retry."""
    t_info = classify_and_format_api_error(
        TimeoutError("read timed out"), provider="openai", model="gpt-4.1-mini"
    )
    assert t_info.retryable is True
    assert t_info.category == "network_error"

    u_info = classify_and_format_api_error(
        KeyError("unexpected_field"), provider="openai", model="gpt-4.1-mini"
    )
    assert u_info.retryable is False
    assert u_info.category == "unknown_error"


def test_markdown_fenced_json_and_finish_reason_on_parse_failure() -> None:
    """Markdown ```json fences are stripped cleanly; parse errors include finish_reason."""
    fenced = f"```json\n{_reasoning_json()}\n```"
    assert strip_markdown_fences(fenced).startswith("{")

    class Models:
        response = SimpleNamespace(
            parsed=None,
            text=fenced,
            candidates=[SimpleNamespace(finish_reason="STOP")],
        )

        def generate_content(self, **kwargs: object) -> SimpleNamespace:
            del kwargs
            return self.response

    models = Models()
    provider = GeminiProvider(
        "gemini-2.5-flash",
        max_retries=0,
        client=SimpleNamespace(models=models),
    )
    parsed = provider.complete("inst", "payload", ReasoningResult)
    assert parsed.disposition == "uncertain"

    models.response = SimpleNamespace(
        parsed=None,
        text="not valid json with api_key=SUPERSECRET12345",
        candidates=[SimpleNamespace(finish_reason="MAX_TOKENS")],
    )
    with pytest.raises(ProviderError, match="finish_reason=MAX_TOKENS") as exc_info:
        provider.complete("inst", "payload", ReasoningResult)
    assert "SUPERSECRET" not in str(exc_info.value)


def test_generation_prompt_enforces_verbatim_route_preservation() -> None:
    """GENERATION_INSTRUCTIONS explicitly forbids altering entry_context.route."""
    lowered = GENERATION_INSTRUCTIONS.lower()
    assert "verbatim" in lowered
    assert "entry_context" in lowered
    assert "never rewrite path segments" in lowered


def _make_static_candidate(candidate_id: str, route: str = "/demo") -> dict:
    """Build a valid ready-eligible static candidate dict."""
    item = json.loads(json.dumps(_envelope()["candidates"][0]))
    item["id"] = candidate_id
    item["analysis_status"] = "suspected"
    item["paths"] = [{"steps": [{"file_path": "a.php", "line": 2}], "complete": True}]
    item["unresolved"] = []
    item["evidence"] = [
        {"kind": "source", "file_path": "a.php", "line": 1},
        {"kind": "sink", "file_path": "a.php", "line": 2},
    ]
    item["entry_context"] = {
        "entry_type": "http",
        "method": "GET",
        "route": route,
        "parameter": "id",
        "basis": "fixture route",
    }
    return item


def _make_ml_candidate(candidate_id: str) -> dict:
    """Build an ML-only candidate dict without entry_context or paths."""
    item = json.loads(json.dumps(_envelope()["candidates"][0]))
    item["id"] = candidate_id
    item["anchor"]["granularity"] = "method"
    item["cwe_hypotheses"] = []
    item["signals"] = [{"backend_id": "php-ml", "kind": "ml", "score": 0.8}]
    item["evidence"] = []
    item["paths"] = []
    item["entry_context"] = None
    return item


def test_deferred_retry_recovers_transient_503_preserving_input_order(tmp_path: Path) -> None:
    """A candidate failing with retryable 503 recovers on the deferred pass in original order."""
    (tmp_path / "a.php").write_text("<?php\necho $id;\n", encoding="utf-8")
    env = _envelope()
    env["candidates"] = [
        _make_static_candidate("CAND-000000000000000B", "/b"),
        _make_static_candidate("CAND-000000000000000A", "/a"),
    ]
    cand_file = tmp_path / "candidates.json"
    cand_file.write_text(json.dumps(env), encoding="utf-8")

    log_buf = io.StringIO()
    pacer = RequestPacer(min_request_interval=0.0, max_requests=20, log_stream=log_buf)
    attempts: dict[str, int] = {}

    class FlakyProvider(MockProvider):
        def __init__(self) -> None:
            super().__init__()
            self.pacer = pacer

        def complete(self, instructions: str, payload: str, output_type):
            self.pacer.acquire(self.name, self.model_id)
            if output_type.__name__ == "ReasoningResult":
                cid = json.loads(
                    payload.split("<untrusted_candidate_json>\n", 1)[1].split(
                        "\n</untrusted_candidate_json>", 1
                    )[0]
                )["candidate_id"]
                attempts[cid] = attempts.get(cid, 0) + 1
                if cid == "CAND-000000000000000A" and attempts[cid] == 1:
                    raise ProviderError(
                        "[provider=gemini][status=503][retryable=true] high demand",
                        retryable=True,
                    )
            return super().complete(instructions, payload, output_type)

    report = run_pipeline(cand_file, tmp_path, FlakyProvider())
    assert [p.candidate_id for p in report.plans] == [
        "CAND-000000000000000B",
        "CAND-000000000000000A",
    ]
    assert all(p.readiness == "ready" for p in report.plans)
    assert attempts["CAND-000000000000000A"] == 2
    assert "[M2][DeferredRetry] Retrying 1 transiently failed candidate(s)..." in log_buf.getvalue()


def test_non_retryable_provider_error_is_not_deferred(tmp_path: Path) -> None:
    """Non-retryable ProviderError (e.g. 401) fails immediately without deferred retry."""
    (tmp_path / "a.php").write_text("<?php\necho $id;\n", encoding="utf-8")
    env = _envelope()
    env["candidates"] = [_make_static_candidate("CAND-0000000000000001")]
    cand_file = tmp_path / "candidates.json"
    cand_file.write_text(json.dumps(env), encoding="utf-8")

    calls = 0

    class AuthErrorProvider(MockProvider):
        def complete(self, instructions: str, payload: str, output_type):
            nonlocal calls
            calls += 1
            raise ProviderError(
                "[provider=gemini][status=401][retryable=false] unauthorized",
                retryable=False,
            )

    report = run_pipeline(cand_file, tmp_path, AuthErrorProvider())
    assert calls == 1
    assert report.plans[0].readiness == "unsupported"
    assert any("401" in d for d in report.diagnostics)


def test_deferred_retry_respects_max_requests_budget(tmp_path: Path) -> None:
    """Deferred queue stops cleanly when max_requests is exhausted without exceeding budget."""
    (tmp_path / "a.php").write_text("<?php\necho $id;\n", encoding="utf-8")
    env = _envelope()
    env["candidates"] = [
        _make_static_candidate("CAND-0000000000000001", "/one"),
        _make_static_candidate("CAND-0000000000000002", "/two"),
    ]
    cand_file = tmp_path / "candidates.json"
    cand_file.write_text(json.dumps(env), encoding="utf-8")

    pacer = RequestPacer(min_request_interval=0.0, max_requests=2, sleep_fn=lambda _: None)

    class Always503Provider(MockProvider):
        def __init__(self) -> None:
            super().__init__()
            self.pacer = pacer

        def complete(self, instructions: str, payload: str, output_type):
            self.pacer.acquire(self.name, self.model_id)
            raise ProviderError(
                "[provider=gemini][status=503][retryable=true] high demand",
                retryable=True,
            )

    report = run_pipeline(cand_file, tmp_path, Always503Provider())
    assert pacer.requests_made == 2
    by_id = {p.candidate_id: p for p in report.plans}
    assert by_id["CAND-0000000000000001"].readiness == "needs_context"
    assert by_id["CAND-0000000000000002"].readiness == "unsupported"


def test_static_first_dispatch_priority_preserves_input_order(tmp_path: Path) -> None:
    """Static candidates with entry_context dispatch before ML-only while keeping output order."""
    (tmp_path / "a.php").write_text("<?php\necho $id;\n", encoding="utf-8")
    env = _envelope()
    env["candidates"] = [
        _make_ml_candidate("CAND-0000000000000001"),
        _make_static_candidate("CAND-0000000000000002", "/static"),
    ]
    cand_file = tmp_path / "candidates.json"
    cand_file.write_text(json.dumps(env), encoding="utf-8")

    dispatched: list[str] = []

    class OrderSpyProvider(MockProvider):
        def complete(self, instructions: str, payload: str, output_type):
            if output_type.__name__ == "ReasoningResult":
                cid = json.loads(
                    payload.split("<untrusted_candidate_json>\n", 1)[1].split(
                        "\n</untrusted_candidate_json>", 1
                    )[0]
                )["candidate_id"]
                dispatched.append(cid)
            return super().complete(instructions, payload, output_type)

    report = run_pipeline(cand_file, tmp_path, OrderSpyProvider())
    assert dispatched == ["CAND-0000000000000002", "CAND-0000000000000001"]
    assert [p.candidate_id for p in report.plans] == [
        "CAND-0000000000000001",
        "CAND-0000000000000002",
    ]
    assert report.plans[1].readiness == "ready"


def test_live_provider_skips_ungrounded_ml_only_candidates_without_api_calls(
    tmp_path: Path,
) -> None:
    """Non-mock providers skip ungrounded ML-only candidates in non-exploratory mode."""
    (tmp_path / "a.php").write_text("<?php\necho $id;\n", encoding="utf-8")
    env = _envelope()
    env["candidates"] = [
        _make_ml_candidate("CAND-0000000000000001"),
        _make_static_candidate("CAND-0000000000000002", "/static"),
    ]
    cand_file = tmp_path / "candidates.json"
    cand_file.write_text(json.dumps(env), encoding="utf-8")

    dispatched: list[str] = []

    class FakeLiveProvider(MockProvider):
        name = "gemini"

        def complete(self, instructions: str, payload: str, output_type):
            if output_type.__name__ == "ReasoningResult":
                cid = json.loads(
                    payload.split("<untrusted_candidate_json>\n", 1)[1].split(
                        "\n</untrusted_candidate_json>", 1
                    )[0]
                )["candidate_id"]
                dispatched.append(cid)
            return super().complete(instructions, payload, output_type)

    report = run_pipeline(cand_file, tmp_path, FakeLiveProvider())
    assert dispatched == ["CAND-0000000000000002"]
    by_id = {p.candidate_id: p for p in report.plans}
    assert by_id["CAND-0000000000000001"].readiness == "needs_context"
    assert by_id["CAND-0000000000000001"].test_cases == []
    assert by_id["CAND-0000000000000002"].readiness == "ready"
