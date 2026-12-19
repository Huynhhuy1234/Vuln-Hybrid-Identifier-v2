"""Provider boundary tests for Mock, OpenAI, and Gemini without real API calls."""

import json
from types import SimpleNamespace

import pytest

from module_ai_agent.llm.providers import (
    GeminiProvider,
    MockProvider,
    OpenAIProvider,
    ProviderError,
)
from module_ai_agent.schemas import ReasoningResult


def _result() -> dict:
    """Return a minimal typed reasoning response."""
    return {
        "summary": "Uncertain",
        "observed_facts": [],
        "supporting_evidence_ids": [],
        "hypotheses": [],
        "assumptions": [],
        "uncertainties": [],
        "missing_context": [],
        "disposition": "uncertain",
    }


def test_mock_is_deterministic() -> None:
    """An injected response validates identically without API access."""
    mock = MockProvider({"ReasoningResult": _result()})
    assert mock.complete("inst", "a", ReasoningResult) == mock.complete(
        "inst", "b", ReasoningResult
    )


def test_mock_rejects_missing_response() -> None:
    """Absent offline fixtures are explicit errors."""
    with pytest.raises(ProviderError, match="Malformed mock"):
        MockProvider().complete("inst", "not-json", ReasoningResult)


def test_openai_needs_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Explicit OpenAI mode cannot silently use mock mode."""
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(ProviderError, match="OPENAI_API_KEY"):
        OpenAIProvider("test-model")


def test_openai_parsed_and_refused() -> None:
    """SDK parse result is validated and refusal remains an error."""

    class Responses:
        """Small Responses API stub."""

        output: dict | None = _result()
        status = "completed"

        def parse(self, **kwargs: object) -> SimpleNamespace:
            """Return a preconfigured parsed response."""
            assert kwargs["store"] is False
            assert kwargs["instructions"] == "system-inst"
            assert kwargs["input"] == "user-payload"
            return SimpleNamespace(output_parsed=self.output, status=self.status)

    response = Responses()
    provider = OpenAIProvider("test-model", client=SimpleNamespace(responses=response))
    assert provider.complete("system-inst", "user-payload", ReasoningResult).summary == "Uncertain"
    response.output = None
    with pytest.raises(ProviderError, match="refusal"):
        provider.complete("system-inst", "user-payload", ReasoningResult)
    response.status = "incomplete"
    with pytest.raises(ProviderError, match="incomplete"):
        provider.complete("system-inst", "user-payload", ReasoningResult)


def test_openai_transport_failure() -> None:
    """An SDK failure is reported without fallback or leaked credentials."""
    from openai import APIConnectionError

    from module_ai_agent.llm.pacing import RequestPacer

    class Responses:
        """Stub a network failure at the API boundary."""

        def parse(self, **kwargs: object) -> None:
            """Raise the SDK connection error."""
            del kwargs
            raise APIConnectionError(request=SimpleNamespace())

    pacer = RequestPacer(sleep_fn=lambda _: None)
    provider = OpenAIProvider(
        "test-model", client=SimpleNamespace(responses=Responses()), pacer=pacer
    )
    with pytest.raises(ProviderError, match="APIConnectionError"):
        provider.complete("inst", "payload", ReasoningResult)


def test_openai_timeout_and_invalid_response() -> None:
    """Timeout and malformed structured content become provider errors."""
    from openai import APITimeoutError

    from module_ai_agent.llm.pacing import RequestPacer

    class Responses:
        """Switchable Responses API stub."""

        timeout = True

        def parse(self, **kwargs: object) -> SimpleNamespace:
            """Return malformed content after a simulated timeout."""
            del kwargs
            if self.timeout:
                raise APITimeoutError(request=SimpleNamespace())
            return SimpleNamespace(output_parsed={"unexpected": "value"}, status="completed")

    response = Responses()
    pacer = RequestPacer(sleep_fn=lambda _: None)
    provider = OpenAIProvider("test-model", client=SimpleNamespace(responses=response), pacer=pacer)
    with pytest.raises(ProviderError, match="APITimeoutError"):
        provider.complete("inst", "payload", ReasoningResult)
    response.timeout = False
    with pytest.raises(ProviderError, match="ValidationError"):
        provider.complete("inst", "payload", ReasoningResult)


def test_gemini_needs_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Explicit Gemini mode fails without GEMINI_API_KEY and never falls back."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(ProviderError, match="GEMINI_API_KEY"):
        GeminiProvider("gemini-2.5-flash")


def test_gemini_structured_json_and_empty_response() -> None:
    """GeminiProvider validates structured JSON and rejects empty/invalid output."""
    captured: dict[str, object] = {}

    class Models:
        """Stub for google.genai client.models."""

        response = SimpleNamespace(parsed=None, text=json.dumps(_result()))

        def generate_content(self, **kwargs: object) -> SimpleNamespace:
            """Capture call arguments and return stubbed response."""
            captured.update(kwargs)
            return self.response

    models = Models()
    provider = GeminiProvider("gemini-2.5-flash", client=SimpleNamespace(models=models))
    result = provider.complete("sys-inst", "user-data", ReasoningResult)
    assert result.summary == "Uncertain"
    assert captured["model"] == "gemini-2.5-flash"
    assert captured["contents"] == "user-data"

    models.response = SimpleNamespace(parsed=_result(), text=None)
    assert provider.complete("sys-inst", "user-data", ReasoningResult).summary == "Uncertain"

    models.response = SimpleNamespace(parsed=None, text="")
    with pytest.raises(ProviderError, match="empty"):
        provider.complete("sys-inst", "user-data", ReasoningResult)

    models.response = SimpleNamespace(parsed=None, text="{invalid json")
    with pytest.raises(ProviderError, match="ValidationError"):
        provider.complete("sys-inst", "user-data", ReasoningResult)


def test_gemini_api_error_retries_and_does_not_leak_secrets() -> None:
    """Transient 503 retries bounded times without secret leaks; unknown errors stop."""
    from module_ai_agent.llm.pacing import RequestPacer

    transient_calls = 0

    class TransientError(RuntimeError):
        code = 503
        message = "overload secret-leak-AIzaSy1234567890"

    class TransientModels:
        def generate_content(self, **kwargs: object) -> None:
            nonlocal transient_calls
            del kwargs
            transient_calls += 1
            raise TransientError("transient")

    pacer = RequestPacer(sleep_fn=lambda _: None)
    provider = GeminiProvider(
        "gemini-2.5-flash",
        max_retries=2,
        client=SimpleNamespace(models=TransientModels()),
        pacer=pacer,
    )
    with pytest.raises(ProviderError, match="TransientError") as exc_info:
        provider.complete("inst", "payload", ReasoningResult)
    assert transient_calls == 3
    assert "AIzaSy" not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)

    unknown_calls = 0

    class UnknownModels:
        def generate_content(self, **kwargs: object) -> None:
            nonlocal unknown_calls
            del kwargs
            unknown_calls += 1
            raise RuntimeError("secret-leak-AIzaSy1234567890")

    unknown_provider = GeminiProvider(
        "gemini-2.5-flash",
        max_retries=2,
        client=SimpleNamespace(models=UnknownModels()),
        pacer=RequestPacer(sleep_fn=lambda _: None),
    )
    with pytest.raises(ProviderError, match="RuntimeError") as unknown_exc:
        unknown_provider.complete("inst", "payload", ReasoningResult)
    assert unknown_calls == 1
    assert "AIzaSy" not in str(unknown_exc.value)


def test_gemini_uses_response_json_schema_and_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """GeminiProvider sends response_json_schema and falls back when SDK rejects it."""
    provider = GeminiProvider("gemini-2.5-flash", client=SimpleNamespace(models=SimpleNamespace()))
    config = provider._build_config("sys-inst", ReasoningResult)
    expected_schema = ReasoningResult.model_json_schema()
    schema_value = (
        config["response_json_schema"]
        if isinstance(config, dict)
        else getattr(config, "response_json_schema", None)
    )
    assert schema_value == expected_schema

    import google.genai.types as genai_types

    fallback_calls: list[dict[str, object]] = []

    def legacy_config(**kwargs: object) -> dict[str, object]:
        """Reject response_json_schema to simulate an older google-genai SDK."""
        if "response_json_schema" in kwargs:
            raise TypeError("unexpected keyword argument 'response_json_schema'")
        fallback_calls.append(kwargs)
        return dict(kwargs)

    monkeypatch.setattr(genai_types, "GenerateContentConfig", legacy_config)
    fallback_cfg = provider._build_config("sys-inst", ReasoningResult)
    assert len(fallback_calls) == 1
    assert "response_json_schema" not in fallback_cfg
    assert "response_schema" in fallback_cfg
    assert "additionalProperties" not in json.dumps(fallback_cfg["response_schema"])


def test_gemini_does_not_retry_http_400_and_sanitizes_message() -> None:
    """HTTP 400 errors stop after 1 call and surface a bounded, secret-free snippet."""
    calls = 0

    class BadRequestError(RuntimeError):
        """Stub mimicking google.genai.errors.APIError with code=400 and message."""

        code = 400
        message = "Invalid schema near\nadditionalProperties; token AIzaSySecretKey1234567890 " + (
            "x" * 200
        )

    class Models:
        """Stub raising HTTP 400."""

        def generate_content(self, **kwargs: object) -> None:
            """Increment call count and raise BadRequestError."""
            nonlocal calls
            del kwargs
            calls += 1
            raise BadRequestError("bad request")

    provider = GeminiProvider(
        "gemini-2.5-flash", max_retries=2, client=SimpleNamespace(models=Models())
    )
    with pytest.raises(
        ProviderError, match=r"\[status=400\]\[err_type=BadRequestError\]"
    ) as exc_info:
        provider.complete("inst", "payload", ReasoningResult)
    assert calls == 1
    err_text = str(exc_info.value)
    assert "\n" not in err_text
    assert "AIzaSy" not in err_text
    assert "[REDACTED]" in err_text
    assert "[retryable=false]" in err_text
