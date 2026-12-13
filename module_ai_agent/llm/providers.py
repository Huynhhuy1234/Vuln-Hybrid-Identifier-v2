"""Provider-independent typed LLM boundary, offline mock, OpenAI, and Gemini."""

from __future__ import annotations

import json
import os
import re
from typing import Any, Protocol, TypeVar

from openai import OpenAI, OpenAIError
from pydantic import BaseModel

from module_ai_agent.schemas import SUPPORTED_CWES, SUPPORTED_LANGUAGES

T = TypeVar("T", bound=BaseModel)

UNTRUSTED_JSON_PATTERN = re.compile(
    r"<untrusted_candidate_json>\s*([\s\S]*?)\s*</untrusted_candidate_json>"
)


class ProviderError(RuntimeError):
    """A provider failed, refused, or returned invalid structured data."""


class Provider(Protocol):
    """Minimal contract shared by reasoning and generation agents."""

    name: str
    model_id: str

    def complete(self, instructions: str, payload: str, output_type: type[T]) -> T:
        """Return a validated structured result or raise ProviderError."""


def _extract_packet(payload: str) -> dict[str, Any]:
    """Extract the serialized JSON packet from a delimited payload string."""
    match = UNTRUSTED_JSON_PATTERN.search(payload)
    raw_json = match.group(1) if match else payload
    data = json.loads(raw_json)
    if not isinstance(data, dict):
        raise ValueError("Payload packet must be a JSON object")
    return data


class MockProvider:
    """Deterministic offline provider with stage-specific response functions."""

    name = "mock"
    model_id = "deterministic-v1"

    def __init__(self, responses: dict[str, dict[str, Any]] | None = None) -> None:
        """Accept injected responses for failure and hallucination tests."""
        self.responses = responses or {}

    def complete(self, instructions: str, payload: str, output_type: type[T]) -> T:
        """Validate an injected or deterministic result, with no network access."""
        del instructions
        data = self.responses.get(output_type.__name__)
        try:
            if data is None and output_type.__name__ == "ReasoningResult":
                data = self._reasoning_payload(payload)
            if data is None and output_type.__name__ == "LLMGenerationDraft":
                data = self._generation_payload(payload)
        except (IndexError, KeyError, ValueError) as error:
            raise ProviderError("Malformed mock prompt") from error
        if data is None:
            raise ProviderError(f"No mock response for {output_type.__name__}")
        try:
            return output_type.model_validate(data)
        except ValueError as error:
            raise ProviderError(f"Invalid mock response: {error}") from error

    @staticmethod
    def _reasoning_payload(payload: str) -> dict[str, Any]:
        """Derive conservative conclusions solely from structured packet fields."""
        packet = _extract_packet(payload)
        evidence = packet["evidence"]
        kinds = {item["kind"] for item in evidence}
        cwes = packet["cwe_hypotheses"]
        static = any(item["kind"] == "static" for item in packet["signals"])
        has_flow = static and {"source", "sink"}.issubset(kinds)
        paths = packet["paths"]
        incomplete = (
            packet["analysis_status"] != "suspected"
            or not paths
            or any(not item["complete"] for item in paths)
            or bool(packet["unresolved"])
            or bool(packet.get("has_essential_source_error"))
            or "sanitizer" in kinds
            or "guard" in kinds
        )
        disposition = "plausible" if has_flow and not incomplete else "uncertain"
        if not static or not cwes or packet["language"] not in SUPPORTED_LANGUAGES:
            disposition = "unsupported"
        facts = [f"Module 1 reports {item['kind']} at {item['evidence_id']}" for item in evidence]
        uncertainties = list(packet["limitations"])
        if "sanitizer" in kinds or "guard" in kinds:
            uncertainties.append("Protection effect requires review in target context")
        if not has_flow or not paths:
            uncertainties.append("No complete source-to-sink evidence in packet")
        return {
            "summary": "Candidate requires controlled review; no runtime verification performed",
            "observed_facts": facts,
            "supporting_evidence_ids": [item["evidence_id"] for item in evidence],
            "hypotheses": [{"cwe": cwe, "origin": "static"} for cwe in cwes],
            "assumptions": [],
            "uncertainties": uncertainties,
            "missing_context": ["source-to-sink proof"] if incomplete else [],
            "disposition": disposition,
        }

    @staticmethod
    def _generation_payload(payload: str) -> dict[str, Any]:
        """Produce bounded offline cases only for known parameters and CWEs."""
        packet = _extract_packet(payload)
        entry = packet["entry_context"] or {}
        target = {key: entry.get(key) for key in ("method", "route", "parameter")}
        if target["method"] == "ANY":
            target["method"] = "GET"
        cwes = list(packet["known_cwes"])
        for claim in packet["reasoning"].get("hypotheses", []):
            cwe = claim.get("cwe")
            if cwe and cwe not in cwes:
                cwes.append(cwe)
        supported = next((cwe for cwe in cwes if cwe in SUPPORTED_CWES), None)
        parameter = target["parameter"]
        cases: list[dict[str, Any]] = []
        if supported and parameter:
            probes = {
                "CWE-79": (
                    "m2-marker",
                    "<b>m2-marker</b>",
                    "Compare encoded and rendered marker in response",
                ),
                "CWE-89": ("1", "1'", "Compare query handling and errors with baseline"),
                "CWE-78": (
                    "m2-marker",
                    "m2-marker; echo m2-marker",
                    "Compare handling of command separators with baseline",
                ),
                "CWE-22": (
                    "m2-marker.txt",
                    "../m2-marker.txt",
                    "Compare path handling and access checks with baseline",
                ),
            }
            baseline, probe, observation = probes[supported]
            ids = packet["reasoning"]["supporting_evidence_ids"]
            cases = [
                {
                    "kind": "baseline",
                    "inputs": [{"name": parameter, "value": baseline}],
                    "expected_observation": "Record ordinary sandbox response for comparison",
                    "evidence_ids": ids,
                },
                {
                    "kind": "security_probe",
                    "inputs": [{"name": parameter, "value": probe}],
                    "expected_observation": observation,
                    "evidence_ids": ids,
                },
            ]
        diagnostics = []
        if not supported:
            diagnostics.append("No supported CWE hypothesis")
        if not target["route"] or not parameter:
            diagnostics.append("Known route or parameter is missing")
        return {
            "target": target,
            "prerequisites": ["Authorized isolated sandbox and known baseline data"],
            "test_cases": cases,
            "diagnostics": diagnostics,
        }


class OpenAIProvider:
    """OpenAI Responses API adapter using SDK structured parsing."""

    name = "openai"

    def __init__(
        self,
        model_id: str,
        *,
        timeout: float = 30.0,
        max_retries: int = 2,
        max_output_tokens: int = 1500,
        client: Any | None = None,
    ) -> None:
        """Configure bounded calls without persisting or logging the API key."""
        if timeout <= 0 or max_retries < 0 or max_output_tokens < 1:
            raise ValueError("invalid provider limits")
        if not model_id:
            raise ValueError("OpenAI model ID is required")
        api_key = os.getenv("OPENAI_API_KEY")
        if client is None and not api_key:
            raise ProviderError("OPENAI_API_KEY is required for --provider openai")
        self.model_id = model_id
        self.max_output_tokens = max_output_tokens
        self.client = client or OpenAI(api_key=api_key, timeout=timeout, max_retries=max_retries)

    def complete(self, instructions: str, payload: str, output_type: type[T]) -> T:
        """Parse a typed response; surface refusal, timeout and malformed output."""
        try:
            result = self.client.responses.parse(
                model=self.model_id,
                instructions=instructions,
                input=payload,
                text_format=output_type,
                max_output_tokens=self.max_output_tokens,
                store=False,
            )
            parsed = result.output_parsed
            if parsed is None:
                status = getattr(result, "status", None)
                if status == "incomplete":
                    raise ProviderError("OpenAI response incomplete (output token limit reached)")
                raise ProviderError("OpenAI returned a refusal or no structured response")
            return output_type.model_validate(parsed)
        except ProviderError:
            raise
        except (OpenAIError, ValueError, TypeError, AttributeError) as error:
            status_code = getattr(error, "status_code", None)
            suffix = f" (HTTP {status_code})" if isinstance(status_code, int) else ""
            raise ProviderError(
                f"OpenAI response failed: {type(error).__name__}{suffix}"
            ) from error


class GeminiProvider:
    """Google Gemini API adapter using official google-genai structured output."""

    name = "gemini"
    default_model_id = "gemini-2.5-flash"

    def __init__(
        self,
        model_id: str = default_model_id,
        *,
        timeout: float = 30.0,
        max_retries: int = 2,
        max_output_tokens: int = 1500,
        client: Any | None = None,
    ) -> None:
        """Configure bounded Gemini calls without persisting or logging the API key."""
        if timeout <= 0 or max_retries < 0 or max_output_tokens < 1:
            raise ValueError("invalid provider limits")
        if not model_id:
            raise ValueError("Gemini model ID is required")
        api_key = os.getenv("GEMINI_API_KEY")
        if client is None and not api_key:
            raise ProviderError("GEMINI_API_KEY is required for --provider gemini")
        self.model_id = model_id
        self.timeout = timeout
        self.max_retries = max_retries
        self.max_output_tokens = max_output_tokens
        if client is not None:
            self.client = client
        else:
            try:
                from google import genai
                from google.genai import types
            except ImportError as error:
                raise ProviderError(
                    "google-genai package is required for --provider gemini"
                ) from error
            self.client = genai.Client(
                api_key=api_key,
                http_options=types.HttpOptions(timeout=int(timeout * 1000)),
            )

    def _build_config(self, instructions: str, output_type: type[BaseModel]) -> Any:
        """Construct GenerateContentConfig using google.genai.types when available."""
        config_kwargs: dict[str, Any] = {
            "system_instruction": instructions,
            "response_mime_type": "application/json",
            "response_schema": output_type,
            "max_output_tokens": self.max_output_tokens,
            "temperature": 0.0,
        }
        try:
            from google.genai import types
        except ImportError:
            return config_kwargs
        return types.GenerateContentConfig(**config_kwargs)

    def complete(self, instructions: str, payload: str, output_type: type[T]) -> T:
        """Request strict structured JSON from Gemini and validate via Pydantic."""
        config = self._build_config(instructions, output_type)
        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                response = self.client.models.generate_content(
                    model=self.model_id,
                    contents=payload,
                    config=config,
                )
            except Exception as error:  # noqa: BLE001
                last_error = error
                if attempt < self.max_retries:
                    continue
                code = getattr(error, "code", None)
                suffix = f" (code {code})" if isinstance(code, int) else ""
                raise ProviderError(
                    f"Gemini response failed: {type(error).__name__}{suffix}"
                ) from error
            try:
                parsed = getattr(response, "parsed", None)
                if parsed is not None:
                    return output_type.model_validate(parsed)
                text = getattr(response, "text", None)
                if isinstance(text, str) and text.strip():
                    return output_type.model_validate_json(text)
                raise ProviderError("Gemini returned a refusal or empty structured response")
            except ProviderError:
                raise
            except (ValueError, TypeError, AttributeError) as error:
                raise ProviderError(f"Gemini response failed: {type(error).__name__}") from error
        raise ProviderError(f"Gemini response failed: {type(last_error).__name__}")
