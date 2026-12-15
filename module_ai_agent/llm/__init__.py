"""Provider-independent LLM adapters, pacing, and error classification."""

from module_ai_agent.llm.pacing import (
    APIErrorInfo,
    ProviderError,
    RequestBudgetExhaustedError,
    RequestPacer,
    classify_and_format_api_error,
    compute_backoff_seconds,
    sanitize_error_message,
    strip_markdown_fences,
)
from module_ai_agent.llm.providers import GeminiProvider, MockProvider, OpenAIProvider, Provider

__all__ = [
    "APIErrorInfo",
    "GeminiProvider",
    "MockProvider",
    "OpenAIProvider",
    "Provider",
    "ProviderError",
    "RequestBudgetExhaustedError",
    "RequestPacer",
    "classify_and_format_api_error",
    "compute_backoff_seconds",
    "sanitize_error_message",
    "strip_markdown_fences",
]
