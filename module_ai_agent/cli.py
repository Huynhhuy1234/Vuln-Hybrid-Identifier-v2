"""Independent Module 2 command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from module_ai_agent.core.pipeline import run_pipeline, write_plans
from module_ai_agent.llm.pacing import RequestPacer
from module_ai_agent.llm.providers import (
    GeminiProvider,
    MockProvider,
    OpenAIProvider,
    Provider,
    ProviderError,
)

VALID_PROVIDERS = ("mock", "openai", "gemini")
ALLOWED_CONFIG_KEYS = frozenset(
    {"provider", "model", "min_request_interval", "max_requests", "request_timeout"}
)


@dataclass(frozen=True)
class ResolvedLLMSettings:
    """Effective Module 2 provider & rate-limiting settings after precedence resolution."""

    provider: str
    model: str | None
    min_request_interval: float
    max_requests: int
    request_timeout: float


def _load_llm_config(path: Path | None) -> dict[str, Any]:
    """Load and validate an optional JSON config file for Module 2 LLM settings."""
    if path is None:
        return {}
    raw = path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid JSON in --llm-config {path}: {error}") from error
    if not isinstance(data, dict):
        raise ValueError(f"--llm-config {path} must contain a JSON object")
    unknown = sorted(set(data) - ALLOWED_CONFIG_KEYS)
    if unknown:
        raise ValueError(f"Unknown keys in --llm-config {path}: {', '.join(unknown)}")
    return data


def _parse_non_negative_float(value: Any, name: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a non-negative number")
    try:
        parsed = float(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{name} must be a non-negative number") from error
    if parsed < 0:
        raise ValueError(f"{name} must be >= 0")
    return parsed


def _parse_non_negative_int(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a non-negative integer")
    if isinstance(value, float) and not value.is_integer():
        raise ValueError(f"{name} must be a non-negative integer")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{name} must be a non-negative integer") from error
    if parsed < 0:
        raise ValueError(f"{name} must be >= 0")
    return parsed


def resolve_llm_settings(args: argparse.Namespace) -> ResolvedLLMSettings:
    """Resolve settings with precedence: CLI flag > --llm-config > env > default."""
    cfg = _load_llm_config(getattr(args, "llm_config", None))

    provider_val = args.provider if args.provider is not None else cfg.get("provider", "mock")
    if provider_val not in VALID_PROVIDERS:
        raise ValueError(f"Unsupported provider: {provider_val!r}")

    model_val = args.model if args.model is not None else cfg.get("model")
    if model_val is not None and not isinstance(model_val, str):
        raise ValueError("model must be a string")

    if args.min_request_interval is not None:
        min_interval = _parse_non_negative_float(
            args.min_request_interval, "--min-request-interval"
        )
    elif "min_request_interval" in cfg and cfg["min_request_interval"] is not None:
        min_interval = _parse_non_negative_float(
            cfg["min_request_interval"], "min_request_interval"
        )
    elif os.getenv("VH_MIN_REQUEST_INTERVAL"):
        min_interval = _parse_non_negative_float(
            os.getenv("VH_MIN_REQUEST_INTERVAL"), "VH_MIN_REQUEST_INTERVAL"
        )
    else:
        min_interval = 0.0

    if args.max_requests is not None:
        max_requests = _parse_non_negative_int(args.max_requests, "--max-requests")
    elif "max_requests" in cfg and cfg["max_requests"] is not None:
        max_requests = _parse_non_negative_int(cfg["max_requests"], "max_requests")
    elif os.getenv("VH_MAX_REQUESTS"):
        max_requests = _parse_non_negative_int(os.getenv("VH_MAX_REQUESTS"), "VH_MAX_REQUESTS")
    else:
        max_requests = 0

    if args.request_timeout is not None:
        request_timeout = _parse_non_negative_float(args.request_timeout, "--request-timeout")
    elif "request_timeout" in cfg and cfg["request_timeout"] is not None:
        request_timeout = _parse_non_negative_float(cfg["request_timeout"], "request_timeout")
    elif os.getenv("VH_REQUEST_TIMEOUT"):
        request_timeout = _parse_non_negative_float(
            os.getenv("VH_REQUEST_TIMEOUT"), "VH_REQUEST_TIMEOUT"
        )
    else:
        request_timeout = 0.0

    return ResolvedLLMSettings(
        provider=str(provider_val),
        model=model_val,
        min_request_interval=min_interval,
        max_requests=max_requests,
        request_timeout=request_timeout,
    )


def _build_parser() -> argparse.ArgumentParser:
    """Build the Module 2 CLI parser."""
    parser = argparse.ArgumentParser(description="Module 2 evidence-grounded test planning")
    subparsers = parser.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser("run", help="Generate test plans from Module 1 candidates")
    run.add_argument("--candidates", type=Path, required=True)
    run.add_argument("--project", type=Path, required=True)
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--provider", choices=list(VALID_PROVIDERS), default=None)
    run.add_argument(
        "--model", default=None, help="LLM model ID (required for openai; optional for gemini)"
    )
    run.add_argument("--exploratory", action="store_true")
    run.add_argument(
        "--min-request-interval",
        type=float,
        default=None,
        help="Minimum seconds between live LLM requests including retries (0 = disabled)",
    )
    run.add_argument(
        "--max-requests",
        type=int,
        default=None,
        help="Hard cap on total live LLM requests per run (0 = unlimited)",
    )
    run.add_argument(
        "--request-timeout",
        type=float,
        default=None,
        help="Per-request timeout in seconds (0 = provider default)",
    )
    run.add_argument(
        "--llm-config",
        type=Path,
        default=None,
        help="Optional JSON config file for provider, model, and rate-limit settings",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run planning without launching or contacting a target application."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        settings = resolve_llm_settings(args)
        pacer = RequestPacer(
            min_request_interval=settings.min_request_interval,
            max_requests=settings.max_requests,
        )
        timeout_kwargs: dict[str, Any] = {}
        if settings.request_timeout > 0.0:
            timeout_kwargs["timeout"] = settings.request_timeout

        provider: Provider
        if settings.provider == "openai":
            provider = OpenAIProvider(settings.model or "", pacer=pacer, **timeout_kwargs)
        elif settings.provider == "gemini":
            if settings.model:
                provider = GeminiProvider(settings.model, pacer=pacer, **timeout_kwargs)
            else:
                provider = GeminiProvider(pacer=pacer, **timeout_kwargs)
        else:
            provider = MockProvider()
        report = run_pipeline(args.candidates, args.project, provider, exploratory=args.exploratory)
        write_plans(report, args.output)
    except (OSError, ValueError, ProviderError) as error:
        print(f"Module 2 error: {error}", file=sys.stderr)
        return 2
    print(f"Wrote {len(report.plans)} plans to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
