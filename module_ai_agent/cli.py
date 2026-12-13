"""Independent Module 2 command line interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from module_ai_agent.core.pipeline import run_pipeline, write_plans
from module_ai_agent.llm.providers import (
    GeminiProvider,
    MockProvider,
    OpenAIProvider,
    Provider,
    ProviderError,
)


def main(argv: Sequence[str] | None = None) -> int:
    """Run planning without launching or contacting a target application."""
    parser = argparse.ArgumentParser(description="Module 2 evidence-grounded test planning")
    subparsers = parser.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser("run", help="Generate test plans from Module 1 candidates")
    run.add_argument("--candidates", type=Path, required=True)
    run.add_argument("--project", type=Path, required=True)
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--provider", choices=["mock", "openai", "gemini"], default="mock")
    run.add_argument("--model", help="LLM model ID (required for openai; optional for gemini)")
    run.add_argument("--exploratory", action="store_true")
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        provider: Provider
        if args.provider == "openai":
            provider = OpenAIProvider(args.model or "")
        elif args.provider == "gemini":
            provider = GeminiProvider(args.model) if args.model else GeminiProvider()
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
