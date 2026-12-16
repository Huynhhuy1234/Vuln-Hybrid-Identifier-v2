"""Resource budgets with conservative defaults."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class Settings(BaseModel):
    """Upper bounds for one local execution run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_plan_bytes: int = Field(default=16 * 1024 * 1024, gt=0, le=32 * 1024 * 1024)
    max_tests: int = Field(default=20, gt=0, le=100)
    max_request_bytes: int = Field(default=1024, gt=0, le=1024)
    max_response_bytes: int = Field(default=4096, gt=0, le=4096)
    max_log_bytes: int = Field(default=4096, gt=0, le=4096)
    request_timeout_seconds: float = Field(default=3.0, gt=0, le=15.0)
    health_timeout_seconds: float = Field(default=15.0, gt=0, le=120.0)
    run_timeout_seconds: float = Field(default=60.0, gt=0, le=300.0)
