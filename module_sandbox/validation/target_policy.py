"""Restrict all plan routes to exact paths in the owned lab."""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

from module_sandbox.sandbox.lab_registry import LabConfig


class TargetPolicyError(ValueError):
    """A plan attempts to leave the trusted lab target."""


def validate_target(method: str, route: str, lab: LabConfig) -> tuple[str, str]:
    """Return normalized method and safe route or reject the target.

    Args:
        method: Plan supplied HTTP method.
        route: Plan supplied lab relative route.
        lab: Trusted lab allowlist.

    """
    upper = method.upper()
    decoded = unquote(route)
    parsed = urlsplit(route)
    if upper not in lab.allowed_methods or upper not in {"GET", "POST"}:
        raise TargetPolicyError("unsupported_method")
    # Reject encoded authority/path tricks before constructing any URL.
    if (
        not route.startswith("/")
        or route.startswith("//")
        or decoded.startswith("//")
        or "\\" in decoded
        or parsed.scheme
        or parsed.netloc
        or parsed.query
        or parsed.fragment
        or re.search(r"[\x00-\x1f\x7f]", decoded)
        or any(part in {".", ".."} for part in decoded.split("/"))
        or decoded != route
    ):
        raise TargetPolicyError("unsafe_route")
    if route not in lab.allowed_routes and not any(
        route.startswith(prefix) and len(route) > len(prefix)
        for prefix in lab.allowed_route_prefixes
    ):
        raise TargetPolicyError("route_not_allowlisted")
    return upper, route
