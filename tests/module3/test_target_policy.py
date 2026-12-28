"""Target allowlist and lab registry validation tests."""

import json
from pathlib import Path

import pytest

from module_sandbox.sandbox.lab_registry import get_lab
from module_sandbox.validation.target_policy import TargetPolicyError, validate_target


def test_registered_target() -> None:
    """Only explicitly registered route and method pairs pass."""
    assert validate_target("GET", "/index.php", get_lab("php-mini-lab")) == ("GET", "/index.php")


@pytest.mark.parametrize(
    "route",
    ["https://evil/", "//evil/", "/index.php?next=x", "/%2f%2fevil/"],
)
def test_foreign_target(route: str) -> None:
    """URL authorities, redirects and encoded routes are blocked."""
    with pytest.raises(TargetPolicyError):
        validate_target("GET", route, get_lab("php-mini-lab"))


def test_unknown_lab() -> None:
    """An arbitrary lab identifier cannot start a container."""
    with pytest.raises(ValueError, match="unknown"):
        get_lab("other")


@pytest.mark.parametrize(
    "override",
    [
        {"container_port": 0},
        {"container_port": 70000},
        {"health_path": "//evil.invalid/health"},
        {"health_path": "/../health.php"},
        {"health_path": "/health.php?x=1"},
        {"extra_flag": True},
        {"build_context": "labs"},
        {"build_context": "module_sandbox"},
        {"mem_limit": "4g"},
        {"tmpfs_size": "512m"},
    ],
)
def test_lab_registry_schema_and_context_bounds(
    tmp_path: Path,
    override: dict[str, object],
) -> None:
    """Malformed lab entries or build contexts escaping labs/<name> are rejected."""
    entry: dict[str, object] = {
        "build_context": "labs/php-mini-lab",
        "image_ref": "vuln-hybrid/php-mini-lab:local",
        "container_port": 8080,
        "health_path": "/health.php",
        "allowed_routes": ["/index.php"],
        "allowed_methods": ["GET", "POST"],
        **override,
    }
    registry_file = tmp_path / "labs.yaml"
    registry_file.write_text(
        json.dumps({"version": "1.0", "labs": {"php-mini-lab": entry}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        get_lab("php-mini-lab", registry_path=registry_file)


def test_wp_mini_lab_routes_allowlisted() -> None:
    """wp-mini-lab allows Stage 1 and Stage 2 REST routes and rejects unknown paths."""
    lab = get_lab("wp-mini-lab")
    assert validate_target("GET", "/wp-json/bookstore/v1/books/search", lab) == (
        "GET",
        "/wp-json/bookstore/v1/books/search",
    )
    assert validate_target("POST", "/wp-json/bookstore/v1/books/export", lab) == (
        "POST",
        "/wp-json/bookstore/v1/books/export",
    )
    assert validate_target("GET", "/wp-json/stage1/v1/tp-sqli", lab) == (
        "GET",
        "/wp-json/stage1/v1/tp-sqli",
    )
    with pytest.raises(TargetPolicyError):
        validate_target("GET", "/wp-json/bookstore/v1/books/unknown", lab)


def test_wp_plugin_lab_routes_and_mount_config() -> None:
    """wp-plugin-lab allows /, admin-ajax.php, and /wp-json/* while blocking other paths."""
    lab = get_lab("wp-plugin-lab")
    assert lab.allow_mount is True
    assert lab.mount_target == "/var/www/html/wp-content/plugins/target-plugin"
    assert validate_target("GET", "/", lab) == ("GET", "/")
    assert validate_target("POST", "/wp-admin/admin-ajax.php", lab) == (
        "POST",
        "/wp-admin/admin-ajax.php",
    )
    assert validate_target("GET", "/wp-json/collapscat/v1/list", lab) == (
        "GET",
        "/wp-json/collapscat/v1/list",
    )
    with pytest.raises(TargetPolicyError):
        validate_target("GET", "/wp-json/", lab)
    with pytest.raises(TargetPolicyError):
        validate_target("GET", "/wp-login.php", lab)
