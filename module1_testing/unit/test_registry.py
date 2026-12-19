"""Language plugin contract, discovery, and conflict tests."""

import pytest

from module_static.languages.php.plugin import PhpPlugin
from module_static.registry import LanguageRegistry, PluginError


def _plugin(**overrides):
    """Create a PHP-shaped plugin with selected invalid metadata."""
    plugin = PhpPlugin()
    for name, value in overrides.items():
        setattr(plugin, name, value)
    return plugin


def test_php_plugin_registers() -> None:
    """A valid built-in PHP plugin must register by language ID."""
    registry = LanguageRegistry()
    plugin = PhpPlugin()
    registry.register(plugin)
    assert registry.get("php") is plugin


def test_php_extension_maps_case_insensitively() -> None:
    """Uppercase PHP suffixes must resolve to the PHP plugin."""
    registry = LanguageRegistry()
    registry.register(PhpPlugin())
    assert registry.resolve_extension(".PHP").language_id == "php"


def test_builtin_discovery_includes_php() -> None:
    """Package discovery must find the built-in PHP plugin."""
    assert "php" in LanguageRegistry.discover().plugins


def test_php_declares_four_static_cwes() -> None:
    """Capability metadata must cover four primary static CWE families."""
    caps = PhpPlugin().capabilities()
    assert {c.cwe for c in caps if c.backend_id == "php-static"} == {
        "CWE-79", "CWE-89", "CWE-78", "CWE-22"
    }


def test_php_ml_capability_is_cwe_agnostic() -> None:
    """The ML backend must not advertise exact CWE localization."""
    assert all(c.level == "unsupported" for c in PhpPlugin().capabilities()
               if c.backend_id == "php-ml")


def test_php_plugin_metadata_is_consistent() -> None:
    """Built-in PHP plugin ID, extension, and version must be declared."""
    plugin = PhpPlugin()
    assert plugin.language_id == "php" and plugin.extensions == (".php",)
    assert isinstance(plugin.version, str) and plugin.version.strip()


def test_duplicate_language_is_rejected() -> None:
    """Second registration with the same ID must fail atomically."""
    registry = LanguageRegistry()
    registry.register(PhpPlugin())
    with pytest.raises(PluginError, match="duplicate language_id"):
        registry.register(PhpPlugin())


def test_invalid_language_id_is_rejected() -> None:
    """Path-like language IDs must fail plugin contract validation."""
    with pytest.raises(PluginError, match="invalid language_id"):
        LanguageRegistry().register(_plugin(language_id="../php"))


def test_invalid_extension_is_rejected() -> None:
    """An extension without a dot must fail registration."""
    with pytest.raises(PluginError, match="invalid extension"):
        LanguageRegistry().register(_plugin(extensions=("php",)))


def test_duplicate_extensions_are_rejected() -> None:
    """Repeated extension metadata must fail before registration."""
    with pytest.raises(PluginError, match="duplicate extension"):
        LanguageRegistry().register(_plugin(extensions=(".php", ".php")))


def test_missing_required_method_is_rejected() -> None:
    """A plugin without analyze must fail its public contract."""
    with pytest.raises(PluginError, match="missing required method"):
        LanguageRegistry().register(_plugin(analyze=None))


def test_unknown_extension_has_no_plugin() -> None:
    """Unregistered file suffixes must not select a language plugin."""
    registry = LanguageRegistry()
    registry.register(PhpPlugin())
    assert registry.resolve_extension(".txt") is None


def test_language_list_is_sorted() -> None:
    """Language listing must be deterministic across discovery runs."""
    registry = LanguageRegistry.discover()
    assert registry.list_languages() == sorted(registry.list_languages())
