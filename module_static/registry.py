"""Deterministic discovery and validation of language plugin packages."""

from __future__ import annotations

import importlib
import pkgutil
import re
from dataclasses import dataclass, field
from pathlib import Path

import module_static.languages as languages
from module_static.core.contracts import LanguagePlugin

_IDENTIFIER = re.compile(r"^[a-z][a-z0-9_]*$")
_EXTENSION = re.compile(r"^\.[a-z0-9][a-z0-9_+.-]*$")


class PluginError(ValueError):
    """A plugin is invalid or conflicts with an already registered plugin."""


@dataclass
class LanguageRegistry:
    """Validated plugins and their unambiguous source-file extensions."""

    plugins: dict[str, LanguagePlugin] = field(default_factory=dict)
    extensions: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def register(self, plugin: LanguagePlugin, *, origin: str = "plugin") -> None:
        """Register one plugin atomically after validating its public contract."""
        language_id = getattr(plugin, "language_id", None)
        version = getattr(plugin, "version", None)
        declared = getattr(plugin, "extensions", None)
        if not isinstance(language_id, str) or not _IDENTIFIER.fullmatch(language_id):
            raise PluginError(f"{origin}: invalid language_id {language_id!r}")
        if not isinstance(version, str) or not version.strip():
            raise PluginError(f"{origin}: invalid version")
        if not isinstance(declared, (tuple, list)) or not declared:
            raise PluginError(f"{origin}: extensions must be a nonempty tuple or list")
        if any(not isinstance(ext, str) or not _EXTENSION.fullmatch(ext) for ext in declared):
            raise PluginError(f"{origin}: invalid extension metadata")
        if len(set(declared)) != len(declared):
            raise PluginError(f"{origin}: duplicate extension metadata")
        for method in ("build_index", "analyze", "capabilities"):
            if not callable(getattr(plugin, method, None)):
                raise PluginError(f"{origin}: missing required method {method}()")
        ml_enabled = getattr(plugin, "ml_enabled", False)
        if not isinstance(ml_enabled, bool):
            raise PluginError(f"{origin}: ml_enabled must be a boolean")
        if ml_enabled:
            has_custom_ml = callable(getattr(plugin, "predict_ml", None))
            has_shared_ml = all(
                callable(getattr(plugin, method, None))
                for method in ("create_parser", "prepare_ml_source")
            )
            if not (has_custom_ml or has_shared_ml):
                raise PluginError(
                    f"{origin}: ML plugin requires predict_ml() or both create_parser() and prepare_ml_source()"
                )
        if language_id in self.plugins:
            raise PluginError(f"{origin}: duplicate language_id {language_id!r}")
        for ext in declared:
            owner = self.extensions.get(ext)
            if owner is not None:
                raise PluginError(f"{origin}: extension {ext!r} conflicts with {owner!r}")
        self.plugins[language_id] = plugin
        self.extensions.update({ext: language_id for ext in declared})

    def get(self, language_id: str) -> LanguagePlugin:
        """Return a registered plugin by identifier."""
        return self.plugins[language_id]

    def resolve_extension(self, extension: str) -> LanguagePlugin | None:
        """Return the plugin owning a case-insensitive file extension."""
        owner = self.extensions.get(extension.lower())
        return self.plugins[owner] if owner is not None else None

    def list_languages(self) -> list[str]:
        """List language identifiers in deterministic order."""
        return sorted(self.plugins)

    @classmethod
    def discover(cls, package_paths: list[Path] | None = None) -> LanguageRegistry:
        """Import only ``<package>.plugin`` modules below the language root.

        Package ``__init__`` files execute during import; install only trusted
        packages here. Invalid optional packages are reported and isolated.
        """
        registry = cls()
        search_paths = (
            [str(path) for path in package_paths] if package_paths else languages.__path__
        )
        packages = sorted(
            (item for item in pkgutil.iter_modules(search_paths) if item.ispkg),
            key=lambda item: item.name,
        )
        package_names = {item.name for item in packages}
        for package in packages:
            origin = f"module_static.languages.{package.name}.plugin"
            try:
                module = importlib.import_module(origin)
                factory = getattr(module, "create_plugin", None)
                if not callable(factory):
                    raise PluginError(f"{origin}: missing create_plugin() factory")
                plugin = factory()
                if getattr(plugin, "language_id", None) != package.name:
                    raise PluginError(f"{origin}: language_id must match package name")
                for extension in getattr(plugin, "extensions", ()):
                    owner = extension.removeprefix(".") if isinstance(extension, str) else ""
                    if owner in package_names and owner != package.name:
                        raise PluginError(
                            f"{origin}: extension {extension!r} is reserved for {owner!r}"
                        )
                registry.register(plugin, origin=origin)
            # This is the trust boundary around optional third-party plugin code.
            except Exception as error:
                registry.errors.append(f"{origin}: {type(error).__name__}: {error}")
        return registry


# Import compatibility only. Runtime scans discover afresh after a package is added.
PLUGINS = LanguageRegistry.discover().plugins
