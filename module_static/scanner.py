"""Bounded, nonexecuting discovery of registered source-file types."""

from __future__ import annotations

import fnmatch
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from module_static.core.contracts import Diagnostic
from module_static.registry import LanguageRegistry

DEFAULT_IGNORED = {".git", ".venv", "node_modules", "vendor", "target", "build"}


def _is_junction(path: Path) -> bool:
    """Report whether a path is a Windows NTFS junction."""
    check = getattr(path, "is_junction", None)
    return bool(check()) if callable(check) else False


def _is_link_or_junction(path: Path) -> bool:
    """Report whether a path is a symlink or Windows NTFS junction."""
    return path.is_symlink() or _is_junction(path)


@dataclass
class ScanInventory:
    """Discovered files and coverage details for one bounded scan."""

    root: Path
    files: dict[str, list[Path]] = field(default_factory=dict)
    excluded: list[dict[str, str]] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)

    def coverage(self) -> dict[str, object]:
        """Summarize discovery without hiding excluded files."""
        return {
            "discovered": {language: len(paths) for language, paths in self.files.items()},
            "excluded": self.excluded,
        }


def discover(
    root: Path,
    *,
    registry: LanguageRegistry | None = None,
    ignored: tuple[str, ...] = (),
    max_files: int = 10_000,
    max_bytes: int = 2_000_000,
    max_total_bytes: int = 50_000_000,
    timeout_seconds: float = 30.0,
) -> ScanInventory:
    """Walk a project without following symlinks or reading target code here."""
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Project path must be a directory")
    registry = registry or LanguageRegistry.discover()
    inventory = ScanInventory(root, files={language: [] for language in registry.list_languages()})
    started = time.monotonic()
    selected = 0
    total_bytes = 0

    def walk_error(error: OSError) -> None:
        """Record inaccessible directories without revealing absolute paths."""
        inventory.diagnostics.append(
            Diagnostic("discovery", f"Directory walk failed ({type(error).__name__})")
        )

    for folder, directories, filenames in os.walk(root, followlinks=False, onerror=walk_error):
        if time.monotonic() - started > timeout_seconds:
            inventory.diagnostics.append(Diagnostic("discovery", "Project scan timeout"))
            return inventory
        folder_path = Path(folder)
        retained = []
        for directory in sorted(directories):
            path = folder_path / directory
            relative = path.relative_to(root).as_posix()
            reason = (
                "symlink"
                if path.is_symlink()
                else "junction"
                if _is_junction(path)
                else "ignored"
                if directory in DEFAULT_IGNORED
                or any(fnmatch.fnmatch(relative, p) for p in ignored)
                else None
            )
            if reason:
                inventory.excluded.append({"path": relative, "reason": reason})
            else:
                retained.append(directory)
        directories[:] = retained
        for filename in sorted(filenames):
            path = folder_path / filename
            plugin = registry.resolve_extension(path.suffix)
            if plugin is None:
                continue
            language = plugin.language_id
            relative = path.relative_to(root).as_posix()
            if time.monotonic() - started > timeout_seconds:
                inventory.diagnostics.append(
                    Diagnostic(
                        "discovery", "Project scan timeout", "warning", impact="Files omitted"
                    )
                )
                return inventory
            if selected >= max_files:
                inventory.diagnostics.append(
                    Diagnostic(
                        "discovery", "File count limit reached", "warning", impact="Files omitted"
                    )
                )
                return inventory
            if _is_link_or_junction(path):
                inventory.excluded.append(
                    {"path": relative, "reason": "symlink" if path.is_symlink() else "junction"}
                )
                continue
            if any(fnmatch.fnmatch(relative, pattern) for pattern in ignored):
                inventory.excluded.append({"path": relative, "reason": "ignored"})
                continue
            try:
                size = path.stat().st_size
            except OSError as error:
                inventory.diagnostics.append(
                    Diagnostic(
                        "discovery",
                        f"Cannot stat source ({type(error).__name__})",
                        "warning",
                        language,
                        relative,
                    )
                )
                continue
            if size > max_bytes:
                inventory.excluded.append({"path": relative, "reason": "size_limit"})
                continue
            if total_bytes + size > max_total_bytes:
                inventory.diagnostics.append(
                    Diagnostic("discovery", "Total source byte limit reached")
                )
                return inventory
            inventory.files[language].append(path)
            selected += 1
            total_bytes += size
    return inventory
