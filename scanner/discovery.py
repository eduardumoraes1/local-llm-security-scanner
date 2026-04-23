"""File discovery helpers for the scanner."""

from __future__ import annotations

from pathlib import Path

from scanner.constants import MAX_FILE_BYTES, SCAN_EXTENSIONS, SCAN_FILENAMES, SKIP_DIRS


def collect_scannable_files(root: Path) -> list[Path]:
    """Return files that should be sent to the analyzer."""
    files: list[Path] = []

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in SCAN_EXTENSIONS and path.name not in SCAN_FILENAMES:
            continue

        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue

        files.append(path)

    return sorted(files)
