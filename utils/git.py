"""Git-related utility helpers."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path


def is_git_url(target: str) -> bool:
    """Return True when the target looks like a Git repository URL."""
    return target.startswith(("https://", "http://", "git@", "git://"))


def clone_repository(git_url: str) -> Path:
    """Clone a repository to a temporary directory."""
    clone_path = Path(tempfile.mkdtemp(prefix="local_llm_scan_"))
    result = subprocess.run(
        ["git", "clone", "--depth", "1", git_url, str(clone_path)],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        shutil.rmtree(clone_path, ignore_errors=True)
        raise RuntimeError(f"git clone failed: {result.stderr.strip()}")
    return clone_path
