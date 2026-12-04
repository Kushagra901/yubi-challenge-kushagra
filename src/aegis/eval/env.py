"""Offline runtime, hardware, library version, and git environment snapshot."""

from __future__ import annotations

import os
import platform
import sqlite3
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import numpy as np
import pydantic
import yaml


def _read_linux_cpu_model() -> str | None:
    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.exists():
        return None
    try:
        for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                parts = line.split(":", 1)
                if len(parts) == 2 and parts[1].strip():
                    return parts[1].strip()
    except OSError:
        return None
    return None


def _read_linux_ram_mb() -> int | None:
    meminfo = Path("/proc/meminfo")
    if not meminfo.exists():
        return None
    try:
        for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                fields = line.split()
                if len(fields) >= 2 and fields[1].isdigit():
                    return int(fields[1]) // 1024
    except OSError:
        return None
    return None


def _read_git_sha() -> str:
    env_sha = os.environ.get("AEGIS_GIT_SHA", "").strip()
    if env_sha:
        return env_sha
    git_dir = Path(".git")
    if not git_dir.exists():
        return "container-build"
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return "unknown"


def capture_environment(*, pack_hash: str, seeds: Sequence[int]) -> dict[str, Any]:
    """Capture hardware, OS, library versions, git SHA, pack hash, and seeds (offline)."""
    cpu_model = _read_linux_cpu_model() or platform.processor() or platform.machine() or "unknown"
    return {
        "cpu_model": cpu_model,
        "cpu_cores": os.cpu_count() or 1,
        "ram_total_mb": _read_linux_ram_mb(),
        "os": platform.platform(),
        "python_version": sys.version.split()[0],
        "pythonhashseed": os.environ.get("PYTHONHASHSEED", "unset"),
        "tz": os.environ.get("TZ", "unset"),
        "in_container": os.environ.get("AEGIS_IN_CONTAINER") == "1",
        "git_sha": _read_git_sha(),
        "pack_hash": pack_hash,
        "seeds": [int(s) for s in seeds],
        "libraries": {
            "numpy": str(getattr(np, "__version__", "unknown")),
            "pydantic": str(getattr(pydantic, "__version__", "unknown")),
            "pyyaml": str(getattr(yaml, "__version__", "unknown")),
            "sqlite": sqlite3.sqlite_version,
        },
    }
