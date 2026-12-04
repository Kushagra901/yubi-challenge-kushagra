"""Smoke tests for P0 scaffold and container reproducibility."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest


@pytest.mark.smoke
@pytest.mark.phase_0
def test_import_and_version() -> None:
    """Verify package imports cleanly and exposes semantic version and runtime env."""
    import aegis

    assert isinstance(aegis.__version__, str)
    assert aegis.__version__ == "0.1.0"
    assert sys.version_info >= (3, 12)


@pytest.mark.smoke
@pytest.mark.phase_0
def test_cli_json_stub_and_env() -> None:
    """Verify CLI demo --json runs offline and honors deterministic container settings."""
    from aegis.cli import main

    exit_code = main(["demo", "--budget-seconds", "1", "--json"])
    assert exit_code == 0

    proc = subprocess.run(
        [sys.executable, "-m", "aegis.cli", "demo", "--budget-seconds", "1", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["command"] == "demo"
    assert payload["status"] in {"stub", "ok"}
    assert "version" in payload
    if os.environ.get("AEGIS_IN_CONTAINER") == "1":
        assert os.environ.get("PYTHONHASHSEED") == "0"
        assert os.environ.get("TZ") == "UTC"


@pytest.mark.smoke
@pytest.mark.phase_0
@pytest.mark.parametrize(
    "subcommand",
    [
        "ingest",
        "audit",
        "report",
        "verify",
        "replay",
        "policy",
        "calibrate",
        "bench",
        "redteam",
        "demo",
    ],
)
def test_all_cli_subcommands_registered(
    subcommand: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify every required CLI subcommand accepts --json and exits 0."""
    from aegis.cli import main

    exit_code = main([subcommand, "--json"])
    assert exit_code == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["command"] == subcommand
    assert payload["network_enabled"] is False

