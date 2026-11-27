"""Acceptance test 14: the gitleaks binary is installed and pinned.

Only installation/version is verified here; detection behaviour belongs to BE-04.
"""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from app.core.versions import GITLEAKS_VERSION


def _binary() -> str:
    path = shutil.which("gitleaks")
    if path is None:
        pytest.fail("gitleaks binary not found on PATH (image build is incomplete)")
    return path


def test_gitleaks_binary_present() -> None:
    assert os.access(_binary(), os.X_OK)


def test_gitleaks_version_matches_pin() -> None:
    completed = subprocess.run(
        [_binary(), "version"],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    output = f"{completed.stdout}\n{completed.stderr}"
    assert completed.returncode == 0, output
    expected = os.environ.get("GITLEAKS_VERSION", GITLEAKS_VERSION)
    assert expected in output


def test_gitleaks_help_is_usable() -> None:
    completed = subprocess.run(
        [_binary(), "--help"],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    output = (completed.stdout + completed.stderr).lower()
    assert completed.returncode == 0, output
    assert "gitleaks" in output
