"""Tests for running uv. The Python running these tests stands in for the uv executable."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

from audit_dependencies.errors import AuditError
from audit_dependencies.uv import Uv, find_uv

pytestmark = pytest.mark.unit


def test_run_passes_the_arguments_and_runs_in_the_folder(tmp_path: Path) -> None:
    script = "import os, sys; print(os.getcwd()); print(sys.argv[1:]); sys.exit(3)"

    result = Uv(sys.executable, tmp_path).run("-c", script)

    assert result.ok is False
    cwd, argv = result.output.splitlines()
    assert Path(cwd) == tmp_path
    assert argv == "['--color', 'never', '--no-progress']"


def test_find_uv_fails_when_uv_is_not_on_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)

    with pytest.raises(AuditError, match="not found on PATH") as caught:
        find_uv(tmp_path)

    assert caught.value.next_step.startswith("Install uv")
