# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Smoke tests for top-level CLI routing and `python -m lookout.cli` execution."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from lookout import __version__
from lookout.cli import main


def test_cli_no_arguments_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main([])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "usage: lookout" in captured.out


def test_cli_version_flag_outputs_package_version(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])

    captured = capsys.readouterr()
    assert exc_info.value.code == 0
    assert f"lookout {__version__}" in captured.out


def test_cli_version_needs_no_web_dependencies(repo_root: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-B", "-S", "-m", "lookout.cli", "--version"],
        cwd=repo_root,
        env={**os.environ, "PYTHONPATH": str(repo_root / "src")},
        capture_output=True,
        encoding="utf-8",
        check=False,
    )

    assert result.returncode == 0
    assert result.stdout.strip() == f"lookout {__version__}"
