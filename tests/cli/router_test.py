# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Smoke tests for top-level CLI routing and `python -m lookout.cli` execution."""

import os
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from lookout import __version__
from lookout.cli import main
from lookout.config import load_catalog_dir
from lookout.kernel import (
    PackageSourceWrite,
    commit_package_batch,
    open_reader,
    open_writer,
    read_meta_state,
    sync_catalog_streams,
)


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


def test_backup_round_trip_and_no_clobber(tmp_path: Path, fixture_catalog_dir: Path) -> None:
    db = tmp_path / "live.sqlite3"
    overlay = tmp_path / "web.toml"
    overlay.write_text(f'[runtime]\ndb_path = "{db}"\n', encoding="utf-8")
    args = ["backup", "--catalog-dir", str(fixture_catalog_dir), "--overlay", str(overlay)]
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, load_catalog_dir(fixture_catalog_dir))
        commit_package_batch(writer, sources=[PackageSourceWrite("creek", "before")])
        snapshot = read_meta_state(writer)
        assert main([*args, "--directory", str(tmp_path)]) == 0
        [saved] = tmp_path.glob("lookout-*.sqlite3")
        commit_package_batch(writer, sources=[PackageSourceWrite("creek", "after")])
        assert main([*args, "--output", str(saved)]) == 1
    with closing(open_reader(saved)) as restored:
        assert read_meta_state(restored) == snapshot
        assert restored.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert [r[0] for r in restored.execute("SELECT name FROM packages")] == ["before"]
