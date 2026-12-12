# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract tests for the `lookout config-dump` CLI subcommand."""

import json
from pathlib import Path

import pytest

from lookout.cli import main
from lookout.config import load_catalog_dir


def test_config_dump_serializes_shipped_catalog_matching_input_order(
    repo_catalog_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    expected = load_catalog_dir(repo_catalog_dir)

    exit_code = main(["config-dump", "--catalog-dir", str(repo_catalog_dir)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""

    payload = json.loads(captured.out)
    assert payload["catalog_digest"] == expected.catalog_digest
    assert payload["package_policy_count"] == len(expected.packages)
    assert payload["track_count"] == len(expected.tracks)
    assert list(payload["streams"]) == list(expected.streams)
    for stream_id, stream in expected.streams.items():
        assert list(payload["streams"][stream_id]["targets"]) == list(stream.targets)


def test_config_dump_preserves_non_alphabetical_target_order(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "streams.toml").write_text(
        '[creek]\ndisplay_name = "Creek"\nversion_policy = "latest"\n'
        'git_repo_url = "https://example.invalid/openruyi.git"\ngit_branch = "main"\n'
        'obs_api_url = "https://build.example.invalid/public"\nobs_project = "openruyi"\n\n'
        '[creek.targets.z_first]\nlabel = "Z"\nrepository = "z"\narchitecture = "riscv64"\n\n'
        '[creek.targets.a_second]\nlabel = "A"\nrepository = "a"\narchitecture = "riscv64"\n',
        encoding="utf-8",
    )
    (tmp_path / "versions.toml").write_text(
        'openssl = { source = "github", github = "openssl/openssl" }\n',
        encoding="utf-8",
    )
    (tmp_path / "packages.toml").write_text(
        "openssl = { comparable = true }\n",
        encoding="utf-8",
    )

    exit_code = main(["config-dump", "--catalog-dir", str(tmp_path)])
    captured = capsys.readouterr()

    assert exit_code == 0
    payload = json.loads(captured.out)
    assert list(payload["streams"]["creek"]["targets"]) == ["z_first", "a_second"]


def test_config_dump_reports_config_error_to_stderr(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = main(["config-dump", "--catalog-dir", str(tmp_path / "missing")])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert captured.err.startswith("error:")
