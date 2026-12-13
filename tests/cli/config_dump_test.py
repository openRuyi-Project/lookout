# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract tests for the `lookout config-dump` CLI subcommand."""

import json
import os
from pathlib import Path

import pytest

from lookout.cli import main
from lookout.config import ResolvedCatalog


def test_config_dump_serializes_shipped_catalog_matching_input_order(
    repo_catalog_dir: Path,
    shipped_catalog: ResolvedCatalog,
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = main(["config-dump", "--catalog-dir", str(repo_catalog_dir)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""

    payload = json.loads(captured.out)
    assert payload["catalog_digest"] == shipped_catalog.catalog_digest
    assert payload["package_policy_count"] == len(shipped_catalog.packages)
    assert payload["track_count"] == len(shipped_catalog.tracks)
    assert list(payload["streams"]) == list(shipped_catalog.streams)
    for stream_id, stream in shipped_catalog.streams.items():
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
    repo_catalog_dir: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = main(["config-dump", "--catalog-dir", str(tmp_path / "missing")])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert captured.err.startswith("error:")

    bad_overlay = tmp_path / "null_path.toml"
    bad_overlay.write_text('[runtime]\ngithub_token_file = "/tmp/\\u0000tok"\n', encoding="utf-8")
    for argv in (
        ["config-dump", "--catalog-dir", "bad\x00dir"],
        ["config-dump", "--catalog-dir", str(repo_catalog_dir), "--overlay", str(bad_overlay)],
    ):
        code = main(argv)
        err_capture = capsys.readouterr()
        assert code == 2
        assert err_capture.out == ""
        assert "null characters" in err_capture.err


def test_config_dump_applies_overlay_and_redacts_secrets(
    repo_catalog_dir: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    canary = "ghp_CLI_OVERLAY_CANARY_424242"
    token_path = tmp_path / "gh.token"
    token_path.write_text(f"{canary}\n", encoding="utf-8")
    os.chmod(token_path, 0o600)

    overlay_path = tmp_path / "lookout.toml"
    overlay_path.write_text(
        "[runtime]\n"
        'enabled_streams = ["creek"]\n'
        f'github_token_file = "{token_path}"\n\n'
        "[packages.openssl]\n"
        "comparable = false\n",
        encoding="utf-8",
    )

    exit_code = main(
        [
            "config-dump",
            "--catalog-dir",
            str(repo_catalog_dir),
            "--overlay",
            str(overlay_path),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert canary not in captured.out
    assert canary not in captured.err

    payload = json.loads(captured.out)
    assert list(payload["streams"]) == ["creek"]
    assert payload["runtime"]["github_token"] == "***REDACTED***"


def test_config_dump_overlay_honors_provisioned_hot_catalog_dir(
    repo_catalog_dir: Path,
    shipped_catalog: ResolvedCatalog,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    hot_dir = tmp_path / "hot_catalog"
    hot_dir.mkdir()
    for name in ("streams.toml", "packages.toml"):
        (hot_dir / name).write_bytes((repo_catalog_dir / name).read_bytes())
    (hot_dir / "versions.toml").write_text(
        (repo_catalog_dir / "versions.toml").read_text(encoding="utf-8")
        + 'extra_hot_pkg = { source = "pypi", pypi = "extra-hot-pkg" }\n',
        encoding="utf-8",
    )

    overlay_path = tmp_path / "lookout.toml"
    overlay_path.write_text(
        f'[runtime]\nhot_catalog_dir = "{hot_dir}"\n',
        encoding="utf-8",
    )

    exit_code = main(
        [
            "config-dump",
            "--catalog-dir",
            str(repo_catalog_dir),
            "--overlay",
            str(overlay_path),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    payload = json.loads(captured.out)
    assert payload["track_count"] == len(shipped_catalog.tracks) + 1
