# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract tests for the `lookout serve` CLI subcommand."""

from pathlib import Path
from unittest.mock import ANY, patch

import pytest
from fastapi.testclient import TestClient

from lookout.cli import main


def test_serve_rejects_invalid_catalog_or_bind_endpoint(
    repo_catalog_dir: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    overlay = tmp_path / "invalid.toml"
    overlay.write_text('[runtime]\nlisten_host = "local host"\n', encoding="utf-8")
    command = ["serve", "--catalog-dir", str(repo_catalog_dir)]
    with patch("uvicorn.run", autospec=True) as run:
        for args in (
            ["serve", "--catalog-dir", str(tmp_path / "missing")],
            [*command, "--port", "0"],
            [*command, "--port", "70000"],
            [*command, "--host", "   "],
            [*command, "--host", "local host"],
            [*command, "--overlay", str(overlay)],
        ):
            assert main(args) == 2
            captured = capsys.readouterr()
            assert captured.out == ""
            assert captured.err.startswith("error:")
        run.assert_not_called()


def test_serve_wires_runtime_settings_cli_overrides_and_create_app(
    repo_catalog_dir: Path, tmp_path: Path
) -> None:
    overlay = tmp_path / "overlay.toml"
    db = tmp_path / "serve.sqlite3"
    overlay.write_text(
        f'[runtime]\ndb_path = "{db.as_posix()}"\nlisten_host = "127.0.0.2"\nlisten_port = 9091\n',
        encoding="utf-8",
    )
    command = ["serve", "--catalog-dir", str(repo_catalog_dir), "--overlay", str(overlay)]
    with patch("uvicorn.run", autospec=True) as run:
        assert main(command) == 0
        run.assert_called_once_with(
            ANY,
            host="127.0.0.2",
            port=9091,
            workers=1,
            ws="none",
            proxy_headers=False,
            server_header=False,
        )
        with TestClient(run.call_args.args[0]) as client:
            assert client.get("/healthz").status_code == 200
            assert client.get("/readyz").status_code == 503
        assert not db.exists()

        run.reset_mock()
        assert main([*command, "--host", "::1", "--port", "18080"]) == 0
        run.assert_called_once()
        assert (run.call_args.kwargs["host"], run.call_args.kwargs["port"]) == ("::1", 18080)
