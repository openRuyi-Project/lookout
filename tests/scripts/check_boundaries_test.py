# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Unit tests for the static AST architectural boundary checker."""

from pathlib import Path

import pytest

from scripts.check_boundaries import check_source_tree, main


def _write_module(root: Path, rel_path: str, code: str) -> None:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(code, encoding="utf-8")


def test_valid_imports_pass_without_violations(tmp_path: Path) -> None:
    _write_module(
        tmp_path,
        "lookout/domains/security/collector.py",
        "from ..contract import Plugin\nfrom ..spec.models import SpecFact\n",
    )
    _write_module(
        tmp_path,
        "lookout/web/pages.py",
        "from lookout.kernel import ui\nfrom lookout.domains.spec.models import SpecFact\n",
    )

    assert check_source_tree(tmp_path) == []


def test_kernel_importing_domains_or_web_triggers_r1(tmp_path: Path) -> None:
    _write_module(
        tmp_path,
        "lookout/kernel/db.py",
        "import lookout.domains.spec.models\nfrom lookout.web import pages\n",
    )

    violations = check_source_tree(tmp_path)
    assert len(violations) == 2
    assert all(v.rule.startswith("R1:") for v in violations)


def test_read_layer_importing_io_or_collector_triggers_r2(tmp_path: Path) -> None:
    _write_module(
        tmp_path,
        "lookout/web/routes.py",
        "from lookout.kernel import http\n",
    )
    _write_module(
        tmp_path,
        "lookout/domains/spec/view.py",
        "from . import collector\n",
    )

    violations = check_source_tree(tmp_path)
    assert len(violations) == 2
    assert {v.imported for v in violations} == {
        "lookout.kernel.http",
        "lookout.domains.spec.collector",
    }
    assert all(v.rule.startswith("R2:") for v in violations)


def test_cross_domain_non_model_import_triggers_r3(tmp_path: Path) -> None:
    _write_module(
        tmp_path,
        "lookout/domains/security/collector.py",
        "from ..spec import internal_helper\n",
    )

    violations = check_source_tree(tmp_path)
    assert len(violations) == 1
    assert violations[0].imported == "lookout.domains.spec.internal_helper"
    assert violations[0].rule.startswith("R3:")


def test_package_star_import_resolves_without_running_code(tmp_path: Path) -> None:
    _write_module(tmp_path, "lookout/web/__init__.py", "from ..kernel.http import *\n")
    _write_module(tmp_path, "lookout/kernel/http.py", "raise AssertionError\n")
    assert [v.imported for v in check_source_tree(tmp_path)] == ["lookout.kernel.http"]


def test_relative_import_beyond_root_fails_scan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_module(tmp_path, "lookout/web/routes.py", "from ...kernel import http\n")
    with pytest.raises(SystemExit) as exc_info:
        main(["--src-root", str(tmp_path)])
    assert exc_info.value.code == 2
    assert "lookout.web.routes:1:" in capsys.readouterr().err


def test_cli_returns_nonzero_and_reports_to_stderr_on_violation(
    repo_root: Path,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_src = repo_root / "src"
    monkeypatch.chdir(tmp_path)
    assert main(["--src-root", str(repo_src)]) == 0

    _write_module(tmp_path, "lookout/kernel/bad.py", "import lookout.web\n")
    exit_code = main(["--src-root", str(tmp_path)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "R1:" in captured.err


@pytest.mark.parametrize("create_file", [False, True], ids=["missing", "file"])
def test_cli_reports_invalid_source_root(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    create_file: bool,
) -> None:
    invalid_root = tmp_path / "not-a-directory"
    if create_file:
        invalid_root.touch()

    with pytest.raises(SystemExit) as exc_info:
        main(["--src-root", str(invalid_root)])

    captured = capsys.readouterr()
    assert exc_info.value.code == 2
    assert captured.out == ""
    assert captured.err.startswith("usage:")
    assert f"error: Source root is not a directory: {invalid_root}" in captured.err
    assert "Traceback" not in captured.err
