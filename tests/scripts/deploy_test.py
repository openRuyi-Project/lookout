# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Offline deployment contracts. No container daemon needed for the argument checks."""

import shlex
import subprocess
from pathlib import Path
from shutil import copyfile

import pytest

from lookout.cli import build_parser
from lookout.domains.monitoring.models import SCOPES


def test_monitor_units_follow_the_cli_and_isolate_trial_data(
    tmp_path: Path, repo_root: Path
) -> None:
    render = repo_root / "deploy/optional/render-monitors.sh"
    stage = tmp_path / "units"
    image = "f" * 64
    command = ["bash", str(render), image, "/isolated/trial", str(stage)]
    assert subprocess.run([*command, "--typo"], capture_output=True).returncode == 2
    subprocess.run(command, check=True)
    parser = build_parser()
    expected = {"registry": 120, "ecosystems": 90, "security": 90, "license": 60}
    scopes: set[str] = set()
    for unit in stage.glob("*.container"):
        lines = unit.read_text(encoding="utf-8").splitlines()
        assert f"Image={image}" in lines
        github = unit.stem == "lookout-ng-monitor-github"
        token = "/config/monitor-github.token"
        volumes = [
            "Volume=/isolated/trial/config/web.toml:/config/web.toml:ro,z",
            "Volume=/isolated/trial/data:/data:rw,z",
        ]
        if github:
            volumes.insert(1, f"Volume=/isolated/trial{token}:{token}:ro,z")
        assert [line for line in lines if line.startswith("Volume=")] == volumes
        (cmd,) = [line.removeprefix("Exec=") for line in lines if line.startswith("Exec=")]
        args = parser.parse_args(shlex.split(cmd)[1:])
        assert args.github_token_file == (token if github else None)
        assert args.summary == github
        assert args.command == "monitor" and args.max_requests == 100
        assert args.max_seconds == expected.get(args.check, 30)
        assert f"TimeoutStartSec={args.max_seconds + 90}" in lines
        assert unit.stem == "lookout-ng-monitor-" + args.check
        timer = unit.with_suffix(".timer").read_text(encoding="utf-8")
        assert f"Unit={unit.stem}.service" in timer and "@SLOT@" not in timer
        scopes.add(args.check)
    assert scopes == set(SCOPES) | {"kev"}
    assert subprocess.run(command, capture_output=True).returncode != 0  # no mixed staging


@pytest.mark.parametrize(("engine", "mode"), [("podman", "ro,Z"), ("docker", "ro")])
def test_native_gate_mounts_only_the_reviewed_inputs(
    tmp_path: Path, repo_root: Path, engine: str, mode: str,
) -> None:
    archive = tmp_path / "archive"
    for name in ("src", "catalog", "deploy", "scripts", "tests", ".gate-deps/pytest"):
        (archive / name).mkdir(parents=True)
    for name in ("runtime.lock", "pyproject.toml", "unrelated.db"):
        (archive / name).touch()
    script = copyfile(repo_root / "scripts/native_gate.sh", archive / "scripts/native_gate.sh")
    # Inspect argv only: the unit suite never starts a container.
    runner = tmp_path / engine
    runner.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n', encoding="utf-8")
    runner.chmod(0o700)
    call = ["bash", str(script), "a" * 64]
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
    if engine != "podman":
        env["CONTAINER_ENGINE"] = engine
    args = subprocess.check_output(call, env=env, encoding="utf-8").splitlines()
    binds = [args[i + 1] for i, arg in enumerate(args) if arg == "--volume"]
    assert "--network=none" in args and "--read-only" in args and "--pull=never" in args
    assert ("--userns=keep-id:uid=10001,gid=10001" in args) == (engine == "podman")
    assert {"--user=10001:10001", "--security-opt=no-new-privileges", "--cap-drop=all"} <= set(args)
    assert set(binds) == {
        f"{archive}/{name}:/gate/{name}:{mode}"
        for name in ("src", "catalog", "deploy", "scripts", "tests", "runtime.lock",
                     "pyproject.toml", ".gate-deps")
    }
    (archive / ".git").mkdir()
    assert subprocess.run(call, capture_output=True, env=env).returncode == 2
