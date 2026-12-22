# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Run the offline pre-merge checks for this checkout with the dev environment."""

import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

_MAX_CC = 15


def check_complexity(report: bytes) -> None:
    # Radon can exit successfully with a per-file parse error in its JSON.
    files = json.loads(report)
    if not files:
        raise SystemExit("Radon found no code")
    errors: list[str] = []
    for path, blocks in files.items():
        if "error" in blocks:
            errors.append(f"{path}: {blocks['error']}")
            continue
        for block in blocks:
            if block["type"] != "class" and (cc := block["complexity"]) > _MAX_CC:
                errors.append(f"{path}:{block['lineno']}: {block['name']} CC {cc} > {_MAX_CC}")
    if errors:
        raise SystemExit("\n".join(errors))


def run(*args: str, capture: bool = False) -> bytes:
    print("+", shlex.join(("python", *args)), flush=True)
    result = subprocess.run([sys.executable, *args], stdout=subprocess.PIPE if capture else None)
    if result.returncode:
        raise SystemExit(result.returncode)
    return result.stdout or b""


def main() -> None:
    argparse.ArgumentParser(description=__doc__).parse_args()
    root = Path(__file__).resolve().parents[1]
    os.chdir(root)
    os.environ.update(
        PYTHONPATH=os.pathsep.join((str(root / "src"), str(root))),
        PYTHONNOUSERSITE="1",
        PYTHONDONTWRITEBYTECODE="1",
    )
    os.environ.pop("PYTEST_ADDOPTS", None)
    location = run("-c", "import lookout; print(lookout.__file__)", capture=True)
    if Path(os.fsdecode(location).strip()).resolve() != root / "src/lookout/__init__.py":
        raise SystemExit(f"Unexpected lookout import: {location!r}")

    run("-m", "reuse", "lint")
    run("-m", "ruff", "check", "src", "scripts", "tests")
    run("-m", "pyright", "--pythonpath", sys.executable)
    check_complexity(
        run("-m", "radon", "cc", "--json", "--show-closures", "src", "scripts", capture=True)
    )
    run("scripts/check_boundaries.py")
    run("-X", "warn_default_encoding", "-m", "pytest", "-p", "no:cacheprovider", "-q", "tests")


if __name__ == "__main__":
    main()
