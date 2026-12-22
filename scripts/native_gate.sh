#!/usr/bin/env bash
# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

# Run the installed wheel, not a host checkout or a test-only derivative image.
set -euo pipefail
[[ $# == 1 && $1 =~ ^[0-9a-f]{64}$ ]] || { echo "Usage: bash $0 IMAGE_ID" >&2; exit 2; }
build=$(cd "$(dirname "$0")/.." && pwd)
[[ ! -e "$build/.git" && -f "$build/runtime.lock" && -d "$build/.gate-deps/pytest" ]] || {
    echo "expected a disposable build archive, runtime.lock and .gate-deps" >&2
    exit 2
}
# Only host mount and namespace flags differ. Both engines test the same installed image.
engine=${CONTAINER_ENGINE:-podman}
case "$engine" in
    podman) mode=ro,Z; options=(--http-proxy=false --userns=keep-id:uid=10001,gid=10001) ;;
    docker) mode=ro; options=(--init=false) ;;  # The image already starts catatonit.
    *) echo "Expected podman or docker" >&2; exit 2 ;;
esac
# Never mount the whole build directory: it can accumulate unrelated local files.
mounts=()
for path in src catalog deploy scripts tests pyproject.toml runtime.lock .gate-deps; do
    [[ -e "$build/$path" && ! -L "$build/$path" ]] || { echo "invalid gate input: $path" >&2; exit 2; }
    mounts+=(--volume "$build/$path:/gate/$path:$mode")
done
exec "$engine" run "${options[@]}" --rm --pull=never --network=none --read-only \
    --security-opt=no-new-privileges --cap-drop=all \
    --user=10001:10001 --memory=8g --pids-limit=512 \
    --tmpfs=/tmp:rw,exec,nosuid,nodev,size=512m,mode=1777 \
    --env HOME=/tmp --env HYPOTHESIS_STORAGE_DIRECTORY=/tmp/hypothesis \
    "${mounts[@]}" --workdir /gate \
    "$1" /opt/venv/bin/python -I -B -c '
import sys
from importlib.metadata import distribution
from pathlib import Path
from xml.etree import ElementTree
import lookout, rpm
from lookout import cli
from lookout.web import app

wheel = Path(lookout.__file__).resolve().parent
if not wheel.is_relative_to("/opt/venv"):
    raise SystemExit(f"unexpected runtime: {wheel}")

def tree(root):
    return {f.relative_to(root): f.read_bytes() for f in Path(root).rglob("*") if f.is_file()}

# Match both directions: a stale module removed from the archive must fail too.
# nvchecker_source is a namespace shared with other distributions.
dist = distribution("openruyi-lookout")
installed = {
    Path(f): f.locate().read_bytes() for f in dist.files
    if f.parts[0] in {"lookout", "nvchecker_source"} and "__pycache__" not in f.parts
}
if tree("/gate/src") != installed:
    raise SystemExit("installed package or nvchecker plugins differ from source")
if tree("/gate/catalog") != tree("/app/catalog"):
    raise SystemExit("catalog and candidate disagree")
for name in ("runtime.lock", "scripts/p1_preflight.py", "scripts/shadow_reconcile.py"):
    if Path("/gate", name).read_bytes() != Path("/app", name).read_bytes():
        raise SystemExit(f"candidate input mismatch: {name}")
sys.path.append("/gate/.gate-deps")
import pytest
if not Path(pytest.__file__).resolve().is_relative_to("/gate/.gate-deps"):
    raise SystemExit("pytest must come from the frozen gate dependencies")
print("runtime", wheel, "rpm", rpm.__file__, flush=True)
result = pytest.main(["-q", "-p", "no:cacheprovider", "-m", "exhaustive or not exhaustive",
                      "--junitxml=/tmp/native.xml", "tests"])
if result:
    raise SystemExit(result)
if ElementTree.parse("/tmp/native.xml").find(".//skipped") is not None:
    raise SystemExit("native gate: skipped checks are not acceptance")
'
