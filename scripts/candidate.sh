#!/usr/bin/env bash
# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

# Only a passing image gets an identity file. Never reuse a previous output directory.
set -euo pipefail
[[ $# == 1 ]] || { echo "Usage: bash $0 NEW_OUTPUT_DIR" >&2; exit 2; }
cd "$(dirname "$0")/.."
engine=${CONTAINER_ENGINE:-podman}
[[ $engine == podman || $engine == docker ]] || exit 2
revision=$(git rev-parse --verify HEAD)
changes=$(git status --porcelain)
[[ -z $changes ]] || { echo "Commit the reviewed tree first" >&2; exit 2; }
mkdir "$1"
out=$(cd "$1" && pwd)
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
git archive "$revision" | tar -x -C "$build"
cd "$build"

# One resolution, two environments. Test packages never enter the released image.
export UV_DEFAULT_INDEX=https://pypi.org/simple
uv export --locked --no-dev --extra upstream --no-emit-project --no-header -q -o runtime.lock
uv export --locked --only-group native --no-header -q -o "$out/native.lock"
cp runtime.lock "$out/"
base=${FEDORA_IMAGE:-}
if [[ -z $base ]]; then
    tag=registry.fedoraproject.org/fedora:45
    "$engine" pull "$tag"
    base=$("$engine" image inspect --format '{{index .RepoDigests 0}}' "$tag")
fi
[[ $base =~ ^registry\.fedoraproject\.org/fedora@sha256:[0-9a-f]{64}$ ]] ||
    { echo "Expected a Fedora image pinned by digest" >&2; exit 2; }
echo "$base" >"$out/fedora.image"
"$engine" build -f Containerfile --build-arg "FEDORA_IMAGE=$base" \
    --build-arg "SOURCE_REVISION=$revision" --iidfile "$out/iid" .
image=$(cat "$out/iid")
image=${image#sha256:}
[[ $image =~ ^[0-9a-f]{64}$ ]]
label='{{index .Config.Labels "org.opencontainers.image.revision"}}'
[[ $("$engine" image inspect --format "$label" "$image") == "$revision" ]]
"$engine" run --pull=never --rm --network=none --read-only --cap-drop=all \
    "$image" cat /app/rpm-manifest.txt >"$out/rpm-manifest.txt"
test -s "$out/rpm-manifest.txt"

case $("$engine" image inspect --format '{{.Architecture}}' "$image") in
    amd64) arch=x86_64 ;;
    arm64) arch=aarch64 ;;
    *) echo "Unsupported candidate architecture" >&2; exit 2 ;;
esac
uv pip install --only-binary :all: --require-hashes --python-version 3.15 \
    --python-platform "$arch-unknown-linux-gnu" -r "$out/native.lock" --target .gate-deps
chmod -R a+rX "$build"
bash scripts/native_gate.sh "$image" 2>&1 | tee "$out/native.log"
printf '%s %s\n' "$revision" "$image" | tee "$out/candidate.txt"
