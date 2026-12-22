# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Offline review of unbound SPEC inputs. Never authorizes a probe or a comparison."""

import re
from dataclasses import dataclass

from lookout.config.catalog import TrackingMode
from lookout.domains.rpm_spec.models import SourceIdentity, SpecFact
from lookout.domains.upstream_requirements.models import public_pypi_version
from lookout.domains.upstream_version.models import (
    SourceReleaseEvidence,
    archive_commit,
    extract_primary_source_url,
    parse_semver,
    resolve_source_release,
    source_snapshot,
    source_tag,
)


@dataclass(frozen=True, slots=True)
class SourceReview:
    kind: str
    instruction: str
    reference: str | None = None
    # Keep source numbers, even if two files point to the same commit.
    components: tuple[tuple[int, str, str], ...] = ()
    distribution_url: str | None = None


def _release_review(release: SourceReleaseEvidence) -> SourceReview:
    ref = f"{release.ecosystem}: {release.name} {release.version}"
    if release.ecosystem == "PyPI":
        version = public_pypi_version(release.version)
        preview = bool(version and version.is_prerelease)
    else:
        parsed = parse_semver(release.version)
        preview = bool(parsed and parsed[1])
    if preview:
        return SourceReview("preview", "Check for a final release of this preview.", ref)
    if release.ecosystem == "crates.io" and release.version.startswith("0.0."):
        return SourceReview("exact", "Review newer releases as separate package lines.", ref)
    return SourceReview("release", "Confirm the maintenance line before comparing.", ref)


def source_review(spec: SourceIdentity | SpecFact, mode: TrackingMode) -> SourceReview | None:
    if mode not in ("watching", "untracked"):
        return None
    raw = extract_primary_source_url(spec)
    if not raw:
        if mode == "watching":
            return None
        return SourceReview("unresolved", "Confirm one Source0 and a common packaged version.")
    components = tuple(
        (s.number, anchor[0], anchor[1]) for s in spec.sources
        if (anchor := archive_commit(s.location))
    )
    if len(components) > 1:
        return SourceReview(
            "components", "Review each archive separately; do not infer a primary revision.",
            components=components,
        )
    if _LOCAL_FILE.fullmatch(raw):
        return _local_review(raw, spec.url, mode)
    if mode == "watching":
        return None
    if pinned := source_snapshot(spec):
        return SourceReview(
            "snapshot", "Confirm the intended branch; a pinned commit does not select one.",
            pinned[0], components,
        )
    if tagged := source_tag(spec):
        if spec.go_module:
            return SourceReview(
                "module", "Check the tagged go.mod and major version.",
                f"{spec.go_module} · {tagged[0]} @ {tagged[1]}",
            )
        return SourceReview(
            "tag", "Verify the release series and tag pattern.", f"{tagged[0]} @ {tagged[1]}"
        )
    release, conflict = resolve_source_release(spec, None)
    if release and not conflict:
        return _release_review(release)
    return SourceReview("archive", "Verify the source and release identity in the SPEC.")


_LOCAL_FILE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")
_FEDORA_REPO = re.compile(r"https://src\.fedoraproject\.org/rpms/([A-Za-z0-9_][A-Za-z0-9_.+-]*)/?")


def _local_review(raw: str, url: str | None, mode: TrackingMode) -> SourceReview | None:
    if match := _FEDORA_REPO.fullmatch(url or ""):
        if mode == "watching":
            return None
        # The dist-git slug identifies a source package, not a binary or a release branch.
        return SourceReview(
            "dist_git", "Confirm the packaging branch and sync policy.", url,
            distribution_url=f"https://packages.fedoraproject.org/pkgs/{match[1]}/",
        )
    if mode == "watching":
        return SourceReview("local", "Local Source0:", raw)
    return SourceReview("local", "Check how this local source is maintained.", raw)
