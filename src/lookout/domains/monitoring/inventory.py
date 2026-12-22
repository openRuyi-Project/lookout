# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Read a single published inventory. A missing release track does not erase Source0."""

import json
import sqlite3
from collections.abc import Set
from dataclasses import dataclass, replace
from types import MappingProxyType

from lookout.config import PackagePolicy, ResolvedCatalog, VersionTrack
from lookout.config.versions import crate_series
from lookout.domains.rpm_spec.models import (
    SourceIdentity,
    SpecFact,
    TargetSpecSummary,
    decode_spec_fact,
    is_usable_rpm_version,
)
from lookout.domains.upstream_requirements.models import public_pypi_version
from lookout.domains.upstream_version.models import (
    decode_upstream_version_fact,
    extract_primary_source_url,
    parse_semver,
    resolve_source_release,
    source_snapshot,
    source_tag,
    track_registry_identity,
)
from lookout.kernel import StorageError, read_meta_state, read_published_head, read_tx

from .models import Subject, mapped_package
from .review import SourceReview, source_review


@dataclass(frozen=True, slots=True)
class Entry:
    subject: Subject
    anchor: str | None
    deadline: int
    candidate_deadline: int
    origin: str
    track: str | None
    version_state: str
    dependents: int
    tests: tuple[TargetSpecSummary, ...]
    bundled: bool
    source0: str | None = None
    review: SourceReview | None = None


@dataclass(frozen=True, slots=True)
class Inventory:
    stream_id: str
    revision: int
    head: str
    entries: dict[str, Entry]
    total: int

    def input_drift(self, other: Inventory) -> str | None:
        """Return the first reason an in-flight result cannot be published."""
        if self.stream_id != other.stream_id or self.head != other.head:
            return "stream or Git HEAD changed"
        if self.entries.keys() != other.entries.keys():
            return "package set changed"
        # versions is derived from every entry below. Comparing that shared
        # mapping once per package would make the drift check quadratic.
        for name, entry in self.entries.items():
            fresh = other.entries[name]
            subject = replace(entry.subject, versions=fresh.subject.versions)
            # The result retains its original deadlines. Only a shorter
            # lease could let it outlive its evidence.
            if fresh.deadline < entry.deadline:
                return "SPEC lease shortened"
            if fresh.subject.candidate != subject.candidate:
                return "candidate changed"
            if fresh.candidate_deadline < entry.candidate_deadline:
                return "candidate lease shortened"
            if replace(
                entry, subject=subject, deadline=fresh.deadline,
                candidate_deadline=fresh.candidate_deadline,
            ) != fresh:
                return "package inputs changed"
        return None


def _candidate(row: sqlite3.Row, policy: PackagePolicy, track: VersionTrack | None) -> str | None:
    if not track or not row["version_json"] or not track_registry_identity(
        track.source, track.options
    ):
        return None
    fact = decode_upstream_version_fact(row["version_json"], expected_name=row["name"])
    candidate = fact.release_candidate(
        policy, track, spec_commit=row["spec_commit"], packaged_version=row["packaged_version"]
    )
    return candidate[1] if candidate else None


def _source(row: sqlite3.Row) -> SpecFact | None:
    if not row["spec_json"]:
        return None
    spec = decode_spec_fact(row["spec_json"])
    if (
        spec.name == row["name"]
        and spec.spec_commit == row["spec_commit"]
        and spec.version == row["packaged_version"]
    ):
        return spec
    return None


def identify_source(
    base: Subject, spec: SpecFact | SourceIdentity, track: VersionTrack | None
) -> tuple[Subject, str]:
    binding = track_registry_identity(track.source, track.options) if track else None
    release, conflict = resolve_source_release(spec, binding)
    if release:
        return replace(
            base,
            ecosystem=release.ecosystem,
            project=release.name,
            version=release.version,
            source_url=release.url,
        ), ("source0_track_conflict" if conflict else "source0")
    if conflict:
        return base, "conflict"
    if snapshot := source_snapshot(spec):
        return replace(
            base, source_repository=snapshot[0], source_commit=snapshot[1]
        ), "source_commit"
    if binding:
        return replace(base, ecosystem=binding[0], project=binding[1]), "track"
    if tagged := source_tag(spec):
        repo, tag = tagged
        return replace(base, ecosystem="GIT", project=repo, version=tag), "source_tag"
    # An unresolved Source0 must not be bypassed with a homepage-based tag guess.
    rule = base.monitors.get("security", {})
    if (
        rule.get("ecosystem") == "GIT" and spec.url and spec.url == rule.get("name")
        and not any(item.number == 0 for item in spec.sources)
    ):
        return replace(base, source_repository=spec.url), "reviewed_repository"
    return base, "no_registry"


@dataclass(frozen=True, slots=True)
class TrackProposal:
    review_reason: str
    proposed_track: dict[str, str] | None = None
    proposed_watch: dict[str, object] | None = None


def track_proposal(
    entry: Entry, policy: PackagePolicy, *, known: Set[str], removed: frozenset[str]
) -> TrackProposal:
    """Suggestions for review only. A watch must never become a namesake rule."""
    s = entry.subject
    if entry.track or entry.version_state != "untracked":
        return TrackProposal("already_bound")
    if s.name in removed:
        return TrackProposal("overlay_removed")
    if any(key in known for key in policy.watch):
        return TrackProposal("watch_only")
    if policy.comparison_track != s.name or policy.watch:
        return TrackProposal("explicit_policy")
    if entry.origin == "source_tag" and s.go_module:
        from .ecosystems import go_proposal

        # A module probe must not replace the Git identity used for advisories.
        rule = go_proposal(s, entry.source0)
        if not rule:
            return TrackProposal("needs_module_review")
        key = f"{s.name}@release"
        if key in removed:
            return TrackProposal("overlay_removed")
        if key in known:
            return TrackProposal("auxiliary_exists")
        return TrackProposal("go_root_release", proposed_watch={"track_id": key, "track": rule})
    if entry.origin != "source0":
        return TrackProposal("needs_registry_identity")
    return _registry_proposal(s)


def _registry_proposal(s: Subject) -> TrackProposal:
    if not s.project:
        return TrackProposal("needs_registry_identity")
    if s.ecosystem == "PyPI":
        if s.version != s.rpm_version:
            return TrackProposal("version_mismatch")
        version = public_pypi_version(s.version)
        if version is None or version.is_prerelease:
            return TrackProposal("needs_release_policy")
        return TrackProposal("pypi_release", {"source": "pypi", "pypi": s.project})
    if s.ecosystem != "crates.io":
        return TrackProposal("needs_release_policy")
    # The series compares the numeric base. Withdrawal checks need the original +build.
    base = s.rpm_version
    if not base or parse_semver(s.version) != (base, None):
        return TrackProposal("needs_release_policy")
    series = crate_series(base)
    # The name can corroborate a maintenance line, never establish crate identity.
    if series == base or s.name != f"rust-{s.project.replace('_', '-')}-{series}":
        return TrackProposal("needs_series_policy")
    return TrackProposal(
        "crate_series", {"source": "crates_index", "cratesio": s.project, "series": series}
    )


def _inspection(
    spec: SpecFact | None, catalog: ResolvedCatalog, stream: str, enabled: bool
) -> tuple[tuple[TargetSpecSummary, ...], SourceReview | None]:
    # Architecture diagnostics survive version disagreement. Monitor polls do not
    # consume the review or need to retain all package target declarations.
    if not enabled or not spec:
        return (), None
    mode = catalog.tracking_mode(spec.name, stream)
    return tuple(spec.targets.values()), source_review(spec, mode)


def _entry(
    row: sqlite3.Row, catalog: ResolvedCatalog, stream: str, versions: dict[str, str],
    *, include_targets: bool,
) -> Entry:
    name = str(row["name"])
    policy = catalog.policy_for(name, stream)
    track = catalog.tracks.get(policy.comparison_track or "")
    spec = _source(row)
    subject = Subject(
        name,
        "",
        monitors=policy.monitors,
        disabled=policy.disabled_monitors,
        versions=MappingProxyType(versions),
        mappings=catalog.dependencies.packages,
    )
    origin = "unavailable"
    tag_archive = None
    checks, review = _inspection(spec, catalog, stream, include_targets)
    if spec and spec.version and is_usable_rpm_version(spec.version):
        versions[name] = spec.version
        subject = replace(
            subject,
            version=spec.version,
            rpm_version=spec.version,
            cves=spec.cve_ids,
            go_module=spec.go_module,
            sources=tuple(ref.location for ref in spec.sources),
        )
        subject, origin = identify_source(subject, spec, track)
        if origin == "source_tag":
            tag_archive = extract_primary_source_url(spec)
        elif origin in {"track", "source0"} and (candidate := _candidate(row, policy, track)):
            subject = replace(subject, candidate=candidate)
    return Entry(
        subject,
        row["spec_commit"],
        row["spec_due"] or 0,
        row["version_due"] or 0,
        origin,
        track.track_id if track else None,
        row["version_state"],
        row["reverse_dep_count"],
        checks,
        bool(spec and spec.has_bundled_vendor),
        tag_archive,
        review,
    )


def monitor_scope(
    check: str, selected: frozenset[str], catalog: ResolvedCatalog
) -> frozenset[str]:
    """Extra providers are read-only inputs. An empty scope means the entire stream."""
    if check == "ecosystems":  # CPAN may discover a provider in another distribution.
        return frozenset()
    if check == "registry" and selected:
        rust = mapped_package("rust", catalog.dependencies.packages)
        return selected | {rust} if rust else selected
    return selected


def package_selection(names: frozenset[str]) -> tuple[str, tuple[str, ...]]:
    """Filter before decoding SPEC facts, without one SQL variable per package."""
    if not names:
        return "", ()
    return "AND p.name IN (SELECT value FROM json_each(?))", (json.dumps(sorted(names)),)


def load_inventory(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    stream: str,
    now: int,
    *,
    explain: str | None = None,
    selected: frozenset[str] = frozenset(),
    gaps: bool = False,
    limit: int = 0,
) -> Inventory:
    """Read all providers unless the caller supplies a self-contained selection."""
    scope, params = package_selection(frozenset({explain}) if explain is not None else selected)
    versions: dict[str, str] = {}
    with read_tx(conn):
        head = read_published_head(conn, catalog, stream)
        if not head:
            raise StorageError(f"{stream}: no published SPEC inventory")
        revision = read_meta_state(conn).revision
        rows = conn.execute(
            f"""
            SELECT p.name, p.packaged_version, p.spec_commit, x.version_state, x.reverse_dep_count,
                   s.stale_at spec_due, sf.fact_json spec_json,
                   v.stale_at version_due, vf.fact_json version_json
            FROM packages p JOIN package_projection x USING(pkg_id)
            LEFT JOIN observation_checks s ON s.pkg_id=p.pkg_id AND s.domain='rpm_spec'
                AND s.check_state IN ('ok','degraded') AND s.input_fingerprint=s.attempt_fingerprint
                AND s.stale_at > ?
            LEFT JOIN observation_facts sf ON sf.pkg_id=s.pkg_id AND sf.domain=s.domain
            LEFT JOIN observation_checks v ON v.pkg_id=p.pkg_id AND v.domain='upstream_version'
                AND v.check_state='ok' AND v.input_fingerprint=v.attempt_fingerprint
                AND v.stale_at > ? AND v.fact_state='outdated'
            LEFT JOIN observation_facts vf ON vf.pkg_id=v.pkg_id AND vf.domain=v.domain
            WHERE p.stream_id=? {scope}
                AND (NOT ? OR x.version_state='untracked')
            ORDER BY x.reverse_dep_count DESC, p.name LIMIT ?
        """,
            (now, now, stream, *params, gaps, limit or -1),
        )
        # The version map is populated exactly once and exposed only after the scan.
        # A full monitor run does not need to retain thousands of target/patch lists.
        inspect = gaps or explain is not None
        entries = {
            row["name"]: _entry(row, catalog, stream, versions, include_targets=inspect)
            for row in rows
        }
        total = len(entries)
        if gaps and limit:
            total = conn.execute(
                "SELECT count(*) FROM package_projection "
                "WHERE stream_id=? AND version_state='untracked'",
                (stream,),
            ).fetchone()[0]
    return Inventory(
        stream,
        revision,
        head,
        entries,
        total,
    )
