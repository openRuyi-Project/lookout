# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0


"""Package evidence. Current source agreement is not a stored build result."""

import json
import sqlite3
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, replace
from itertools import groupby
from operator import itemgetter
from typing import Literal, NamedTuple

from fastapi import HTTPException
from pydantic import TypeAdapter

from lookout.config import BuildTarget, PackagePolicy, ResolvedCatalog, StreamConfig
from lookout.domains.monitoring.inventory import identify_source
from lookout.domains.monitoring.kev import KevFeed, read_kev
from lookout.domains.monitoring.models import Finding, Subject, effective_disabled, rule_fingerprint
from lookout.domains.monitoring.review import SourceReview, source_review
from lookout.domains.obs_build.models import (
    ObsBuildFact,
    ObsFlavorBuild,
    ObsLastSuccess,
    ObsTargetBuild,
    decode_obs_build_fact,
    obs_status_label,
)
from lookout.domains.obs_build.view import read_source_match
from lookout.domains.requires.models import (
    REQUIRES_DOMAIN_ID,
    RequiresFact,
    UnmetRequirement,
    decode_requires_fact,
)
from lookout.domains.requires.repository import (
    Issue,
    ProviderMatch,
    RepositoryView,
    repository_states,
    repository_views,
)
from lookout.domains.rpm_spec.models import (
    SourceIdentity,
    SpecFact,
    current_source_identity,
    decode_spec_fact,
    is_usable_rpm_version,
)
from lookout.domains.upstream_requirements.models import (
    UPSTREAM_REQUIREMENTS_DOMAIN_ID,
    RequirementAssessment,
    UpstreamRequirementsFact,
    decode_upstream_requirements_fact,
)
from lookout.domains.upstream_version.models import (
    VERSION_DOMAIN_ID,
    UpstreamVersionFact,
    decode_upstream_version_fact,
    track_registry_identity,
)
from lookout.kernel import StorageError, read_meta_state, read_published_head, read_tx
from lookout.kernel.projection import MONITOR_DOMAINS
from lookout.kernel.query import read_projected_package
from lookout.kernel.streams import bound_build_targets
from lookout.web.cache import entity_tag, if_none_match_satisfied
from lookout.web.context import Dependent, probe_times, source_permalink, static_dependents
from lookout.web.listing import (
    DOMAIN_LABELS,
    PackageListItem,
    StreamTab,
    public_item,
    review_domains,
)


@dataclass(frozen=True, slots=True)
class ObservationStatusView:
    """Domain observation check health and freshness metadata on a package detail view."""

    domain: str
    label: str
    fact_state: str
    check_state: str
    observed_at: int | None
    checked_at: int | None
    stale_at: int | None
    is_stale: bool
    failure_count: int
    last_error: str | None


@dataclass(frozen=True, slots=True)
class ObsFlavorView:
    """Per-flavor OBS build status and historical last-success record."""

    package: str
    raw_status: str
    status_label: str
    reason: str | None
    srcmd5: str | None
    last_success: ObsLastSuccess | None
    history_unresolved: bool
    log_url: str | None


@dataclass(frozen=True, slots=True)
class ObsTargetView:
    """Per-target OBS build state, underlying multibuild flavors, and sub-stage diagnostics."""

    target_id: str
    label: str
    repository: str
    architecture: str
    raw_status: str
    status_label: str
    log_url: str | None
    history_confirmed: bool
    history_error: str | None
    status_error: str | None
    flavors: tuple[ObsFlavorView, ...]


@dataclass(frozen=True, slots=True)
class ObsDossierView:
    """OBS build evidence separating live status, current source match, and past success."""

    obs_api_url: str
    obs_project: str
    in_obs_inventory: bool
    fact_state: str
    current_source_match: bool | None
    stored_source_success: bool | None
    last_successful_version: str | None
    source_index_confirmed: bool
    source_index_error: str | None
    targets: dict[str, ObsTargetView]


@dataclass(frozen=True, slots=True)
class StreamPeer(StreamTab):
    """Presence describes stored rows. Only a published inventory proves absence."""

    present: bool
    inventory_published: bool
    packaged_version: str | None = None
    packaged_release: str | None = None
    spec_commit: str | None = None


def _stream_peers(
    conn: sqlite3.Connection, catalog: ResolvedCatalog, name: str
) -> dict[str, StreamPeer]:
    # The database retains disabled streams. Only the current catalog defines the comparison.
    slots = ",".join("?" for _ in catalog.streams)
    rows = {
        row["stream_id"]: row
        for row in conn.execute(
            "SELECT stream_id, packaged_version, packaged_release, spec_commit "
            f"FROM packages WHERE name = ? AND stream_id IN ({slots})",
            (name, *catalog.streams),
        )
    }
    return {
        sid: StreamPeer(
            display_name=stream.display_name,
            present=sid in rows,
            inventory_published=read_published_head(conn, catalog, sid) is not None,
            **rows.get(sid, {"stream_id": sid}),
        )
        for sid, stream in catalog.streams.items()
    }


@dataclass(frozen=True, slots=True)
class MonitoringView(Finding):
    """A retained provider fact can outlive its scope, its inputs or the check itself."""

    spec_commit: str | None = None
    packaged_version: str | None = None
    ecosystem: str | None = None
    project: str | None = None
    version: str | None = None
    candidate: str | None = None
    identity_origin: str | None = None
    rule_fingerprint: str | None = None
    check_state: str = "not_applicable"
    observed_at: int | None = None
    disabled: bool = False
    historical: bool = False
    is_stale: bool = False

    def matches_track(self, catalog: ResolvedCatalog, policy: PackagePolicy) -> bool:
        # Direct archives identify themselves; Go archive URLs need the module track.
        if self.identity_origin != "track" and not (
            self.identity_origin == "source0" and self.ecosystem == "Go"
        ):
            return True
        if self.domain == "security" and "security" in policy.monitors:
            return True
        track = catalog.tracks.get(policy.comparison_track or "")
        return track is not None and track_registry_identity(track.source, track.options) == (
            self.ecosystem, self.project
        )

    def matches_release(self, item: _Source, candidate: tuple[str, str] | None) -> bool:
        if not self.uses_spec:
            return True
        if self.spec_commit != item.spec_commit or self.packaged_version != item.packaged_version:
            return False
        return self.candidate is None or candidate == (
            f"{self.ecosystem}:{self.project}", self.candidate
        )

    @property
    def label(self) -> str:
        return DOMAIN_LABELS[self.domain]


_MONITOR = TypeAdapter(MonitoringView)


@dataclass(frozen=True, slots=True)
class _Source:
    name: str
    spec_commit: str | None
    packaged_version: str | None

    def matches(self, spec: SpecFact | SourceIdentity) -> bool:
        return (spec.name, spec.spec_commit, spec.version) == (
            self.name, self.spec_commit, self.packaged_version
        )


# A failed parse can retain both the previous SPEC and its commit. A changed
# attempt invalidates dependent conclusions even before their own TTL expires.
SPEC_INPUT_SQL = """
    NOT EXISTS (
        SELECT 1 FROM observation_checks src
        WHERE src.pkg_id=p.pkg_id AND src.domain='rpm_spec'
          AND (src.check_state NOT IN ('ok','degraded')
               OR src.input_fingerprint != src.attempt_fingerprint
               OR src.stale_at IS NULL OR src.stale_at <= :ts)
    )
"""
_BOUND_DOMAINS = ",".join(f"'{name}'" for name in sorted(MONITOR_DOMAINS - {"github"}))

# A compiler can be upgraded between two monitor passes. Check just the saved
# providers in the same snapshot as the detail or queue, not the whole stream.
_CURRENT_INPUT = f"""
    c.attempt_fingerprint = c.input_fingerprint
    AND (c.domain NOT IN ({_BOUND_DOMAINS}, 'requires') OR {SPEC_INPUT_SQL})
    AND (c.domain NOT IN ('ecosystem_requires', 'toolchain') OR NOT EXISTS (
        SELECT 1 FROM json_each(f.fact_json, '$.providers') dep
        WHERE NOT EXISTS (
            SELECT 1 FROM packages provider JOIN observation_checks spec USING (pkg_id)
            WHERE provider.stream_id=p.stream_id AND provider.name=dep.value ->> 0
              AND provider.packaged_version=dep.value ->> 1
              AND spec.domain='rpm_spec' AND spec.check_state IN ('ok', 'degraded')
              AND spec.input_fingerprint=spec.attempt_fingerprint AND spec.stale_at > :ts
        )
    ))
"""


def _current(
    row: sqlite3.Row | None, ts: int, states: tuple[str, ...] = ("ok",)
) -> bool:
    return bool(
        row and row["current_input"] and row["check_state"] in states
        and row["stale_at"] is not None and row["stale_at"] > ts
    )


def _monitoring(
    facts: dict[str, str],
    checks: dict[str, sqlite3.Row],
    policy: PackagePolicy,
    item: _Source,
    published: bool,
    candidate: tuple[str, str] | None,
    ts: int,
    *,
    catalog: ResolvedCatalog,
    sparse: bool = False,
) -> dict[str, MonitoringView]:
    views: dict[str, MonitoringView] = {}
    off = effective_disabled(policy.disabled_monitors)
    domains = checks.keys() if sparse else checks.keys() | off
    for domain in sorted(MONITOR_DOMAINS.intersection(domains)):
        disabled = domain in off
        if domain not in facts:
            state = "disabled" if disabled else checks[domain]["check_state"]
            views[domain] = MonitoringView(
                domain, state, "No stored evidence", check_state=state, disabled=disabled
            )
            continue
        try:
            fact = _MONITOR.validate_json(facts[domain], strict=True)
        except ValueError as exc:
            raise StorageError(f"invalid {domain} evidence for {item.name!r}") from exc
        if fact.domain != domain:
            raise StorageError(f"mismatched {domain} evidence for {item.name!r}")
        row = checks[domain]
        stale = row["stale_at"] is not None and row["stale_at"] <= ts
        historical = (
            disabled or not published or not _current(row, ts)
            or fact.rule_fingerprint != rule_fingerprint(domain, policy.monitors)
            or not fact.bindings_current(catalog.dependencies.packages)
            or not fact.matches_track(catalog, policy)
            or not fact.matches_release(item, candidate)
        )
        views[domain] = replace(
            fact, disabled=disabled, is_stale=stale, historical=historical,
            observed_at=row["observed_at"], check_state=row["check_state"],
        )
    return views


type SecurityState = Literal[
    "disabled", "not_configured", "needs_spec", "not_checked", "failed", "stale",
    "outdated", "unknown", "no_match", "advisory",
]


class _SecurityMessage(NamedTuple):
    text: str
    hint: str
    kind: str = "neutral"


SECURITY_MESSAGES: dict[SecurityState, _SecurityMessage] = {
    "disabled": _SecurityMessage("Disabled", "The package policy turns off security checks."),
    "not_configured": _SecurityMessage(
        "Not configured", "No automatic security check applies to this package."
    ),
    "needs_spec": _SecurityMessage(
        "Awaiting SPEC", "Refresh the source inventory before checking advisory coverage."
    ),
    "not_checked": _SecurityMessage(
        "Not checked", "Run the security check for this package and stream."
    ),
    "failed": _SecurityMessage(
        "Check failed", "Review collection diagnostics and retry. No current result.", "warn"
    ),
    "stale": _SecurityMessage("Stale", "Refresh the expired check before using it.", "warn"),
    "outdated": _SecurityMessage(
        "Recheck needed", "Recheck the current source and rules. Earlier results no longer apply."
    ),
    "unknown": _SecurityMessage(
        "Inconclusive", "Verify the upstream identity and exact release or commit."
    ),
    "no_match": _SecurityMessage(
        "No match", "Check upstream for new notices. This result covers only the query shown."
    ),
    "advisory": _SecurityMessage(
        "Advisory match",
        "Impact unconfirmed. Check backports, published RPMs and the running configuration.",
        "warn",
    ),
}


@dataclass(frozen=True, slots=True)
class SecurityReview:
    """The local check and any retained provider evidence have different clocks."""

    state: SecurityState
    source: str | None = None
    checked_at: int | None = None
    last_attempt_at: int | None = None

    @property
    def message(self) -> _SecurityMessage:
        return SECURITY_MESSAGES[self.state]


def _usable_spec(published: bool, checks: dict[str, sqlite3.Row], ts: int) -> bool:
    return published and _current(checks.get("rpm_spec"), ts, ("ok", "degraded"))


def _advisory_feed(conn: sqlite3.Connection, row: sqlite3.Row | None, ts: int) -> KevFeed:
    if row and row["fact_state"] == "advisory" and _current(row, ts):
        return read_kev(conn, ts)
    return KevFeed("missing")


def _apply_kev(
    views: dict[str, MonitoringView], feed: KevFeed, known: frozenset[str]
) -> None:
    # A catalog refresh can change priority without changing a package observation.
    # With no separate catalog, retain only the check's own time-bounded verification.
    signal = views.get("security")
    if not signal or signal.historical or signal.state != "advisory" or feed.state == "missing":
        return
    ids = [v for v in signal.advisory_ids if v.startswith("CVE-")]
    matches = tuple(sorted(known.intersection(ids))) if ids and feed.state == "current" else None
    views["security"] = replace(signal, kev_ids=matches)


def _unchecked(
    catalog: ResolvedCatalog, policy: PackagePolicy, spec: SpecFact | SourceIdentity | None,
    item: _Source, usable: bool,
) -> SecurityState:
    # The monitor is sparse. No record can also mean an automatic check has not run.
    if not (
        usable and spec and spec.version
        and is_usable_rpm_version(spec.version)
        and item.matches(spec)
    ):
        return "needs_spec"
    subject, origin = identify_source(
        Subject(item.name, spec.version, monitors=policy.monitors), spec,
        catalog.tracks.get(policy.comparison_track or ""),
    )
    if subject.security_provider:
        return "not_checked"
    return "unknown" if origin == "conflict" else "not_configured"


def _security_review(
    state: SecurityState, signal: MonitoringView | None, check: sqlite3.Row | None,
) -> SecurityReview:
    if check is None:
        return SecurityReview(state)
    # Never attribute a retained query to a newer rule or a failed attempt.
    source = None
    if signal and signal.query:
        source = "NVD" if signal.query[0] == "NVD" else "OSV"
    return SecurityReview(state, source, check["checked_at"], check["last_attempt_at"])


def _review_state(signal: MonitoringView | None) -> SecurityState | None:
    """Only missing or retired checks need a fresh look at possible coverage."""
    if signal is None:
        return None
    if signal.disabled:
        return "disabled"
    if signal.check_state in ("untracked", "not_applicable"):
        return None
    if signal.check_state in ("degraded", "error"):
        return "failed"
    if signal.is_stale:
        return "stale"
    if signal.historical or signal.check_state != "ok":
        return "outdated"
    if signal.state == "advisory":
        return "advisory"
    if signal.state == "no_match" and signal.query:
        return "no_match"
    return "unknown"


@dataclass(frozen=True, slots=True)
class UpstreamTracking:
    """Effective tracking for this stream, independent of the last recorded evidence."""

    comparison_track: str | None
    track_defined: bool
    track_label: str | None
    watches: tuple[str, ...]
    notes: str | None
    pending_collection: bool


def _tracking(
    catalog: ResolvedCatalog, policy: PackagePolicy, fact: UpstreamVersionFact | None
) -> UpstreamTracking:
    track = catalog.tracks.get(policy.comparison_track or "")
    watches = catalog.active_watches(policy)
    return UpstreamTracking(
        comparison_track=policy.comparison_track,
        track_defined=track is not None,
        track_label=policy.track_label,
        watches=tuple(w.track_id for w in watches),
        notes=policy.notes,
        pending_collection=fact is not None and not fact.matches_tracking(policy, track, watches),
    )


@dataclass(frozen=True, slots=True)
class RuntimeLink:
    name: str
    owner: str
    constraint: str | None
    targets: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PackageDetailView:
    """Single-package evidence dossier evaluated in one consistent WAL snapshot."""

    revision: int
    stream_id: str
    stream_display_name: str
    streams: tuple[StreamPeer, ...]
    targets: tuple[BuildTarget, ...]
    item: PackageListItem
    observations: tuple[ObservationStatusView, ...]
    spec: SpecFact | None
    obs_build: ObsDossierView | None
    upstream_version: UpstreamVersionFact | None
    upstream_tracking: UpstreamTracking
    source_review: SourceReview | None
    runtime_links: tuple[RuntimeLink, ...]
    requires: RequiresFact | None
    published_providers: dict[str, RepositoryView]
    rpm_names: dict[str, str]
    requires_disabled: bool
    requires_pending: bool
    upstream_requirements: UpstreamRequirementsFact | None
    upstream_requirements_historical: bool
    monitoring: dict[str, MonitoringView]
    security: SecurityReview
    spec_url: str | None
    probe_checked_at: dict[str, int]
    dependents: tuple[Dependent, ...]
    inventory_published: bool = False

    @property
    def version_check(self) -> ObservationStatusView | None:
        return next((s for s in self.observations if s.domain == VERSION_DOMAIN_ID), None)

    @property
    def comparison_changed(self) -> bool:
        fact = self.upstream_version
        return fact is not None and (
            fact.spec_commit != self.item.spec_commit
            or fact.packaged_version != self.item.packaged_version
            or fact.fact_state != self.item.version_state
        )

    @property
    def obs_coordinates(self) -> set[tuple[str, str, str]]:
        return {(t.target_id, t.repository, t.architecture) for t in self.targets}

    @property
    def requires_check(self) -> ObservationStatusView | None:
        return next((s for s in self.observations if s.domain == REQUIRES_DOMAIN_ID), None)


def release_comparison(
    fact: UpstreamRequirementsFact,
) -> list[tuple[RequirementAssessment | None, RequirementAssessment | None]]:
    """Only pair like conditions. A changed marker must not inherit another row's verdict."""
    current, candidate = (
        {(r.dependency, r.extras, r.marker, r.target_ids): r for r in scope.assessments}
        for scope in (fact.current, fact.upgrade)
    )
    return [(current.get(key), candidate.get(key)) for key in candidate | current]


def _to_obs_flavor_view(flavor: ObsFlavorBuild) -> ObsFlavorView:
    return ObsFlavorView(
        package=flavor.package,
        raw_status=flavor.raw_status,
        status_label=obs_status_label(flavor.raw_status),
        reason=flavor.reason,
        srcmd5=flavor.srcmd5,
        last_success=flavor.last_success,
        history_unresolved=flavor.history_unresolved,
        log_url=flavor.log_url,
    )


def _to_obs_target_view(target: ObsTargetBuild) -> ObsTargetView:
    return ObsTargetView(
        target_id=target.target_id,
        label=target.label,
        repository=target.repository,
        architecture=target.architecture,
        raw_status=target.raw_status,
        status_label=obs_status_label(target.raw_status),
        log_url=target.log_url,
        history_confirmed=target.history_confirmed,
        history_error=target.history_error,
        status_error=target.status_error,
        flavors=tuple(_to_obs_flavor_view(fl) for fl in target.flavors),
    )


def _obs_view(fact: ObsBuildFact, current_source_match: bool | None) -> ObsDossierView:
    return ObsDossierView(
        obs_api_url=fact.obs_api_url,
        obs_project=fact.obs_project,
        in_obs_inventory=fact.in_obs_inventory,
        fact_state=fact.fact_state,
        current_source_match=current_source_match,
        stored_source_success=fact.source_success,
        last_successful_version=fact.last_successful_version,
        source_index_confirmed=fact.source_index_confirmed,
        source_index_error=fact.source_index_error,
        targets={tid: _to_obs_target_view(t) for tid, t in fact.targets.items()},
    )


def _status(row: sqlite3.Row, ts: int) -> ObservationStatusView:
    domain = str(row["domain"])
    deadline = row["stale_at"]
    return ObservationStatusView(
        domain=domain,
        label=DOMAIN_LABELS.get(domain, domain),
        fact_state=row["fact_state"],
        check_state=row["check_state"],
        observed_at=row["observed_at"],
        checked_at=row["checked_at"],
        stale_at=deadline,
        is_stale=deadline is not None and deadline <= ts,
        failure_count=row["failure_count"],
        last_error=row["last_error"],
    )


def _obs_evidence(
    conn: sqlite3.Connection, stream: StreamConfig, name: str, row: sqlite3.Row | None, ts: int
) -> tuple[ObsBuildFact | None, bool | None]:
    if row is None or row["fact_json"] is None:
        return None, None
    try:
        fact = decode_obs_build_fact(row["fact_json"], expected_name=name)
        if not row["current_input"] or row["stale_at"] is None or row["stale_at"] <= ts:
            return fact, None
        return fact, read_source_match(conn, stream, fact, now=ts)
    except ValueError as exc:
        raise StorageError(f"invalid OBS evidence for {name!r}") from exc


def _version_fact(name: str, facts: dict[str, str]) -> UpstreamVersionFact | None:
    try:
        return (
            decode_upstream_version_fact(facts[VERSION_DOMAIN_ID], expected_name=name)
            if VERSION_DOMAIN_ID in facts
            else None
        )
    except ValueError as exc:
        raise StorageError(f"invalid upstream_version evidence for {name!r}") from exc


def _decode_detail_facts(
    name: str, facts: dict[str, str]
) -> tuple[
    SpecFact | None,
    UpstreamVersionFact | None,
    UpstreamRequirementsFact | None,
]:
    try:
        spec = decode_spec_fact(facts["rpm_spec"]) if "rpm_spec" in facts else None
    except ValueError as exc:
        raise StorageError(f"invalid SPEC evidence for {name!r}") from exc
    version = _version_fact(name, facts)
    try:
        upstream_reqs = (
            decode_upstream_requirements_fact(
                facts[UPSTREAM_REQUIREMENTS_DOMAIN_ID], expected_name=name
            )
            if UPSTREAM_REQUIREMENTS_DOMAIN_ID in facts
            else None
        )
    except ValueError as exc:
        raise StorageError(f"invalid upstream_requirements evidence for {name!r}") from exc
    return spec, version, upstream_reqs


def _current_names(
    spec: SpecFact | None, source: _Source, stream: StreamConfig, usable: bool
) -> dict[str, str]:
    if not usable or not spec or not source.matches(spec):
        return {}
    return {
        tid: t.rpm_name for tid, t in spec.targets.items()
        if t.status == "ok" and t.rpm_name and tid in stream.targets
        and t.architecture == stream.targets[tid].architecture
    }


def _tracking_review(
    conn: sqlite3.Connection, stream: StreamConfig, item: PackageListItem, spec: SpecFact | None,
    usable: bool, source: _Source, names: dict[str, str],
) -> tuple[SourceReview | None, tuple[RuntimeLink, ...]]:
    if not usable or not spec or not source.matches(spec):
        return None, ()
    review = source_review(spec, item.tracking_mode)
    if review and review.kind == "local":
        return review, _runtime_links(conn, stream, spec, names)
    return review, ()


def _runtime_links(
    conn: sqlite3.Connection, stream: StreamConfig, spec: SpecFact, names: dict[str, str]
) -> tuple[RuntimeLink, ...]:
    # A default tool may be shipped by a subpackage. Keep its owner and predicate:
    # a matching source name supports navigation, not proof of dependency closure.
    edges: dict[tuple[str, str, str | None], dict[str, None]] = {}
    for tid, rpm in names.items():
        target = spec.targets[tid]
        binaries = {rpm, *target.subpackages}
        for cap, constraint, owners in target.runtime_owners:
            if cap == spec.name or cap in binaries:
                continue
            for owner in owners:
                if owner in binaries:
                    edges.setdefault((cap, owner, constraint), {})[tid] = None
    if not edges:
        return ()
    matches = {row[0] for row in conn.execute(
        "SELECT name FROM packages WHERE stream_id=? AND name IN (SELECT value FROM json_each(?))",
        (stream.stream_id, json.dumps(list({key[0] for key in edges}))),
    )}
    return tuple(
        RuntimeLink(name, owner, constraint, tuple(targets))
        for (name, owner, constraint), targets in edges.items()
        if name in matches
    )


def _dependency_evidence(
    stream: StreamConfig, item: PackageListItem, raw: str | None,
) -> tuple[RequiresFact | None, bool]:
    if raw is None:
        return None, False
    try:
        fact = decode_requires_fact(raw, expected_name=item.name)
    except ValueError as exc:
        raise StorageError(f"invalid requires evidence for {item.name!r}") from exc
    return fact, not fact.applies_to(item.requires_state, item.spec_commit, stream.targets)


def _pending(check: sqlite3.Row | None, ts: int) -> bool:
    if check is None or check["check_state"] == "not_applicable":
        return False
    return check["next_due_at"] <= ts or not _current(check, ts)


def _publication(
    conn: sqlite3.Connection, stream: StreamConfig, states: dict[str, str],
    published: bool, names: dict[str, str], fact: RequiresFact | None, historical: bool,
) -> dict[str, RepositoryView]:
    # Delivery is independent of any missing, disabled or overdue dependency check.
    if not published:
        return {}
    return repository_views(conn, stream, states, None if historical else fact, names)


class GapReview(NamedTuple):
    visible: int
    matched: int
    review: int
    unchecked: int
    omitted: int
    unknown: int

    @property
    def label(self) -> str:
        if self.review:
            return "Needs review"
        if self.unchecked or self.omitted or self.unknown:
            return "Partial coverage"
        return "Providers found"


def gap_review(view: PackageDetailView) -> GapReview | None:
    """Use the same target-level denominator as the worklist, before folding display rows."""
    if not view.requires or not view.inventory_published:
        return None
    targets = view.requires.targets.values()
    total = sum(t.unmet_count for t in targets)
    if not total:
        return None
    visible = sum(len(t.unmet) for t in targets)
    counts = Counter(hit.status for repo in view.published_providers.values() for hit in repo.gaps)
    checked = counts.total() - counts["not_checked"]
    return GapReview(
        visible, counts["matched"], checked - counts["matched"], visible - checked,
        total - visible, sum(t.unknown_count for t in targets),
    )


@dataclass(frozen=True, slots=True)
class DependencyLine:
    issue: Issue
    match: ProviderMatch | None
    declared_by: tuple[str, ...]
    spec_version: str | None

    @property
    def explained(self) -> bool:
        # A provider for a path cannot resolve an unknown SPEC expression.
        return isinstance(self.issue, UnmetRequirement) and (
            self.match is not None and self.match.status == "matched"
        )


def dependency_lines(view: PackageDetailView) -> dict[DependencyLine, list[str]]:
    """Fold identical display evidence only. The API retains each target's artifact hashes."""
    lines: dict[DependencyLine, list[str]] = {}
    if not view.requires:
        return lines
    for tid, t in view.requires.targets.items():
        repo = view.published_providers.get(tid)
        spec = view.spec.targets.get(tid) if view.spec and tid in view.rpm_names else None
        for issues, results in (
            (t.unmet, repo.gaps if repo else ()), (t.unknown, repo.unknown if repo else ())
        ):
            for pos, issue in enumerate(issues):
                hit = replace(results[pos], provider_checksums=()) if results else None
                owners = (
                    spec.owners_for(issue.capability_name, issue.version_constraint)
                    if spec and issue.relation == "requires_run"
                    and not (view.requires_pending or view.requires_disabled)
                    else ()
                )
                line = DependencyLine(issue, hit, owners, spec.version if spec else None)
                lines.setdefault(line, []).append(tid)
    return lines


def _candidate_release(
    item: _Source,
    catalog: ResolvedCatalog,
    policy: PackagePolicy,
    version: UpstreamVersionFact | None,
    checks: dict[str, sqlite3.Row],
    ts: int,
) -> tuple[str, str] | None:
    if version is None or not _current(checks.get(VERSION_DOMAIN_ID), ts):
        return None
    track = catalog.tracks.get(policy.comparison_track or "")
    return version.release_candidate(
        policy, track, spec_commit=item.spec_commit, packaged_version=item.packaged_version
    )


def worklist_monitoring(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    stream_id: str,
    names: tuple[str, ...],
    ts: int,
    *,
    domains: frozenset[str] = MONITOR_DOMAINS,
) -> dict[str, dict[str, MonitoringView]]:
    """Use the worklist's read transaction and clock, not a later detail request per row."""
    if not names:
        return {}
    requested = domains
    if domains.intersection({"license", "toolchain", "ecosystem_requires"}):
        requested = domains | {VERSION_DOMAIN_ID}
    records = conn.execute(
        f"""
        SELECT p.name, p.spec_commit, p.packaged_version, c.domain, c.fact_state,
               c.check_state, c.observed_at, c.stale_at, f.fact_json,
               {_CURRENT_INPUT} AS current_input
        FROM json_each(:names) AS selection
        -- Drive indexed package lookups from the selection, not a JSON scan per row.
        CROSS JOIN packages p ON p.stream_id=:stream AND p.name=selection.value
        JOIN observation_checks c ON c.pkg_id=p.pkg_id
        LEFT JOIN observation_facts f ON f.pkg_id=p.pkg_id AND f.domain=c.domain
        WHERE c.domain IN (SELECT value FROM json_each(:domains))
        ORDER BY p.pkg_id
        """,
        dict(
            names=json.dumps(names), stream=stream_id, domains=json.dumps(sorted(requested)), ts=ts
        ),
    )
    feed = read_kev(conn, ts) if "security" in domains else KevFeed("missing")
    known = feed.ids
    result: dict[str, dict[str, MonitoringView]] = {}
    for name, group in groupby(records, itemgetter("name")):
        checks = {r["domain"]: r for r in group}
        if not MONITOR_DOMAINS.intersection(checks):
            continue
        row = next(iter(checks.values()))
        item = _Source(name, row["spec_commit"], row["packaged_version"])
        policy = catalog.policy_for(name, stream_id)
        facts = {k: r["fact_json"] for k, r in checks.items() if r["fact_json"]}
        latest = checks.get(VERSION_DOMAIN_ID)
        version = (
            _version_fact(name, facts) if latest and latest["fact_state"] == "outdated" else None
        )
        candidate = _candidate_release(item, catalog, policy, version, checks, ts)
        result[name] = _monitoring(
            facts, checks, policy, item, True, candidate, ts,
            catalog=catalog, sparse=True,
        )
        _apply_kev(result[name], feed, known)
    return result


def reviewed_item(item: PackageListItem, checks: dict[str, MonitoringView]) -> PackageListItem:
    fresh = tuple(
        domain for domain in review_domains(item)
        if (signal := checks.get(domain)) and not signal.historical
        and signal.state == getattr(item, domain + "_state")
    )
    return replace(item, fresh_signals=fresh) if fresh else item


def _previous_assessment(
    fact: UpstreamRequirementsFact | None,
    item: PackageListItem,
    catalog: ResolvedCatalog,
    statuses: tuple[ObservationStatusView, ...],
    policy: PackagePolicy,
    candidate: tuple[str, str] | None,
) -> bool:
    if fact is None:
        return False
    if fact.upgrade.version is not None and candidate != (
        f"{fact.ecosystem}:{fact.upstream_name}", fact.upgrade.version
    ):
        return True
    return (
        UPSTREAM_REQUIREMENTS_DOMAIN_ID in policy.disabled_monitors
        or fact.spec_commit != item.spec_commit
        or fact.fact_state != item.upstream_requirements_state
        or fact.mapping_fingerprint != catalog.dependencies.fingerprint
        or any(s.is_stale for s in statuses if s.domain == UPSTREAM_REQUIREMENTS_DOMAIN_ID)
    )


def detail_snapshot(
    conn: sqlite3.Connection,
    catalog: ResolvedCatalog,
    stream: StreamConfig,
    name: str,
    *,
    representation: str,
    theme: str,
    if_none_match: str | None,
    ts: int,
) -> tuple[str, PackageDetailView | None]:
    policy = catalog.policy_for(name, stream.stream_id)
    with read_tx(conn):
        meta = read_meta_state(conn)
        row = read_projected_package(conn, stream.stream_id, name, now=ts)
        if row is None:
            raise HTTPException(404, f"package {name!r} not found in stream {stream.stream_id!r}")
        checks = {
            r["domain"]: r
            for r in conn.execute(
                f"""
                SELECT c.domain, c.fact_state, c.check_state, c.observed_at, c.checked_at,
                       c.last_attempt_at,
                       c.stale_at, c.next_due_at, c.failure_count, c.last_error,
                       {_CURRENT_INPUT} AS current_input, f.fact_json
                FROM observation_checks AS c JOIN packages p USING (pkg_id)
                LEFT JOIN observation_facts AS f ON f.pkg_id = c.pkg_id AND f.domain = c.domain
                    AND c.domain IN ('obs_build', 'toolchain', 'ecosystem_requires')
                WHERE c.pkg_id = :pkg_id ORDER BY c.domain
                """,
                dict(pkg_id=row.pkg_id, ts=ts),
            )
        }
        obs, match = _obs_evidence(conn, stream, name, checks.get("obs_build"), ts)
        statuses = tuple(_status(r, ts) for r in checks.values())
        disabled = REQUIRES_DOMAIN_ID in policy.disabled_monitors
        requires_due = _pending(checks.get(REQUIRES_DOMAIN_ID), ts)
        states = repository_states(conn, stream, ts)
        feed = _advisory_feed(conn, checks.get("security"), ts)
        # Notes are visible here but deliberately absent from the scheduling digest.
        etag = entity_tag(
            meta.revision,
            catalog,
            stream.stream_id,
            representation,
            theme,
            name,
            row.is_stale,
            feed.state,
            tuple((s.domain, s.is_stale, checks[s.domain]["current_input"]) for s in statuses),
            match,
            requires_due,
            states,
            policy.notes,
        )
        if if_none_match_satisfied(if_none_match, etag):
            return etag, None
        peers = _stream_peers(conn, catalog, name)
        published = peers[stream.stream_id].inventory_published
        usable_spec = _usable_spec(published, checks, ts)
        item = public_item(row, catalog, bound_build_targets(conn, stream), ts)
        # A matching validator must not fetch a potentially long SPEC changelog.
        facts: dict[str, str] = dict(
            conn.execute(
                "SELECT domain, fact_json FROM observation_facts "
                "WHERE pkg_id = ? AND domain != 'obs_build'",
                (row.pkg_id,),
            )
        )
        spec, version, upstream_reqs = _decode_detail_facts(name, facts)
        probes = probe_times(conn, catalog, version)
        dependents = static_dependents(conn, row.pkg_id) if item.reverse_dep_count else ()
        source = _Source(item.name, item.spec_commit, item.packaged_version)
        rpm_names = _current_names(spec, source, stream, usable_spec)
        review, links = _tracking_review(conn, stream, item, spec, usable_spec, source, rpm_names)
        requires, different_inputs = _dependency_evidence(
            stream, item, facts.get(REQUIRES_DOMAIN_ID)
        )
        needs_evaluation = requires_due or different_inputs
        providers = _publication(
            conn, stream, states, published, rpm_names, requires, disabled or needs_evaluation,
        )

    candidate = _candidate_release(source, catalog, policy, version, checks, ts)
    monitoring = _monitoring(
        facts, checks, policy, source, published, candidate, ts,
        catalog=catalog,
    )
    _apply_kev(monitoring, feed, feed.ids)
    signal = monitoring.get("security")
    state = _review_state(signal) or _unchecked(catalog, policy, spec, source, usable_spec)
    return etag, PackageDetailView(
        revision=meta.revision,
        inventory_published=published,
        stream_id=stream.stream_id,
        stream_display_name=stream.display_name,
        streams=tuple(peers.values()),
        targets=tuple(stream.targets.values()),
        item=reviewed_item(item, monitoring),
        observations=statuses,
        # The JSON adapter accepts a dict, not the evidence model's read-only proxy.
        spec=replace(spec, targets=dict(spec.targets)) if spec else None,
        obs_build=_obs_view(obs, match) if obs is not None else None,
        upstream_version=version,
        upstream_tracking=_tracking(catalog, policy, version),
        source_review=review,
        runtime_links=links,
        requires=requires,
        published_providers=providers,
        rpm_names=rpm_names,
        requires_disabled=disabled,
        requires_pending=not disabled and needs_evaluation,
        upstream_requirements=upstream_reqs,
        upstream_requirements_historical=_previous_assessment(
            upstream_reqs, item, catalog, statuses, policy, candidate,
        ),
        monitoring=monitoring,
        security=_security_review(state, signal, checks.get("security")),
        spec_url=source_permalink(stream, spec, name, item.spec_commit) if published else None,
        probe_checked_at=probes,
        dependents=dependents,
    )


@dataclass(frozen=True, slots=True)
class SecurityRow:
    name: str
    packaged_version: str | None
    reverse_dep_count: int
    recorded: bool
    review: SecurityReview
    query: tuple[str, str, str] | None
    advisory_ids: tuple[str, ...]
    kev_ids: tuple[str, ...] | None


def security_rows(
    conn: sqlite3.Connection, catalog: ResolvedCatalog, stream: str, ts: int, feed: KevFeed,
    *, assessed_only: bool = False,
) -> Iterator[SecurityRow]:
    """Drive from the published packages, not the sparse positive findings."""
    known = feed.ids
    # Read Source0 only where there is no live check to explain the coverage gap.
    rows = conn.execute(
        f"""
        SELECT p.name, p.spec_commit, p.packaged_version, x.reverse_dep_count,
               c.domain, c.check_state, c.observed_at, c.checked_at, c.last_attempt_at,
               c.stale_at, (c.attempt_fingerprint=c.input_fingerprint AND {SPEC_INPUT_SQL})
                   AS current_input,
               f.fact_json, sf.fact_json AS spec_json
        FROM packages p JOIN package_projection x USING(pkg_id)
        LEFT JOIN observation_checks c ON c.pkg_id=p.pkg_id AND c.domain='security'
        LEFT JOIN observation_facts f ON f.pkg_id=c.pkg_id AND f.domain=c.domain
        LEFT JOIN observation_checks s ON s.pkg_id=p.pkg_id AND s.domain='rpm_spec'
            AND (c.domain IS NULL OR c.check_state IN ('untracked','not_applicable'))
            AND s.check_state IN ('ok','degraded') AND s.stale_at>:ts
            AND s.attempt_fingerprint=s.input_fingerprint
        LEFT JOIN observation_facts sf ON sf.pkg_id=s.pkg_id AND sf.domain=s.domain
        WHERE p.stream_id=:stream AND (NOT :assessed OR
              (c.fact_state IN ('advisory','no_match') AND c.check_state='ok' AND c.stale_at>:ts))
        """,
        dict(ts=ts, stream=stream, assessed=assessed_only),
    )
    for row in rows:
        policy = catalog.policy_for(row["name"], stream)
        item = _Source(row["name"], row["spec_commit"], row["packaged_version"])
        check = row if row["domain"] else None
        signal = None
        if check:
            views = _monitoring(
                {"security": row["fact_json"]} if row["fact_json"] else {},
                {"security": row}, policy, item, True, None, ts,
                catalog=catalog, sparse=True,
            )
            _apply_kev(views, feed, known)
            signal = views["security"]
        state = _review_state(signal)
        if state is None:
            if "security" in policy.disabled_monitors:
                state = "disabled"
            else:
                source = current_source_identity(
                    row["spec_json"], name=item.name, spec_commit=item.spec_commit,
                    packaged_version=item.packaged_version,
                )
                state = _unchecked(catalog, policy, source, item, True)
        match = signal if state == "advisory" else None
        yield SecurityRow(
            item.name, item.packaged_version, row["reverse_dep_count"], check is not None,
            _security_review(state, signal, check), signal.query if signal else None,
            match.advisory_ids if match else (), match.kev_ids if match else None,
        )
