# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Evaluate against a frozen inventory, then publish in one revision-checked transaction."""

import json
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable
from contextlib import AbstractContextManager, nullcontext
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from typing import Any

from lookout.config import ResolvedCatalog, canonical_digest
from lookout.kernel import (
    ObservationWrite,
    StalePublicationError,
    commit_package_batch,
    commit_upstream_evidence,
    read_meta_state,
)
from lookout.kernel.projection import MonitorPoll

from .. import advisory, ecosystems, github, lifecycle, registry
from ..inventory import Entry, Inventory, load_inventory, monitor_scope, package_selection
from ..kev import KEV_URL, read_kev
from ..models import (
    REVIEW_STATES,
    SCOPES,
    BudgetReached,
    FetchError,
    Finding,
    ProbeDeferred,
    Subject,
    monitor_disabled,
    rule_fingerprint,
)
from .http import EvidenceClient

type Results = dict[tuple[str, str], Finding]


@dataclass(frozen=True, slots=True)
class _Evaluation:
    findings: Results
    reason: str | None
    # GitHub and security share one scan. Independent probes know exactly who was deferred.
    pending: frozenset[str] | None = None

    def incomplete(self, name: str) -> bool:
        return self.reason is not None and (self.pending is None or name in self.pending)


def _single_package(
    check: str, entry: Entry, fetch: EvidenceClient
) -> tuple[Finding, ...]:
    s = entry.subject
    read = fetch.for_signals(*((s.name, d) for d in SCOPES[check]))
    if check in {"registry", "license"}:
        # The sparse index does not need the lower-rate crates.io license endpoint.
        skipped = SCOPES["license" if check == "registry" else "registry"]
        return registry.check(
            replace(s, disabled=s.disabled.union(skipped)), read,
            comparison_state=entry.version_state if entry.origin == "source0" else None,
        )
    if check == "eol":
        today = datetime.fromtimestamp(fetch.now, UTC).date()
        result = lifecycle.check(s, read, today)
        return (result,) if result else ()
    raise ValueError("Unknown monitor scope")


def _by_domain(domain: str, findings: dict[str, Finding]) -> Results:
    return {(n, domain): f for n, f in findings.items()}


def _security(subjects: list[Subject], fetch: EvidenceClient) -> _Evaluation:
    findings: dict[str, Finding] = {}
    reason = None
    try:
        for name, finding in advisory.scan(
            subjects, fetch, refresh_order=fetch.refresh_order, slot_ready=fetch.slot_ready,
        ):
            findings[name] = finding
    except BudgetReached as exc:
        reason = str(exc)
        if not isinstance(exc, ProbeDeferred):
            fetch.remaining = 0  # A real budget stop allows only cached KEV evidence.
    return _Evaluation(_by_domain("security", advisory.prioritize(findings, fetch)), reason)


def _order_registry(
    subjects: list[Subject], fetch: EvidenceClient, *, license_only: bool
) -> None:
    urls = {s.name: registry.refresh_urls(s, license_only=license_only) for s in subjects}
    # An early refresh of a warm current release must not spend the candidate's last slot.
    order = fetch.refresh_order(
        {url for group in urls.values() for url in group}, early=not license_only
    )

    def priority(s: Subject) -> tuple[bool, int]:
        rank = (True, 0)
        for url in urls[s.name]:
            rank = order.get(url, (False, 0))
            if not rank[0]:
                break  # A failed first read cannot borrow an untried second key's priority.
        return rank

    subjects.sort(key=priority)  # Keep impact order for ties.


def _evaluate(
    check: str,
    inventory: Inventory,
    selected: frozenset[str],
    fetch: EvidenceClient,
    repo: str,
) -> _Evaluation:
    names = selected or frozenset(inventory.entries)
    if check == "github":
        enabled = frozenset(n for n in names if check not in inventory.entries[n].subject.disabled)
        links, reason = github.check(repo, enabled, fetch) if enabled else ({}, None)
        return _Evaluation(_by_domain(check, links), reason)

    usable = [e.subject for e in inventory.entries.values() if e.subject.version]
    subjects = [s for s in usable if s.name in names]
    if check == "security":
        return _security(subjects, fetch)
    if check == "ecosystems":
        assess = ecosystems.prepare(usable, fetch, explicit=bool(selected))
        order = ecosystems.poll_order(subjects, fetch.now, explicit=bool(selected))
        return _independent(order, fetch, assess)
    if check in {"registry", "license"} and fetch.remaining:
        _order_registry(subjects, fetch, license_only=check == "license")
    return _independent(
        subjects, fetch, lambda s: _single_package(check, inventory.entries[s.name], fetch)
    )


def _independent(
    subjects: list[Subject], fetch: EvidenceClient,
    assess: Callable[[Subject], Iterable[Finding]],
) -> _Evaluation:
    results: Results = {}
    incomplete: set[str] = set()
    reason = None
    for s in subjects:
        try:
            for finding in assess(s):
                results[s.name, finding.domain] = finding
        except BudgetReached as exc:
            # One cold key must not starve warm packages later in the stream.
            incomplete.add(s.name)
            reason = reason or str(exc)
            if not isinstance(exc, ProbeDeferred):
                fetch.remaining = 0
    return _Evaluation(results, reason, frozenset(incomplete))


def _anchors(entry: Entry, domain: str) -> dict[str, str | None]:
    s = entry.subject
    uses_candidate = domain in ("license", "toolchain", "ecosystem_requires")
    if domain == "ecosystem_requires" and s.ecosystem == "Go":
        uses_candidate = "go" not in s.monitors.get("upstream_requirements", {})
    return {
        "identity_origin": entry.origin,
        "spec_commit": entry.anchor,
        "packaged_version": s.rpm_version,
        "ecosystem": s.ecosystem,
        "project": s.project,
        "version": s.version,
        "candidate": s.candidate if uses_candidate else None,
    }


def _failure(
    stream: str, name: str, domain: str, fp: str, now: int, summary: str, prior: sqlite3.Row | None
) -> ObservationWrite | None:
    if (
        prior
        and prior["attempt_fingerprint"] == fp
        and prior["next_due_at"] > now
        and prior["last_error"]
    ):
        return None
    return ObservationWrite.failed(
        stream_id=stream,
        name=name,
        domain=domain,
        input_fingerprint=fp,
        stale_after_sec=600,
        next_due_at=now + 600,
        error=summary,
    )


def _release_fingerprint(
    s: Subject, result: Finding, anchors: dict[str, str | None]
) -> str:
    domain = result.domain
    return canonical_digest(
        (
            domain,
            anchors,
            s.source_url,
            (s.source_repository, s.source_commit) if domain == "security" else s.source_commit,
            s.monitors.get(domain),
            (result.providers, result.bindings) if result.bindings else None,
            s.monitors.get("upstream_requirements") if domain == "ecosystem_requires" else None,
        )
    )


def _observation(
    entry: Entry,
    inv: Inventory,
    result: Finding,
    now: int,
    deadline: int,
    prior: sqlite3.Row | None,
) -> ObservationWrite | None:
    domain = result.domain
    stream = inv.stream_id
    s = entry.subject
    if result.uses_spec:
        anchors = _anchors(entry, domain)
        fp = _release_fingerprint(s, result, anchors)
    else:
        anchors = {}
        fp = canonical_digest((domain, s.name, s.monitors.get(domain)))
    if result.state == "error":
        return _failure(stream, s.name, domain, fp, now, result.summary, prior)
    fields = {k: v for k, v in asdict(result).items() if v is not None}
    if stamp := rule_fingerprint(domain, s.monitors):
        fields["rule_fingerprint"] = stamp
    if not result.providers:
        del fields["providers"]
    payload = json.dumps(fields | anchors, ensure_ascii=False, separators=(",", ":"))
    # SPEC and local provider leases are checked at read time. A renewal of
    # either does not change when the remote evidence was last checked.
    until = deadline
    if anchors.get("candidate"):
        until = min(until, entry.candidate_deadline)
    if domain == "eol":
        until = min(until, (now // 86400 + 1) * 86400)
    if (
        prior
        and prior["input_fingerprint"] == fp
        and prior["check_state"] == "ok"
        and prior["fact_json"] == payload
        and prior["stale_at"] == until
    ):
        return None
    return ObservationWrite.fresh(
        stream_id=stream,
        name=entry.subject.name,
        domain=domain,
        input_fingerprint=fp,
        stale_after_sec=max(1, until - now),
        next_due_at=until,
        fact_state=result.state,
        fact_json=payload,
    )


def _owned(check: str, entry: Entry) -> tuple[str, ...]:
    # Only the Go poll owns Go retractions. Sampling affects scheduling, not ownership.
    go = entry.subject.ecosystem == "Go"
    if check == "registry" and go:
        return ("toolchain",)
    if check == "ecosystems" and not go:
        return ("ecosystem_requires",)
    return SCOPES[check]


def _unscheduled(s: Subject, domain: str, explicit: bool) -> bool:
    if domain == "ecosystem_requires":
        return ecosystems.requirements_scope(s, explicit=explicit) == "skip"
    return domain in ("license", "toolchain") and not s.candidate


def _keep_unscheduled(entry: Entry, domain: str, prior: sqlite3.Row, now: int) -> bool:
    if not prior["fact_json"] or prior["check_state"] == "not_applicable":
        return False
    fact = json.loads(prior["fact_json"])
    anchors = _anchors(entry, domain)
    anchors.pop("candidate")
    if any(fact.get(k) != v for k, v in anchors.items()):
        return False
    if fact.get("rule_fingerprint") != rule_fingerprint(domain, entry.subject.monitors):
        return False
    if fact.get("candidate"):
        # A comparison lease can expire before the next upstream poll. That
        # is not evidence of an upgrade, even when new candidates are absent.
        return entry.version_state == "outdated" and not entry.candidate_deadline
    return (
        domain == "ecosystem_requires" and prior["check_state"] == "ok"
        and prior["stale_at"] > now and prior["input_fingerprint"] == prior["attempt_fingerprint"]
    )


def _retirement(
    stream: str, entry: Entry, domain: str, prior: sqlite3.Row, now: int,
    *, explicit: bool, partial: bool,
) -> ObservationWrite | None:
    s = entry.subject
    state = "not_applicable"
    if not monitor_disabled(domain, s.disabled):
        if domain != "github" and not entry.deadline:
            # An absent SPEC lease suspends use at read time, not the remote evidence.
            return None
        if domain != "github" and not s.version:
            state = "untracked"
        elif _unscheduled(s, domain, explicit):
            # A landed upgrade is known locally, even if another probe ran out of budget.
            if _keep_unscheduled(entry, domain, prior, now):
                return None
        elif partial:
            return None
    if prior["check_state"] == state:
        return None
    return ObservationWrite.inactive(
        stream_id=stream, name=s.name, domain=domain, state=state,
        input_fingerprint="inactive", next_due_at=now, retain_prior_fact=True,
    )


def _loses_links(prior: sqlite3.Row | None, result: Finding) -> bool:
    # A partial GitHub scan cannot retire earlier links or renew unobserved ones.
    if not prior or prior["check_state"] != "ok":
        return False
    links = json.loads(prior["fact_json"])["details"][::2]
    return not set(links).issubset(result.details)


def _previous(
    conn: sqlite3.Connection, stream: str, domains: tuple[str, ...], selected: frozenset[str]
) -> dict[tuple[str, str], sqlite3.Row]:
    scope, params = package_selection(selected)
    rows = conn.execute(
        f"""
        SELECT p.name, o.domain, o.check_state, o.input_fingerprint, o.attempt_fingerprint,
               o.next_due_at, o.last_error, o.stale_at, o.fact_json
        FROM observations o JOIN packages p USING(pkg_id)
        WHERE p.stream_id=? {scope} AND o.domain IN ({','.join('?' * len(domains))})
        """,
        (stream, *params, *domains),
    )
    return {(r["name"], r["domain"]): r for r in rows}


def _writes(
    conn: sqlite3.Connection,
    inv: Inventory,
    check: str,
    selected: frozenset[str],
    evaluation: _Evaluation,
    now: int,
    client: EvidenceClient,
) -> tuple[list[ObservationWrite], set[str]]:
    previous = _previous(conn, inv.stream_id, SCOPES[check], selected)
    deferred: set[str] = set()
    writes: list[ObservationWrite] = []
    for name in sorted(selected or inv.entries):
        entry = inv.entries[name]
        partial = evaluation.incomplete(name)
        for domain in _owned(check, entry):
            prior = previous.get((name, domain))
            result = evaluation.findings.get((name, domain))
            if result:
                if partial and domain == "github" and _loses_links(prior, result):
                    deferred.add(name)
                    continue
                write = _observation(
                    entry, inv, result, now, client.expires(name, domain), prior
                )
            elif prior:
                write = _retirement(
                    inv.stream_id, entry, domain, prior, now,
                    explicit=bool(selected), partial=partial,
                )
            else:
                continue
            if write:
                writes.append(write)
    return writes, deferred


def refresh_kev(
    client: EvidenceClient, *, publish: AbstractContextManager[sqlite3.Connection] | None = None
) -> dict[str, Any]:
    """Refresh a single global source, even if no local package has a known CVE."""
    reason = None
    try:
        client(KEV_URL)
    except (BudgetReached, FetchError) as exc:
        reason = str(exc)
    if client.writes:
        with publish or nullcontext(client.conn) as writer:
            commit_upstream_evidence(writer, tuple(client.writes.values()), now=client.now)
    feed = read_kev(client.conn, client.now)
    return {
        "check": "kev",
        "revision": read_meta_state(client.conn).revision,
        "requests": dict(client.sent),
        "http_renewals": dict(client.renewed),
        "cache_hits": client.hits,
        "observations_written": 0,
        "interrupted": reason,
        "catalog_state": feed.state,
        "catalog_version": feed.version,
        "entries": len(feed.entries),
        "checked_at": feed.checked_at,
        "last_attempt_at": feed.last_attempt_at,
        "stale_at": feed.stale_at,
    }


def _publication_revision(
    conn: sqlite3.Connection, inv: Inventory, catalog: ResolvedCatalog,
    check: str, selected: frozenset[str], now: int,
) -> int:
    if read_meta_state(conn).revision == inv.revision:
        return inv.revision
    # An OBS tick advances the database clock but supplies no release input.
    # Compare the same scope outside the lock; MonitorPoll fences the last race.
    current = load_inventory(
        conn, catalog, inv.stream_id, now, selected=monitor_scope(check, selected, catalog)
    )
    if reason := inv.input_drift(current):
        raise StalePublicationError(f"monitor inputs changed during collection: {reason}; rerun")
    return current.revision


def run_checks(
    conn: sqlite3.Connection,
    inventory: Inventory,
    catalog: ResolvedCatalog,
    check: str,
    selected: frozenset[str],
    client: EvidenceClient,
    *, publish: AbstractContextManager[sqlite3.Connection] | None = None,
) -> dict[str, Any]:
    if not selected.issubset(inventory.entries):
        raise ValueError("Package not in the published inventory")
    sid = inventory.stream_id
    repo = catalog.streams[sid].git_repo_url
    now = client.now
    writes: list[ObservationWrite] = []
    deferred: set[str] = set()
    try:
        evaluation = _evaluate(check, inventory, selected, client, repo)
        writes, deferred = _writes(conn, inventory, check, selected, evaluation, now, client)
    except (BudgetReached, FetchError) as exc:
        # No complete evaluation: publish cache progress only.
        evaluation = _Evaluation({}, str(exc))
    results, reason = evaluation.findings, evaluation.reason
    if writes or client.writes:
        revision = _publication_revision(conn, inventory, catalog, check, selected, now)
        with publish or nullcontext(conn) as writer:
            commit_package_batch(
                writer,
                observations=writes,
                upstream_evidence=tuple(client.writes.values()),
                publication=MonitorPoll(sid, revision),
                now=now,
            )
    return {
        "stream": sid,
        "check": check,
        "revision": read_meta_state(conn).revision,
        "git_head_commit": inventory.head,
        "requests": dict(client.sent),
        "http_renewals": dict(client.renewed),
        "cache_hits": client.hits,
        "observations_written": len(writes),
        "interrupted": reason,
        **(
            {
                "catalog_digest": catalog.catalog_digest,
                "stream_fingerprint": catalog.streams[sid].fingerprint,
                "github_complete": reason is None and client.github_pages_at is not None,
                "github_deferred": sorted(deferred),
                "github_full_scope": not selected and client.github_pages_at is not None,
                "github_pages_at": client.github_pages_at if reason is None else None,
            }
            if check == "github" else {}
        ),
        "review": [
            {
                "package": name, "domain": domain, "state": f.state,
                **({"kev_ids": f.kev_ids} if domain == "security" else {}),
            }
            for (name, domain), f in sorted(
                results.items(),
                key=lambda item: (
                    not item[1].kev_ids, -inventory.entries[item[0][0]].dependents, item[0]
                ),
            )
            if f.state == REVIEW_STATES[domain] and name not in deferred
        ],
        "outcomes": dict(Counter(f"{r.domain}:{r.state}" for r in results.values())),
    }
