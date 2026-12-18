# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Evaluate against a frozen inventory, then publish in one revision-checked transaction."""

import json
import sqlite3
from collections import Counter
from dataclasses import asdict, replace
from datetime import UTC, datetime
from typing import Any

from lookout.config import ResolvedCatalog, canonical_digest
from lookout.kernel import ObservationWrite, commit_package_batch, read_meta_state
from lookout.kernel.projection import MonitorPoll

from .. import advisory, ecosystems, github, lifecycle, registry
from ..inventory import Entry, Inventory
from ..models import REVIEW_STATES, SCOPES, BudgetReached, FetchError, Finding, Subject
from .http import EvidenceClient

type Results = dict[tuple[str, str], Finding]


def _single_packages(
    check: str, subjects: list[Subject], fetch: EvidenceClient, now: int
) -> Results:
    today = datetime.fromtimestamp(now, UTC).date()
    results: Results = {}
    for s in subjects:
        fetch.deadline = now + 21600
        if check in {"registry", "license"}:
            # The sparse index does not need the lower-rate crates.io license endpoint.
            skipped = SCOPES["license" if check == "registry" else "registry"]
            for f in registry.check(replace(s, disabled=s.disabled.union(skipped)), fetch):
                results[s.name, f.domain] = f
        elif check == "eol":
            if result := lifecycle.check(s, fetch, today):
                results[s.name, check] = result
        else:
            raise ValueError("Unknown monitor scope")
        fetch.deadlines[s.name] = fetch.deadline
    return results


def _by_domain(domain: str, findings: dict[str, Finding]) -> Results:
    return {(n, domain): f for n, f in findings.items()}


def evaluate(
    check: str,
    inventory: Inventory,
    selected: frozenset[str],
    fetch: EvidenceClient,
    now: int,
) -> Results:
    names = selected or frozenset(inventory.entries)
    usable = [e.subject for e in inventory.entries.values() if e.subject.version]
    if check == "ecosystems":
        grouped = ecosystems.check_many(usable, fetch, selected=selected)
        return {(n, f.domain): f for n, facts in grouped.items() for f in facts}
    subjects = [s for s in usable if s.name in names]
    if check == "security":
        findings = advisory.check(subjects, fetch)
        return _by_domain(check, advisory.prioritize(findings, fetch))
    return _single_packages(check, subjects, fetch, now)


def _anchors(entry: Entry, domain: str) -> dict[str, str | None]:
    s = entry.subject
    uses_candidate = domain in ("license", "toolchain", "ecosystem_requires")
    return {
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


def _fingerprint(
    s: Subject, domain: str, anchors: dict[str, str | None], inv: Inventory
) -> str:
    dep = inv.dependency_key if domain == "ecosystem_requires" else None
    if domain == "toolchain":
        rust = s.mappings.get("rust", "")
        dep = canonical_digest((rust, s.versions.get(rust)))
    return canonical_digest(
        (
            domain,
            anchors,
            s.source_url,
            (s.source_repository, s.source_commit) if domain == "security" else s.source_commit,
            s.monitors.get(domain),
            dep,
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
    anchors = _anchors(entry, domain)
    stream = inv.stream_id
    s = entry.subject
    fp = _fingerprint(s, domain, anchors, inv)
    if result.state == "error":
        return _failure(stream, s.name, domain, fp, now, result.summary, prior)
    fields = {k: v for k, v in asdict(result).items() if v is not None}
    payload = json.dumps(fields | anchors, ensure_ascii=False, separators=(",", ":"))
    until = deadline if domain == "github" else min(entry.deadline, deadline)
    if anchors["candidate"]:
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
    # A Go retract and a Cargo withdrawal share a public facet but not an input source.
    if check == "registry" and entry.subject.ecosystem == "Go":
        return ("toolchain",)
    if check == "ecosystems" and entry.subject.ecosystem != "Go":
        return ("ecosystem_requires",)
    return SCOPES[check]


def _loses_links(prior: sqlite3.Row | None, result: Finding) -> bool:
    # A partial GitHub scan cannot retire earlier links or renew unobserved ones.
    if not prior or prior["check_state"] != "ok":
        return False
    links = json.loads(prior["fact_json"])["details"][::2]
    return not set(links).issubset(result.details)


def _writes(
    conn: sqlite3.Connection,
    inv: Inventory,
    check: str,
    selected: frozenset[str],
    results: Results,
    now: int,
    client: EvidenceClient,
    partial: bool,
) -> list[ObservationWrite]:
    domains = SCOPES[check]
    previous = {
        (r["name"], r["domain"]): r
        for r in conn.execute(
            f"SELECT p.name,o.* FROM observations o JOIN packages p USING(pkg_id) "
            f"WHERE p.stream_id=? AND domain IN ({','.join('?' * len(domains))})",
            (inv.stream_id, *domains),
        )
    }
    writes: list[ObservationWrite] = []
    for name in sorted(selected or inv.entries):
        entry = inv.entries[name]
        for domain in _owned(check, entry):
            prior = previous.get((name, domain))
            result = results.get((name, domain))
            if result:
                if partial and _loses_links(prior, result):
                    continue
                write = _observation(
                    entry, inv, result, now, client.deadlines.get(name, client.deadline), prior
                )
                if write:
                    writes.append(write)
            elif prior and not partial:
                # An unavailable SPEC cannot establish that a monitor no longer applies.
                state = (
                    "untracked"
                    if check != "github" and not entry.subject.version
                    else "not_applicable"
                )
                if prior["check_state"] == state:
                    continue
                writes.append(
                    ObservationWrite.inactive(
                        stream_id=inv.stream_id,
                        name=name,
                        domain=domain,
                        state=state,
                        input_fingerprint="inactive",
                        next_due_at=now,
                        retain_prior_fact=True,
                    )
                )
    return writes


def run_checks(
    conn: sqlite3.Connection,
    inventory: Inventory,
    catalog: ResolvedCatalog,
    check: str,
    selected: frozenset[str],
    client: EvidenceClient,
) -> dict[str, Any]:
    if not selected.issubset(inventory.entries):
        raise ValueError("Package not in the published inventory")
    sid = inventory.stream_id
    repo = catalog.streams[sid].git_repo_url
    now = client.now
    results: Results = {}
    writes: list[ObservationWrite] = []
    reason = None
    try:
        if check == "github":
            enabled = frozenset(
                n for n in selected or inventory.entries
                if check not in inventory.entries[n].subject.disabled
            )
            if enabled:
                links, reason = github.check(repo, enabled, client)
                results = _by_domain(check, links)
        else:
            results = evaluate(check, inventory, selected, client, now)
        writes = _writes(conn, inventory, check, selected, results, now, client, reason is not None)
    except (BudgetReached, FetchError) as exc:
        # Keep bounded warm-up work. An interrupted scan proves no negative findings.
        reason = str(exc)
    if writes or client.writes:
        commit_package_batch(
            conn,
            observations=writes,
            upstream_evidence=tuple(client.writes.values()),
            publication=MonitorPoll(sid, inventory.revision),
            now=now,
        )
    return {
        "stream": sid,
        "check": check,
        "revision": read_meta_state(conn).revision,
        "git_head_commit": inventory.head,
        "requests": dict(client.sent),
        "cache_hits": client.hits,
        "observations_written": len(writes),
        "interrupted": reason,
        **({"github_complete": reason is None} if check == "github" else {}),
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
            if f.state == REVIEW_STATES[domain]
        ],
        "outcomes": dict(Counter(f"{r.domain}:{r.state}" for r in results.values())),
    }
