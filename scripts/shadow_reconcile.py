# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0


"""Compare observations, never infer fault or release readiness from equality."""

import argparse
import hashlib
import json
import sys
import zipfile
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from random import Random
from typing import Any
from urllib.parse import quote, urlencode

import httpx2

from lookout.config import CatalogManager, ConfigError, StreamConfig
from lookout.domains.monitoring.models import REVIEW_STATES, github_link
from lookout.domains.upstream_version.models import (
    is_commit_hash,
    parse_semver,
    release_from_registry_url,
    release_matches_rpm_version,
    track_registry_identity,
)

type Row = dict[str, Any]
type Fetch = Callable[[str], Row]
type Coordinates = dict[str, tuple[str, str]]


class SnapshotDriftError(ValueError):
    """Discard the entire attempt, including status and any package details."""


def _index(rows: Iterable[Row], key: str) -> dict[str, Row]:
    result: dict[str, Row] = {}
    for row in rows:
        name = row[key]
        if not isinstance(name, str) or not name or name in result:
            raise ValueError(f"missing or duplicate {key}")
        result[name] = row
    return result


def _coordinates(rows: list[Row], key: str) -> Coordinates:
    return {tid: (t["repository"], t["architecture"]) for tid, t in _index(rows, key).items()}


@dataclass(slots=True)
class Snapshot:
    meta: Row
    targets: Coordinates
    packages: dict[str, Row]
    monitoring: dict[str, Row] = field(default_factory=dict[str, Row])

    def __post_init__(self) -> None:
        if not self.packages or not self.targets:
            raise ValueError("empty inventory or target set")
        if len(self.packages) != self.meta["total"]:
            raise ValueError("package count does not match snapshot total")


def _legacy_pages(first: Row, get_page: Callable[[int], Row]) -> Iterable[Row]:
    size, total = first["per_page"], first["total"]
    if size <= 0 or total <= 0 or first["pages"] != (total + size - 1) // size:
        raise ValueError("invalid pagination bounds")
    keys = ("total", "per_page", "pages", "targets", "pagination_version")
    for number in range(1, first["pages"] + 1):
        page = first if number == 1 else get_page(number)
        if any(page[k] != first[k] for k in keys):
            raise SnapshotDriftError("snapshot changed between pages")
        if page["collection"]["generation"] != first["collection"]["generation"]:
            raise SnapshotDriftError("mixed legacy generations")
        if page["page"] != number or len(page["items"]) != min(size, total - (number - 1) * size):
            raise ValueError("missing, repeated or truncated page")
        yield from page["items"]


def load_legacy_export(source: Path | str, fetch: Fetch, stream: StreamConfig) -> Snapshot:
    """A ZIP holds list summaries, not the complete observations in /export."""
    digest = None
    if isinstance(source, Path) and source.suffix == ".zip":
        with zipfile.ZipFile(source) as archive:

            def read_page(n: int) -> Row:
                return json.loads(archive.read(f"{n:03d}.json"))

            data = read_page(1)
            rows = _index(_legacy_pages(data, read_page), "name")
    else:
        if isinstance(source, Path):
            raw = source.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            data = json.loads(raw)
            del raw
        else:
            data = fetch(source.rstrip("/") + "/api/v2/export")
        if data["schema"] != 2:
            raise ValueError("expected legacy export schema 2")
        rows = _index(data["packages"], "name")

    info = data["collection"]
    repo = info["source_repository"]
    if not repo or (repo["url"], repo["branch"]) != (stream.git_repo_url, stream.git_branch):
        raise ValueError("legacy repository or branch does not match selected stream")
    meta = {
        "total": info["packages"],
        "generation": info["generation"],
        "head": repo["revision"],
        "branch": repo["branch"],
        "sampled_at": info["last_attempt"],
        "export_sha256": digest,
        "summary_only": isinstance(source, Path) and source.suffix == ".zip",
    }
    return Snapshot(meta, _coordinates(data["targets"], "id"), rows)


def load_ng_snapshot(base: str, stream: StreamConfig, fetch: Fetch) -> Snapshot:
    query = urlencode({"stream": stream.stream_id})
    status = fetch(f"{base}/api/v1/status?{query}")

    if status["stream_id"] != stream.stream_id:
        raise ValueError("unexpected stream")
    if status.get("inventory_published") is not True or not is_commit_hash(
        status.get("git_head_commit")
    ):
        raise ValueError("no published SPEC inventory for the active catalog")
    if status.get("stream_fingerprint") != stream.fingerprint:
        raise ValueError("NextGen inventory does not match the selected stream configuration")

    # Read all matches at one clock tick; 36 HTTP pages can cross expiry without a write.
    listing = fetch(f"{base}/api/v1/worklist?{query}&monitoring=true")
    keys = ("stream_id", "revision", "total", "git_head_commit", "catalog_digest")
    if any(status[k] != listing[k] for k in keys):
        raise SnapshotDriftError("status and inventory differ")
    if listing["q"] or listing["select"] or listing["sort"] != "name":
        raise ValueError("expected an unfiltered worklist in name order")
    targets = _coordinates(listing["targets"], "target_id")
    if targets != {k: (v.repository, v.architecture) for k, v in stream.targets.items()}:
        raise ValueError("NextGen targets do not match the selected catalog")
    rows = _index(listing["items"], "name")
    if any(r["stream_id"] != stream.stream_id for r in rows.values()):
        raise ValueError("package belongs to another stream")
    monitoring = listing.get("monitoring", {})
    if monitoring.keys() - rows.keys():
        raise ValueError("monitoring data outside the selected inventory")
    return Snapshot({**status, "now": listing["sampled_at"]}, targets, rows, monitoring)


@dataclass(slots=True)
class Comparison:
    """Keep all actionable differences and count exclusions without retaining every row."""

    matched: int = 0
    differences: list[Row] = field(default_factory=list[Row])
    excluded: Counter[str] = field(default_factory=Counter[str])

    def add(self, name: str, old: Any, new: Any, *, reason: str = "", target: str = "") -> None:
        if reason or not old or not new or "unknown" in (old, new):
            self.excluded[reason or "missing_or_unknown"] += 1
        elif old == new:
            self.matched += 1
        else:
            self.differences.append({"package": name, "target": target, "legacy": old, "ng": new})

    def summary(self) -> Row:
        compared = self.matched + len(self.differences)
        return {
            "compared": compared,
            "matched": self.matched,
            "different": len(self.differences),
            "not_comparable": self.excluded.total(),
            "exclusions": dict(self.excluded),
            "agreement_pct": round(100 * self.matched / compared, 2) if compared else None,
            "differences": self.differences,
        }


def _observed(monitors: Row, domain: str) -> Row:
    monitor = monitors.get(domain)
    if not monitor:
        return {}
    check = monitor["check"]
    allowed = ("ok", "partial") if domain == "build" else ("ok",)
    if check["status"] not in allowed or check["stale"] or monitor["data"].get("stale"):
        return {}
    return monitor["data"]


def _legacy_impact(data: Row) -> str | None:
    """Compare only complete, unconditional runtime pairs, not summary counts."""
    if not data.get("target_version") or "findings" not in data:
        return None
    transitions: set[tuple[str, str]] = set()
    for row in data["requirements"]:
        if row["kind"] != "runtime" or row["relationship"] != "requires":
            continue
        if row.get("condition") or row.get("optional") or row.get("extras"):
            return None
        pair = row["satisfaction"], row["target_satisfaction"]
        if not set(pair) <= {"satisfied", "unsatisfied"}:
            return None
        transitions.add(pair)
    if ("satisfied", "unsatisfied") in transitions:
        return "blocked"
    if ("unsatisfied", "unsatisfied") in transitions:
        return "existing_gap"
    if ("unsatisfied", "satisfied") in transitions:
        return "clears_gap"
    return "compatible" if transitions else None


def _compare_obs(
    out: Comparison, old: Row, row: Row, targets: Coordinates, degraded: Row | None
) -> None:
    builds = _index(old.get("targets", []), "target")
    for tid, coord in targets.items():
        build = builds.get(tid)
        if not build or build["stale"] or build["matches_source"] is not True:
            out.excluded["missing_stale_or_unbound"] += 1
        elif degraded is not None and (
            tid not in degraded or degraded[tid]["status_error"] is not None
        ):
            out.excluded["target_unavailable"] += 1
        elif (build["repository"], build["architecture"]) != coord:
            out.excluded["wrong_coordinates"] += 1
        else:
            out.add(row["name"], build["raw_status"], row["target_builds"].get(tid), target=tid)


def _compare_upgrade(
    out: Comparison, row: Row, old: Row, version: Row, detail: Row, impact: str
) -> None:
    fact = detail["upstream_requirements"]
    source = version.get("source_release")
    if (
        not fact
        or detail["upstream_requirements_historical"]
        or not source
        or fact["fact_state"] != row["upstream_requirements_state"]
    ):
        out.excluded["missing_or_historical"] += 1
        return
    current, upgrade = fact["current"], fact["upgrade"]
    identity = (source["ecosystem"], source["name"], old["current_version"], old["target_version"])
    actual = (fact["ecosystem"], fact["upstream_name"], current["version"], upgrade["version"])
    if (
        identity != actual
        or current["status"] != "ok"
        or upgrade["status"] != "ok"
        or source["version"] != current["version"]
        or not row["spec_commit"]
        or fact["spec_commit"] != row["spec_commit"]
        or upgrade["version"] != version["latest"]
        or upgrade["version"] != row["upstream_version"]
    ):
        out.excluded["different_or_missing_inputs"] += 1
        return
    out.add(row["name"], impact, row["upstream_requirements_state"])


def _source_basis(src: Row, row: Row, *, aligned: bool, summary: bool) -> str:
    if not src.get("version") or src["version"] != row["packaged_version"]:
        return "different_or_missing_spec"
    if summary and "head" not in src:
        return "list_summary"
    if not src.get("head") or not row["spec_commit"]:
        return "missing_evaluation"
    if src["head"] == row["spec_commit"]:
        return "same_evaluation"
    # Unchanged packages retain their last evaluation HEAD, not the inventory checkpoint.
    if aligned and is_commit_hash(src["head"]) and is_commit_hash(row["spec_commit"]):
        return "same_inventory"
    return "unaligned_inventory"


def _compare_git(dims: dict[str, Comparison], row: Row, version: Row, detail: Row) -> None:
    old = version["revision"]
    fact: Row = detail.get("upstream_version") or {}
    new: Row = fact.get("revision") or {}
    identity = (old.get("repository"), old.get("branch"), old.get("current"))
    same = (
        all(identity)
        and identity == (new.get("repository"), new.get("branch"), new.get("current_commit"))
        and is_commit_hash(old["current"])
        and fact.get("spec_commit") == row["spec_commit"]
        and fact.get("packaged_version") == row["packaged_version"]
        and fact.get("fact_state") == row["version_state"]
    )
    before, after = old.get("latest"), new.get("latest_commit")
    if not same:
        reason = "different_or_missing_git_inputs"
    elif not is_commit_hash(before) or not is_commit_hash(after):
        reason = "missing_commit"
    else:
        reason = ""
    name = row["name"]
    dims["git_commit"].add(name, before, after, reason=reason)
    # Both sites can say "changed" while pointing at different branch tips.
    if not reason and before != after:
        reason = "different_commit"
    dims["git_relation"].add(name, version.get("relation"), row["version_state"], reason=reason)


def _compare_version(
    dims: dict[str, Comparison], row: Row, version: Row, detail: Row, basis: str
) -> None:
    name = row["name"]
    reason = ""
    if basis not in {"same_evaluation", "same_inventory", "list_summary"}:
        reason = basis
    elif not version or version.get("relation") in {"untracked", "not_applicable"}:
        reason = "unavailable_or_untracked"
    elif version.get("revision"):
        _compare_git(dims, row, version, detail)
        reason = "git_track"
    latest = version.get("latest")
    dims["upstream_release"].add(name, latest, row["upstream_version"], reason=reason)
    if not reason and (not latest or latest != row["upstream_version"]):
        reason = "missing_or_different_release"
    dims["upstream_version"].add(name, version.get("relation"), row["version_state"], reason=reason)


def _compare_package(
    dims: dict[str, Comparison],
    targets: Coordinates,
    old: Snapshot,
    ng: Snapshot,
    name: str,
    fetch_detail: Callable[[str], Row],
    *,
    aligned: bool,
) -> str:
    row = ng.packages[name]
    monitors = old.packages[name]["monitors"]
    version = _observed(monitors, "version")
    impact = _legacy_impact(_observed(monitors, "requires"))
    detail = _current_detail(ng, row, impact, fetch_detail, git=bool(version.get("revision")))
    checks = _index(detail.get("observations", []), "domain")

    def healthy(domain: str) -> bool:
        if domain != "upstream_requirements" and not row["is_stale"] and not row["has_check_error"]:
            return True
        check = checks.get(domain)
        return bool(check and check["check_state"] == "ok" and not check["is_stale"])

    src = _observed(monitors, "source") if healthy("rpm_spec") else {}
    dims["spec_version"].add(name, src.get("version"), row["packaged_version"])
    dims["spec_commit"].add(name, src.get("head"), row["spec_commit"])
    builds = _observed(monitors, "build")
    partial: Row | None = None
    if not healthy("obs_build"):
        # An OBS history error does not invalidate another target's live build status.
        obs = checks.get("obs_build")
        partial = {}
        if obs and obs["check_state"] == "degraded" and not obs["is_stale"]:
            dossier: Row = detail.get("obs_build") or {}
            partial = dossier.get("targets", {})
    _compare_obs(dims["obs_target"], builds, row, targets, partial)
    if not healthy("upstream_version"):
        version = {}
    basis = _source_basis(src, row, aligned=aligned, summary=old.meta.get("summary_only", False))
    _compare_version(dims, row, version, detail, basis)
    upgrade = dims["upgrade_requirements"]
    if not impact:
        upgrade.excluded["no_comparable_declarations"] += 1
    elif not healthy("upstream_requirements") or basis != "same_evaluation":
        upgrade.excluded["no_current_assessment"] += 1
    else:
        _compare_upgrade(upgrade, row, monitors["requires"]["data"], version, detail, impact)
    return basis


def _current_detail(
    ng: Snapshot, row: Row, impact: str | None, fetch_detail: Callable[[str], Row], *, git: bool
) -> Row:
    # The list exposes package-wide health, not which domain failed.
    check_upgrade = impact and row["upstream_requirements_state"] in {
        "compatible",
        "blocked",
        "clears_gap",
        "existing_gap",
    }
    if not (git or check_upgrade or row["is_stale"] or row["has_check_error"]):
        return {}
    detail = fetch_detail(row["name"])
    if (
        detail.get("inventory_published") is not True
        or detail["revision"] != ng.meta["revision"]
        or detail["stream_id"] != ng.meta["stream_id"]
        or detail["item"]["name"] != row["name"]
    ):
        raise SnapshotDriftError("package detail differs from inventory snapshot")
    return detail


# Unlike an observation, an absent GitHub link says nothing about scan completeness.
_NEGATIVE = {
    "security": "no_match",
    "yanked": "available",
    "eol": "not_eol",
    "license": "same",
    "github": None,
}


def _legacy_signal(monitors: Row, domain: str) -> tuple[str, list[str]]:
    data = _observed(monitors, domain)
    if "labels" not in data:
        return "unavailable", []
    labels = sorted(str(x["label"]) for x in data["labels"] if x["stale"] is False)
    if labels:
        return "signal", labels
    return ("stale" if data["labels"] else "clear"), []


def _ng_signal(domain: str, fact: Row) -> str:
    if not fact:
        return "missing"
    if fact["disabled"] or fact["historical"] or fact["is_stale"] or fact["check_state"] != "ok":
        return "unavailable"
    if fact["state"] == REVIEW_STATES[domain]:
        return "signal"
    if _NEGATIVE[domain] and fact["state"] == _NEGATIVE[domain]:
        return "clear"
    return "inconclusive"


def _security_key(finding: Row) -> tuple[str, str, str] | None:
    q = {f["key"]: f["value"] for f in finding.get("facts", []) if f.get("code") == "query"}
    if commit := q.get("Query commit"):
        return ("commit", "", commit)
    version = q.get("Query version")
    if not version:
        return None
    if q.get("Query vendor") and q.get("Query product"):
        vendor = q["Query vendor"]
        if q.get("Query part", "a") != "a":
            vendor = f"{q['Query part']}:{vendor}"
        return ("NVD", f"{vendor}:{q['Query product']}", version)
    if q.get("Query ecosystem") and q.get("Query name"):
        return (q["Query ecosystem"], q["Query name"], version)
    return None


def _legacy_query(monitors: Row) -> tuple[str, str, str] | None:
    findings = _observed(monitors, "security").get("findings", [])
    keys = {_security_key(f) for f in findings if not f.get("stale")}
    return keys.pop() if len(keys) == 1 else None


def _go_retraction(monitors: Row, version: Row) -> Row | None:
    # The .mod tag published the retract directive; it is NOT the withdrawn version.
    current = version.get("current")
    upstream: Row = version.get("upstream") or {}
    track: Row = upstream.get("source") or {}
    if track.get("source") != "go_proxy" or not parse_semver(current):
        return None
    key = track_registry_identity("go_proxy", track)
    data = _observed(monitors, "yanked")
    active: list[Row] = [f for f in data.get("findings", []) if f.get("stale") is False]
    if not key or len(active) != 1 or _legacy_signal(monitors, "yanked")[1] != ["Yanked"]:
        return None
    finding = active[0]
    if finding.get("scope") != "current" or finding.get("title") != f"{key[1]} {current}":
        return None
    url = finding.get("evidence_url")
    if not isinstance(url, str) or not _verified_retraction(finding, url, key):
        return None
    return dict(ecosystem="Go", name=key[1], version=current, url=url, basis="retraction")


def _verified_retraction(finding: Row, url: str, key: tuple[str, str]) -> bool:
    base, _, tag = url.rpartition("/@v/v")
    if not base.startswith("https://proxy.golang.org/") or not tag.endswith(".mod"):
        return False
    publisher = track_registry_identity("go_proxy", {"url": base + "/@latest"})
    if publisher != key or not parse_semver(tag.removesuffix(".mod")):
        return False
    facts: list[Row] = [f for f in finding.get("facts", []) if f.get("code") == "release_yanked"]
    return (
        len(facts) == 1
        and facts[0].get("source") == "Go module proxy"
        and facts[0].get("status") == "observed"
        and facts[0].get("value") is True
        and facts[0].get("url") == url
    )


def _legacy_release(domain: str, monitors: Row) -> Row | None:
    version = _observed(monitors, "version")
    if domain != "yanked":
        return version.get("source_release")
    current = _observed(monitors, "source").get("version")
    if version:
        if version.get("current", current) != current:
            return None
        if version.get("source_release") is None:
            return _go_retraction(monitors, version)
        return version["source_release"]

    return _untracked_release(monitors.get("version") or {}, current)


def _untracked_release(monitor: Row, current: str | None) -> Row | None:
    # Source0 identifies a current artifact even when no upgrade track was configured.
    check: Row = monitor.get("check", {})
    data: Row = monitor.get("data", {})
    if (
        check.get("status") != "not_configured"
        or check.get("stale") is not False
        or data.get("stale")
        or not isinstance(current, str)
        or current != data.get("current")
    ):
        return None
    release: Row = data.get("source_release") or {}
    url = release.get("url")
    archive = release_from_registry_url(url) if isinstance(url, str) else None
    if not archive or not release_matches_rpm_version(archive, current):
        return None
    key = release.get("ecosystem"), release.get("name"), release.get("version")
    return release if key == (archive.ecosystem, archive.name, archive.version) else None


def _github_basis(labels: list[str], details: Sequence[object] | None) -> str:
    # Legacy exports have counts by kind, not item IDs. NG emits (URL, description) pairs.
    if not details or len(details) % 2:
        return "missing_github_links"
    kinds: set[str] = set()
    for link in details[::2]:
        if not isinstance(link, str) or not (kind := github_link(link)):
            return "missing_github_links"
        kinds.add("PR" if kind == "pull" else "Issue")
    return "different_github_kinds" if labels and set(labels) != kinds else ""


def _signal_basis(domain: str, monitors: Row, labels: list[str], fact: Row) -> str:
    if domain == "github":
        return _github_basis(labels, fact.get("details"))
    old = _observed(monitors, "source").get("version")
    if not old or old != fact.get("packaged_version"):
        return "different_or_missing_spec"
    if domain in ("license", "yanked"):
        release = _legacy_release(domain, monitors)
        identity = fact.get("ecosystem"), fact.get("project"), fact.get("version")
        if not release or not all(identity) or identity != (
            release.get("ecosystem"), release.get("name"), release.get("version")
        ):
            return "different_or_missing_release"
        if domain == "license":
            target = _observed(monitors, "version").get("latest")
            if not target or target != fact.get("candidate"):
                return "different_or_missing_candidate"
    if domain == "security":
        # A negative legacy probe carries no query key. Never infer it from the package name.
        key = _legacy_query(monitors)
        if key is None or key != tuple(fact.get("query") or ()):
            return "different_or_missing_query"
    return ""


def _signal_detail(
    domain: str, monitors: Row, labels: list[str], fact: Row, outcome: str
) -> Row:
    data = _observed(monitors, domain)
    findings: list[Row] = [f for f in data.get("findings", []) if not f.get("stale")]
    detail: Row = {
        "outcome": outcome,
        "legacy_version": _observed(monitors, "source").get("version"),
        "legacy_release": _legacy_release(domain, monitors),
        "legacy_labels": labels,
        "legacy_titles": [f["title"] for f in findings],
        "legacy_query": _legacy_query(monitors) if domain == "security" else None,
        "legacy_kev_ids": [f["title"] for f in findings if "KEV" in f.get("tags", [])],
        "ng": fact or None,
    }
    if domain == "security" and outcome == "both_signal":
        # Aliases can differ. An unmatched ID requires review, not an automatic verdict.
        detail["legacy_ids_not_seen"] = sorted(
            set(detail["legacy_titles"]).difference(fact.get("advisory_ids", ()))
        )
        kev = fact.get("kev_ids")
        detail["legacy_kev_not_confirmed"] = (
            None if kev is None else sorted(set(detail["legacy_kev_ids"]).difference(kev))
        )
    return detail


def monitor_report(old: Snapshot, ng: Snapshot) -> Row:
    """Compare visibility, not diagnosis: two signals need not describe the same advisory."""
    names = sorted(old.packages.keys() | ng.packages.keys())
    review: dict[str, Row] = {}
    domains: Row = {}
    for domain in _NEGATIVE:
        totals: Counter[str] = Counter(
            both_signal=0, both_clear=0, legacy_only_signal=0, ng_only_signal=0
        )
        excluded: Counter[str] = Counter()
        controls: list[str] = []
        for name in names:
            monitors = old.packages.get(name, {}).get("monitors", {})
            fact = ng.monitoring.get(name, {}).get(domain, {})
            before, labels = _legacy_signal(monitors, domain)
            after = _ng_signal(domain, fact)
            totals["legacy_signals"] += before == "signal"
            totals["ng_signals"] += after == "signal"
            if before not in ("signal", "clear"):
                outcome = "legacy_" + before
            elif after not in ("signal", "clear"):
                outcome = "ng_" + after
            else:
                outcome = _signal_basis(domain, monitors, labels, fact)
            if outcome:
                excluded[outcome] += 1
            else:
                outcome = f"both_{before}" if before == after else (
                    "legacy_only_signal" if labels else "ng_only_signal"
                )
                totals[outcome] += 1
            if before == "clear":
                controls.append(name)
            if labels or after == "signal":
                review.setdefault(name, {})[domain] = _signal_detail(
                    domain, monitors, labels, fact, outcome
                )
        domains[domain] = {
            **totals,
            "not_comparable": excluded.total(),
            "exclusions": dict(excluded),
            # Use the same control group when replaying a frozen legacy export.
            "legacy_negative_sample": Random(0).sample(controls, min(5, len(controls))),
        }

    def priority(name: str) -> tuple[bool, str]:
        sec = review[name].get("security", {})
        latest: Row = sec.get("ng") or {}
        kev = "KEV" in sec.get("legacy_labels", []) or bool(latest.get("kev_ids"))
        return (not kev, name)

    return {
        "domains": domains,
        "review_count": len(review),
        "review": [{"package": n, "signals": review[n]} for n in sorted(review, key=priority)],
    }


def reconcile_snapshots(old: Snapshot, ng: Snapshot, fetch_detail: Callable[[str], Row]) -> Row:
    shared = old.packages.keys() & ng.packages.keys()
    targets = {t: c for t, c in old.targets.items() if ng.targets.get(t) == c}
    if not shared or not targets:
        raise ValueError("no shared packages or OBS coordinates")
    dims = {
        key: Comparison()
        for key in (
            "spec_version",
            "spec_commit",
            "obs_target",
            "upstream_release",
            "upstream_version",
            "git_commit",
            "git_relation",
            "upgrade_requirements",
        )
    }
    head = ng.meta.get("git_head_commit")
    aligned = bool(
        ng.meta.get("inventory_published") is True
        and ng.meta.get("stream_fingerprint")
        and is_commit_hash(head)
        and head == old.meta.get("head")
    )
    basis: Counter[str] = Counter()
    for name in sorted(shared):
        key = _compare_package(dims, targets, old, ng, name, fetch_detail, aligned=aligned)
        basis[key] += 1
    return {
        "stream_id": ng.meta["stream_id"],
        "ng_revision": ng.meta["revision"],
        "ng_head": head,
        "ng_catalog_digest": ng.meta.get("catalog_digest"),
        "ng_stream_fingerprint": ng.meta.get("stream_fingerprint"),
        "source_basis": dict(basis),
        "legacy_total": len(old.packages),
        "ng_total": len(ng.packages),
        "legacy": old.meta,
        "ng_sampled_at": ng.meta["now"],
        "only_in_legacy": sorted(old.packages.keys() - shared),
        "only_in_ng": sorted(ng.packages.keys() - shared),
        "target_coord_mismatches": sorted(
            (old.targets.keys() | ng.targets.keys()) - targets.keys()
        ),
        "monitoring": monitor_report(old, ng),
        "coverage": _index(ng.meta["domains"], "domain"),
        "dimensions": {key: c.summary() for key, c in dims.items()},
    }


def compare_live(old: Snapshot, base: str, stream: StreamConfig, fetch: Fetch) -> Row:
    base = base.rstrip("/")
    query = urlencode({"stream": stream.stream_id})

    def detail(name: str) -> Row:
        return fetch(f"{base}/api/v1/packages/{quote(name, safe='')}?{query}")

    for _ in range(3):
        try:
            return reconcile_snapshots(old, load_ng_snapshot(base, stream, fetch), detail)
        except SnapshotDriftError:
            continue
    raise SnapshotDriftError("inconsistent NextGen snapshot after three attempts")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ng-url", required=True)
    parser.add_argument("--stream", default="creek")
    parser.add_argument(
        "--catalog-dir", type=Path, default=Path(__file__).resolve().parents[1] / "catalog/openruyi"
    )
    parser.add_argument("--overlay", type=Path)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--legacy-url")
    src.add_argument("--legacy-file", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        manager = CatalogManager(args.catalog_dir, args.overlay)
        stream = manager.current.streams.get(args.stream)
        if stream is None:
            raise ValueError("unknown catalog stream")
        with httpx2.Client(trust_env=False, follow_redirects=False, timeout=60) as client:

            def fetch(url: str) -> Row:
                return client.get(url).raise_for_status().json()

            old = load_legacy_export(args.legacy_file or args.legacy_url, fetch, stream)
            report = compare_live(old, args.ng_url, stream, fetch)
            if report["ng_catalog_digest"] != manager.current.catalog_digest:
                raise ValueError("NextGen inventory does not match the selected catalog")
    except (ConfigError, ValueError, OSError, zipfile.BadZipFile, httpx2.HTTPError) as exc:
        msg = str(exc) if type(exc) in (ValueError, SnapshotDriftError) else type(exc).__name__
        print(f"invalid snapshot: {msg}", file=sys.stderr)
        return 2
    except KeyError, TypeError, AttributeError:
        print("invalid snapshot: missing or malformed API field", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"stream={args.stream} revision={report['ng_revision']} "
            f"legacy={report['legacy_total']} ng={report['ng_total']}"
        )
        print(
            f"legacy_only={len(report['only_in_legacy'])} ng_only={len(report['only_in_ng'])} "
            f"unaligned_targets={report['target_coord_mismatches']}"
        )
        for key, s in report["dimensions"].items():
            print(
                f"{key}: matched={s['matched']} different={s['different']} "
                f"not_comparable={s['not_comparable']}"
            )
        for domain, stats in report["monitoring"]["domains"].items():
            print(
                f"{domain}: legacy_signals={stats['legacy_signals']} "
                f"ng_signals={stats['ng_signals']} not_comparable={stats['not_comparable']}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
