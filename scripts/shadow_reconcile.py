# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0


"""Compare observations, never infer fault or release readiness from equality."""

import argparse
import json
import sys
import zipfile
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

import httpx2

from lookout.config import CatalogManager, ConfigError, StreamConfig
from lookout.domains.upstream_version.models import is_commit_hash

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
    if isinstance(source, Path) and source.suffix == ".zip":
        with zipfile.ZipFile(source) as archive:

            def read_page(n: int) -> Row:
                return json.loads(archive.read(f"{n:03d}.json"))

            data = read_page(1)
            rows = _index(_legacy_pages(data, read_page), "name")
    else:
        data = (
            json.loads(source.read_bytes())
            if isinstance(source, Path)
            else fetch(source.rstrip("/") + "/api/v2/export")
        )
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
    listing = fetch(f"{base}/api/v1/worklist?{query}")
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
    return Snapshot({**status, "now": listing["sampled_at"]}, targets, rows)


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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
