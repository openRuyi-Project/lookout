# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Check a series of saved status responses offline. This is not cutover approval."""

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, TypeAdapter

from lookout.web.status import DomainStatus, StatusView

_STATUS = TypeAdapter(StatusView)
_INVENTORY = {"rpm_spec", "obs_build", "requires"}
# Recovery limits for the shadow deployment, not extensions to evidence TTLs.
# Allow three collection ticks, or one GitHub quota window plus scan and sampling.
_BATCHED = ("yanked", "toolchain", "license", "ecosystem_requires")
_PROGRESS_MINUTES = 30
_RECOVERY_MINUTES = {
    "security": 15, "eol": 15,
    "upstream_version": 45, "upstream_requirements": 45,
    "github": 75,
    **dict.fromkeys(_BATCHED, 90),
}
_DOMAINS = _INVENTORY | _RECOVERY_MINUTES.keys()
_PROBES = {"host_and_paths", "rpm_sandbox", "git_remote", "obs_api", "nvchecker", "pypi_pool"}


class _Probe(BaseModel):
    name: str
    status: str


class Preflight(BaseModel):
    stream: str
    catalog_digest: str
    stream_fingerprint: str
    scope: str
    checks: list[_Probe]

    def matches(self, first: StatusView) -> bool:
        return (
            self.scope == "full" and len(self.checks) == len(_PROBES)
            and {p.name for p in self.checks if p.status == "ok"} == _PROBES
            and self.stream == first.stream_id
            and self.catalog_digest == first.catalog_digest
            and self.stream_fingerprint == first.stream_fingerprint
        )


class GitHubRun(BaseModel):
    check: Literal["github"]
    stream: str
    catalog_digest: str
    stream_fingerprint: str
    github_complete: bool
    github_full_scope: bool
    github_pages_at: int | None
    interrupted: str | None
    github_deferred: list[str]


def _full_scans(
    runs: Sequence[GitHubRun], first: StatusView, last: StatusView,
) -> tuple[int, int]:
    # Package links prove presence, not absence. Replaying cached pages does
    # not advance the oldest issue-page watermark of a complete scan.
    stamps = sorted({
        stamp for r in runs
        if r.stream == first.stream_id and r.github_full_scope and r.github_complete
        and r.catalog_digest == first.catalog_digest
        and r.stream_fingerprint == first.stream_fingerprint
        and r.interrupted is None and not r.github_deferred
        and (stamp := r.github_pages_at) is not None and first.now <= stamp <= last.now
    })
    return len(stamps), max(b - a for a, b in pairwise((first.now, *stamps, last.now)))


def _inventory_issues(s: StatusView, first: StatusView) -> set[str]:
    issues: set[str] = set()
    if not (s.total > 0 and s.inventory_published and s.git_head_commit):
        issues.add("inventory_unavailable")
    if not (
        s.stream_id == first.stream_id and s.stream_fingerprint == first.stream_fingerprint
        and s.catalog_digest == first.catalog_digest and s.stream_fingerprint and s.catalog_digest
    ):
        issues.add("catalog_or_stream_changed")
    return issues


def _counts_valid(s: StatusView) -> bool:
    # The same package can be stale in multiple checks; status counts a union.
    for packages, counts in (
        (s.stale_packages, [r.stale for r in s.domains]),
        (s.error_packages, [r.errors for r in s.domains]),
        (s.active_packages, [r.active for r in s.domains]),
    ):
        if not max(counts, default=0) <= packages <= min(s.total, sum(counts)):
            return False
    return all(0 <= r.stale <= r.active and 0 <= r.errors <= r.checks for r in s.domains)


def _domain_issues(s: StatusView) -> set[str]:
    issues: set[str] = set()
    rows = {row.domain: row for row in s.domains}
    if len(rows) != len(s.domains):
        issues.add("duplicate_domains")
    if not _counts_valid(s):
        issues.add("inconsistent_counts")
    issues.update(f"unrated_domain:{name}" for name in rows.keys() - _DOMAINS)
    for name in _DOMAINS:
        row = rows.get(name)
        if not row or not (0 < row.active <= row.checks <= s.total) or not row.last_ok_at:
            issues.add(f"missing_success:{name}")
        elif not 0 < row.last_ok_at <= (row.last_attempt_at or 0) <= s.now:
            issues.add(f"invalid_clock:{name}")
        elif name in _INVENTORY and (row.stale or row.checks != s.total):
            issues.add(f"inventory_gap:{name}")
    return issues


def _window(samples: Sequence[StatusView]) -> set[str]:
    first, last = samples[0], samples[-1]
    blockers: set[str] = set()
    if last.now - first.now < 86400:
        blockers.add("less_than_24h")
    if last.revision <= first.revision:
        blockers.add("no_revision_progress")
    for a, b in pairwise(samples):
        if not 0 < b.now - a.now <= 300:
            blockers.add("sampling_gap_or_disorder")
        if b.revision < a.revision:
            blockers.add("revision_regressed")

    renewed = {r.domain for r in last.domains if (r.last_ok_at or 0) > first.now}
    blockers.update(f"no_renewal:{name}" for name in _DOMAINS - renewed)
    return blockers


@dataclass
class _Recovery:
    fresh_at: int
    progress_at: int = 0
    success_at: int = 0
    pending: int = 0
    peak: int = 0
    longest: int = 0
    stall: int = 0
    unconfirmed: bool = False

    def sample(self, now: int, row: DomainStatus) -> None:
        # Include the interval from the last fresh sample through the first
        # recovered one. Progress is only an aggregate, never proof per key.
        if self.pending or row.stale:
            self.longest = max(self.longest, now - self.fresh_at)
        if self.pending:
            self.stall = max(self.stall, now - self.progress_at)
        if not row.stale:
            # A disappearing or failed observation can also reduce stale to zero.
            if self.pending and (row.last_ok_at or 0) <= self.success_at:
                self.unconfirmed = True
            self.fresh_at, self.pending, self.success_at = now, 0, 0
            return
        self.peak = max(self.peak, row.stale)
        success = row.last_ok_at or 0
        if not self.pending or (row.stale < self.pending and success > self.success_at):
            self.pending, self.progress_at = row.stale, now
        # A success on a plateau must not later certify a disappearing check.
        self.success_at = max(self.success_at, success)


def _health(
    samples: Sequence[StatusView], max_errors: int,
) -> tuple[set[str], dict[str, dict[str, int]]]:
    blockers: set[str] = set()
    lanes = {name: _Recovery(samples[0].now) for name in _RECOVERY_MINUTES}
    for s in samples:
        blockers.update(_inventory_issues(s, samples[0]))
        blockers.update(_domain_issues(s))
        if not 0 <= s.error_packages <= max_errors:
            blockers.add("error_budget_exceeded")
        for row in s.domains:
            if lane := lanes.get(row.domain):
                lane.sample(s.now, row)
    report: dict[str, dict[str, int]] = {}
    for name, lane in lanes.items():
        limit = _RECOVERY_MINUTES[name] * 60
        if lane.longest > limit:
            blockers.add(f"recovery_exceeded:{name}")
        if name in _BATCHED and lane.stall > _PROGRESS_MINUTES * 60:
            blockers.add(f"stalled:{name}")
        if lane.unconfirmed:
            blockers.add(f"unconfirmed_recovery:{name}")
        if lane.pending:
            blockers.add(f"stale_end:{name}")
        report[name] = {
            "peak_stale": lane.peak, "max_recovery_sec": lane.longest,
            "max_no_progress_sec": lane.stall, "limit_sec": limit,
        }
    for row in samples[0].domains:
        if row.stale and row.domain in ("security", "eol"):
            blockers.add(f"stale_start:{row.domain}")
    return blockers, report


def assess(
    samples: Sequence[StatusView], preflight: Preflight | None, max_errors: int,
    github_runs: Sequence[GitHubRun] = (),
) -> dict[str, Any]:
    first, last = samples[0], samples[-1]
    blockers, recovery = _health(samples, max_errors)
    blockers.update(_window(samples))
    if not preflight or not preflight.matches(first):
        blockers.add("full_preflight_missing_or_mismatched")
    scans, gap = _full_scans(github_runs, first, last)
    github = recovery["github"]
    github.update(full_scans=scans, max_full_scan_gap_sec=gap)
    if not scans:
        blockers.add("missing_full_scan:github")
    elif gap > github["limit_sec"]:
        blockers.add("full_scan_gap:github")
    return {
        "stream": first.stream_id, "samples": len(samples),
        "start": first.now, "end": last.now,
        "utc_days_crossed": last.now // 86400 - first.now // 86400,
        "peak_errors": max(s.error_packages for s in samples), "max_errors": max_errors,
        "peak_stale": max(s.stale_packages for s in samples), "recovery": recovery,
        "min_active": {
            name: min(next((r.active for r in s.domains if r.domain == name), 0) for s in samples)
            for name in sorted(_DOMAINS)
        },
        "blockers": sorted(blockers), "manual_review_required": True,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", type=Path, help="Full preflight JSON; required to pass")
    parser.add_argument("--github-runs", type=Path, help="GitHub monitor JSONL; required to pass")
    parser.add_argument("--max-error-packages", type=int, default=0)
    parser.add_argument("samples", nargs="+", type=Path, help="Status JSON files in time order")
    args = parser.parse_args(argv)
    if args.max_error_packages < 0:
        parser.error("error budget must not be negative")
    try:
        preflight = (
            Preflight.model_validate_json(args.preflight.read_bytes(), strict=True)
            if args.preflight else None
        )
        samples = [_STATUS.validate_json(p.read_bytes(), strict=True) for p in args.samples]
        runs: list[GitHubRun] = []
        if args.github_runs:
            with args.github_runs.open("rb") as lines:
                runs = [GitHubRun.model_validate_json(line, strict=True) for line in lines]
    except OSError, ValueError:
        print("Invalid or unreadable preflight/status/GitHub input", file=sys.stderr)
        return 2
    result = assess(samples, preflight, args.max_error_packages, runs)
    print(json.dumps(result))
    return int(bool(result["blockers"]))


if __name__ == "__main__":
    raise SystemExit(main())
