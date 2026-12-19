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
from itertools import pairwise
from pathlib import Path
from typing import Any

from pydantic import BaseModel, TypeAdapter

from lookout.kernel.projection import MONITOR_DOMAINS
from lookout.web.status import StatusView

_STATUS = TypeAdapter(StatusView)
_DOMAINS = MONITOR_DOMAINS | {
    "rpm_spec", "obs_build", "requires", "upstream_version", "upstream_requirements",
}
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


def _domain_issues(s: StatusView) -> set[str]:
    issues: set[str] = set()
    rows = {row.domain: row for row in s.domains}
    if len(rows) != len(s.domains):
        issues.add("duplicate_domains")
    for name in _DOMAINS:
        row = rows.get(name)
        if not row or not (0 < row.active <= row.checks <= s.total) or not row.last_ok_at:
            issues.add(f"missing_success:{name}")
        elif not row.last_ok_at <= (row.last_attempt_at or 0) <= s.now:
            issues.add(f"invalid_clock:{name}")
        elif name in ("rpm_spec", "obs_build") and (row.stale or row.checks != s.total):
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


def _health(samples: Sequence[StatusView], max_errors: int) -> set[str]:
    blockers: set[str] = set()
    # EOL can lapse at UTC midnight. Bound recovery by the previous fresh sample,
    # never by the first stale sample (which could be five minutes too late).
    fresh_at = samples[0].now
    for s in samples:
        blockers.update(_inventory_issues(s, samples[0]))
        blockers.update(_domain_issues(s))
        if not 0 <= s.error_packages <= max_errors:
            blockers.add("error_budget_exceeded")
        if s.now - fresh_at > 900:
            blockers.add("stale_over_15min")
        if not s.stale_packages and not any(d.stale for d in s.domains):
            fresh_at = s.now
        elif s is samples[0] or s is samples[-1]:
            blockers.add("stale_endpoint")
    return blockers


def assess(
    samples: Sequence[StatusView], preflight: Preflight | None, max_errors: int
) -> dict[str, Any]:
    first, last = samples[0], samples[-1]
    blockers = _window(samples) | _health(samples, max_errors)
    if not preflight or not preflight.matches(first):
        blockers.add("full_preflight_missing_or_mismatched")
    return {
        "stream": first.stream_id, "samples": len(samples),
        "start": first.now, "end": last.now,
        "utc_days_crossed": last.now // 86400 - first.now // 86400,
        "peak_errors": max(s.error_packages for s in samples), "max_errors": max_errors,
        "peak_stale": max(s.stale_packages for s in samples),
        "min_active": {
            name: min(next((r.active for r in s.domains if r.domain == name), 0) for s in samples)
            for name in sorted(_DOMAINS)
        },
        "blockers": sorted(blockers), "manual_review_required": True,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", type=Path, help="Full preflight JSON; required to pass")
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
    except OSError, ValueError:
        print("Invalid or unreadable preflight/status input", file=sys.stderr)
        return 2
    result = assess(samples, preflight, args.max_error_packages)
    print(json.dumps(result))
    return int(bool(result["blockers"]))


if __name__ == "__main__":
    raise SystemExit(main())
