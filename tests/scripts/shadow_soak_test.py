# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""A status window can reject a release but never approve a switch."""

import json
from contextlib import closing
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from lookout.config import ResolvedCatalog
from lookout.kernel import (
    PackageSourceWrite,
    SpecInventory,
    backup_database,
    commit_package_batch,
    open_writer,
    read_meta_state,
    sync_catalog_streams,
)
from lookout.kernel.projection import MONITOR_DOMAINS
from lookout.web.status import DomainStatus, StatusView
from scripts.shadow_reconcile import Comparison
from scripts.shadow_soak import GitHubRun, Preflight, assess, main

_PREFLIGHT = Preflight.model_validate({
    "stream": "creek", "catalog_digest": "catalog", "stream_fingerprint": "stream",
    "scope": "full",
    "checks": [{"name": name, "status": "ok"} for name in (
        "host_and_paths", "rpm_sandbox", "git_remote", "obs_api", "nvchecker", "pypi_pool",
    )],
})
_SCANS = [
    GitHubRun(
        check="github", stream="creek", github_complete=True, github_full_scope=True,
        catalog_digest="catalog", stream_fingerprint="stream",
        github_pages_at=t, interrupted=None, github_deferred=[],
    )
    for t in range(7200, 90000, 3600)
]


def _status(t: int) -> StatusView:
    # One applicable observation is enough for a sparse monitor in a two-package stream.
    names = MONITOR_DOMAINS | {
        "rpm_spec", "obs_build", "requires", "upstream_version", "upstream_requirements",
    }

    def domain(name: str) -> DomainStatus:
        size = 1 if name in MONITOR_DOMAINS else 2
        return DomainStatus(
            domain=name, label=name, checks=size, active=size, errors=0, stale=0, untracked=0,
            not_applicable=0, unknown=0, last_attempt_at=t, last_ok_at=t,
        )

    return StatusView(
        revision=t // 600, now=t, stream_id="creek", stream_display_name="Creek",
        stream_fingerprint="stream", git_head_commit="sha", catalog_digest="catalog",
        inventory_published=True, shared_probe_failures=(), streams=(), total=2,
        active_packages=2, error_packages=0, stale_packages=0,
        domains=tuple(map(domain, sorted(names))),
    )


def test_window_needs_continuity_and_renewals() -> None:
    start, end = _status(3600), _status(90000)
    broken = replace(
        end, inventory_published=False, revision=0, stream_fingerprint="another",
        domains=tuple(r for r in start.domains if r.domain != "license"),
    )
    assert {
        "full_preflight_missing_or_mismatched", "inventory_unavailable",
        "catalog_or_stream_changed", "sampling_gap_or_disorder", "revision_regressed",
        "missing_success:license", "no_renewal:security",
    } <= set(assess([start, broken], None, 0)["blockers"])
    assert "less_than_24h" in assess([start], _PREFLIGHT, 0)["blockers"]


def test_fresh_links_do_not_certify_repository_coverage() -> None:
    samples = [_status(t) for t in range(3600, 90001, 300)]
    assert assess(samples, _PREFLIGHT, 0)["blockers"] == ["missing_full_scan:github"]
    rejected = [
        _SCANS[0].model_copy(update=change) for change in (
            {"catalog_digest": "other"}, {"stream_fingerprint": "other"},
            {"stream": "2027"}, {"github_complete": False}, {"github_full_scope": False},
            {"interrupted": "page 2 unavailable"}, {"github_deferred": ["bash"]},
            {"github_pages_at": None}, {"github_pages_at": 3599}, {"github_pages_at": 90001},
        )
    ]
    assert assess(samples, _PREFLIGHT, 0, rejected)["blockers"] == ["missing_full_scan:github"]


@pytest.mark.parametrize("missing", [0, 11, -1])
def test_full_scan_gaps_include_window_edges_and_ignore_replays(missing: int) -> None:
    samples = [_status(t) for t in range(3600, 90001, 300)]
    runs = _SCANS.copy()
    runs.pop(missing)
    report = assess(samples, _PREFLIGHT, 0, runs * 2)
    assert report["blockers"] == ["full_scan_gap:github"]
    assert report["recovery"]["github"]["full_scans"] == len(runs)
    assert report["recovery"]["github"]["max_full_scan_gap_sec"] == 7200


@pytest.mark.parametrize(("gap", "blockers"), [(4500, []), (4501, ["full_scan_gap:github"])])
def test_full_scan_limit_is_inclusive(gap: int, blockers: list[str]) -> None:
    samples = [_status(t) for t in range(3600, 90001, 300)]
    first = _SCANS[0].model_copy(update={"github_pages_at": samples[0].now + gap})
    assert assess(samples, _PREFLIGHT, 0, [first, *_SCANS[1:]])["blockers"] == blockers


def _backlog(s: StatusView, domain: str, count: int, *, errors: int = 0) -> StatusView:
    return replace(
        s, stale_packages=count, error_packages=errors,
        domains=tuple(
            replace(r, checks=2, active=2, stale=count, errors=errors) if r.domain == domain else r
            for r in s.domains
        ),
    )


def test_recovery_across_utc_midnight_is_bounded() -> None:
    samples = [_status(t) for t in range(3600, 90001, 300)]
    for index in range(276, 278):
        samples[index] = _backlog(samples[index], "eol", 1, errors=1)
    result = assess(samples, _PREFLIGHT, 1, _SCANS)
    assert not result["blockers"] and result["manual_review_required"]
    assert result["utc_days_crossed"] == 1 and result["min_active"]["license"] == 1
    assert assess(samples, _PREFLIGHT, 0, _SCANS)["blockers"] == ["error_budget_exceeded"]
    samples[278] = _backlog(samples[278], "eol", 1)
    assert "recovery_exceeded:eol" in assess(samples, _PREFLIGHT, 1, _SCANS)["blockers"]


def test_staleness_is_scoped_to_each_domain_not_the_union() -> None:
    samples = [_status(t) for t in range(3600, 90001, 300)]
    for i in range(10, 21):
        samples[i] = _backlog(samples[i], "github", 1)
    for i in range(21, 28):
        samples[i] = _backlog(samples[i], "yanked", 2 if i < 25 else 1)
    result = assess(samples, _PREFLIGHT, 0, _SCANS)
    assert result["blockers"] == []
    assert result["recovery"]["github"]["max_recovery_sec"] == 3600
    assert result["recovery"]["yanked"]["max_no_progress_sec"] == 1200

    # A decreasing backlog is insufficient if no new successes are recorded.
    samples[25:28] = [_backlog(s, "yanked", 2) for s in samples[25:28]]
    assert assess(samples, _PREFLIGHT, 0, _SCANS)["blockers"] == ["stalled:yanked"]
    samples[25:28] = [
        replace(s, stale_packages=1, domains=tuple(
            replace(r, stale=1, last_ok_at=samples[21].now) if r.domain == "yanked" else r
            for r in s.domains
        ))
        for s in samples[25:28]
    ]
    assert assess(samples, _PREFLIGHT, 0, _SCANS)["blockers"] == ["stalled:yanked"]


@pytest.mark.parametrize(("domain", "ticks", "reason"), [
    ("rpm_spec", 1, "inventory_gap"),
    ("obs_build", 1, "inventory_gap"),
    ("requires", 1, "inventory_gap"),
    ("security", 3, "recovery_exceeded"),
    ("upstream_version", 9, "recovery_exceeded"),
    ("github", 15, "recovery_exceeded"),
    ("toolchain", 18, "recovery_exceeded"),
])
def test_recovery_limits_include_the_sample_before_first_expiry(
    domain: str, ticks: int, reason: str,
) -> None:
    samples = [_status(t) for t in range(3600, 90001, 300)]
    samples[1:ticks + 1] = [_backlog(s, domain, 1) for s in samples[1:ticks + 1]]
    assert f"{reason}:{domain}" in assess(samples, _PREFLIGHT, 0, _SCANS)["blockers"]


def test_partial_window_is_not_convergence() -> None:
    samples = [_status(t) for t in range(3600, 90001, 300)]
    samples[0] = _backlog(samples[0], "security", 1)
    samples[1] = replace(samples[1], stale_packages=1)  # No stale domain explains this package.
    samples[-1] = _backlog(samples[-1], "license", 1)
    assert set(assess(samples, _PREFLIGHT, 0, _SCANS)["blockers"]) == {
        "stale_start:security", "inconsistent_counts", "stale_end:license",
    }


def test_cli_rejects_incomplete_and_malformed_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "status.json"
    path.write_text(json.dumps(asdict(_status(3600))), encoding="utf-8")
    assert main([str(path)]) == 1
    assert "less_than_24h" in json.loads(capsys.readouterr().out)["blockers"]
    runs = tmp_path / "github.jsonl"
    runs.write_text(_SCANS[0].model_dump_json() + "\n", encoding="utf-8")
    args = ["--github-runs", str(runs), str(path)]
    path.write_text(json.dumps(asdict(_status(7200))), encoding="utf-8")
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out)["recovery"]["github"]["full_scans"] == 1
    runs.write_text("{}", encoding="utf-8")
    assert main(args) == 2
    path.write_text("{}", encoding="utf-8")
    assert main([str(path)]) == 2


@pytest.mark.parametrize("end", [2, 3])
def test_a_disappearing_check_is_not_a_recovery(end: int) -> None:
    samples = [_status(t) for t in range(3600, 90001, 300)]
    for i in range(1, end):
        samples[i] = _backlog(samples[i], "toolchain", 1)
    samples[end] = replace(samples[end], domains=tuple(
        replace(row, last_ok_at=samples[end - 1].now) if row.domain == "toolchain" else row
        for row in samples[end].domains
    ))
    assert assess(samples, _PREFLIGHT, 0, _SCANS)["blockers"] == ["unconfirmed_recovery:toolchain"]


def test_closure_requires_the_served_image_and_one_quiet_snapshot(
    tmp_path: Path, fixture_catalog: ResolvedCatalog, capsys: pytest.CaptureFixture[str],
) -> None:
    root = tmp_path
    source = root / "source.db"
    head, image = "a" * 40, "b" * 64
    names = frozenset(("alpha", "bravo"))
    with closing(open_writer(source, now=100)) as db:
        sync_catalog_streams(db, fixture_catalog, now=100)
        commit_package_batch(
            db, sources=[PackageSourceWrite("creek", name) for name in names],
            publication=SpecInventory("creek", fixture_catalog, None, head, names), now=100,
        )
        meta = read_meta_state(db)
    backup_database(source, root / "restored.sqlite3")
    (root / "candidate.txt").write_text(f"{'c' * 40} {image}\n", encoding="ascii")
    web = root / "web-image.txt"
    web.write_text(f"sha256:{image}\n", encoding="ascii")
    stream = fixture_catalog.streams["creek"].fingerprint
    status = replace(
        _status(90000), revision=meta.revision, git_head_commit=head,
        catalog_digest=meta.catalog_digest, stream_fingerprint=stream,
    )
    sample = root / "status.json"
    sample.write_bytes(json.dumps(asdict(status)).encode())
    freeze = root / "legacy-window.json"
    capture = dict(started_at=89700, finished_at=89999, sha256="e" * 64)
    freeze.write_bytes(json.dumps(capture).encode())
    counts = Comparison(matched=2).summary()
    report = dict(
        stream_id="creek", ng_revision=meta.revision, ng_head=head,
        legacy={"head": head, "export_sha256": capture["sha256"], "sampled_at": 300},
        ng_catalog_digest=meta.catalog_digest, ng_stream_fingerprint=stream, ng_sampled_at=90000,
        ng_total=2, legacy_total=2, only_in_legacy=[], only_in_ng=[], target_coord_mismatches=[],
        dimensions=dict.fromkeys(("spec_version", "obs_target", "upstream_version"), counts),
    )
    comparison = root / "comparison.json"
    comparison.write_bytes(json.dumps(report).encode())
    args = ["--closure", str(root), str(sample)]
    # A valid restore never waives the missing 24-hour history.
    assert main(args) == 1
    good = json.loads(capsys.readouterr().out)
    assert good["closure"]["image"] == image
    assert good["blockers"] == assess([status], None, 0)["blockers"]

    # Both endpoints are within 300 s of the last sample but 301 s apart.
    freeze.write_bytes(json.dumps({**capture, "sha256": "f" * 64}).encode())
    comparison.write_bytes(json.dumps({**report, "ng_sampled_at": 90001}).encode())
    assert main(args) == 1
    assert {"comparison_outside_window", "legacy_export_mismatch"} <= set(
        json.loads(capsys.readouterr().out)["blockers"]
    )
    web.write_text("d" * 64, encoding="ascii")
    sample.write_bytes(json.dumps(asdict(replace(status, revision=meta.revision + 1))).encode())
    comparison.write_bytes(json.dumps({**report, "only_in_ng": ["bravo"]}).encode())
    assert main(args) == 1
    assert {
        "comparison_snapshot_mismatch", "restored_snapshot_mismatch",
        "comparison_scope_mismatch", "candidate_image_mismatch",
    } <= set(json.loads(capsys.readouterr().out)["blockers"])
    comparison.unlink()
    assert main(args) == 2
