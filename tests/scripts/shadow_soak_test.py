# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""A status window can reject a release but never approve a switch."""

import json
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from lookout.kernel.projection import MONITOR_DOMAINS
from lookout.web.status import DomainStatus, StatusView
from scripts.shadow_soak import Preflight, assess, main

_PREFLIGHT = Preflight.model_validate({
    "stream": "creek", "catalog_digest": "catalog", "stream_fingerprint": "stream",
    "scope": "full",
    "checks": [{"name": name, "status": "ok"} for name in (
        "host_and_paths", "rpm_sandbox", "git_remote", "obs_api", "nvchecker", "pypi_pool",
    )],
})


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


def test_recovery_across_utc_midnight_is_bounded() -> None:
    samples = [_status(t) for t in range(3600, 90001, 300)]
    for index in range(276, 278):
        samples[index] = replace(samples[index], stale_packages=1, error_packages=1)
    result = assess(samples, _PREFLIGHT, 1)
    assert not result["blockers"] and result["manual_review_required"]
    assert result["utc_days_crossed"] == 1 and result["min_active"]["license"] == 1
    assert assess(samples, _PREFLIGHT, 0)["blockers"] == ["error_budget_exceeded"]
    samples[278] = replace(samples[278], stale_packages=1)
    assert "stale_over_15min" in assess(samples, _PREFLIGHT, 1)["blockers"]


def test_stale_obs_not_masked_by_recovery_or_duplicate_revision() -> None:
    first = _status(3600)
    middle = replace(
        first, now=3700, stale_packages=1,
        domains=tuple(replace(r, stale=2) if r.domain == "obs_build" else r for r in first.domains),
    )
    end = _status(3800)
    result = assess([first, middle, end], _PREFLIGHT, 0)
    assert "inventory_gap:obs_build" in result["blockers"]


def test_cli_rejects_incomplete_and_malformed_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "status.json"
    path.write_text(json.dumps(asdict(_status(3600))), encoding="utf-8")
    assert main([str(path)]) == 1
    assert "less_than_24h" in json.loads(capsys.readouterr().out)["blockers"]
    path.write_text("{}", encoding="utf-8")
    assert main([str(path)]) == 2
