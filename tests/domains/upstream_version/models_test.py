# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Unit and property tests for version comparison, Source0 provenance, TOML dump, and plugins."""

import asyncio
import json
import sys
import tomllib
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from lookout.config import PackagePolicy, ResolvedCatalog, SecretToken, VersionTrack
from lookout.domains.rpm_spec.models import SpecFact, SpecFileRef
from lookout.domains.upstream_version.collector._nvchecker import (
    render_github_keyfile_toml,
    render_nvchecker_toml,
)
from lookout.domains.upstream_version.models import (
    TrackProbeEvidence,
    UpstreamVersionFact,
    WatchedTrackFact,
    decode_track_probe_evidence,
    decode_upstream_version_fact,
    encode_track_probe_evidence,
    encode_upstream_version_fact,
    evaluate_package_version,
    rpm_vercmp,
    source_snapshot,
    source_tag,
    track_registry_identity,
    track_upstream_id,
)
from nvchecker_source import anitya_stable, crates_index, go_proxy

_CURRENT_SHA = "123456" + "a" * 34
_LATEST_SHA = "123456" + "b" * 34
_PACKAGING_SPEC_COMMIT = "deadbeef" * 5


def _make_spec(
    name: str = "widget",
    version: str | None = "1.0.0",
    sources: tuple[SpecFileRef, ...] = (),
    spec_commit: str = _PACKAGING_SPEC_COMMIT,
) -> SpecFact:
    return SpecFact(
        spec_path=f"SPECS/{name}/{name}.spec",
        spec_sha256="a" * 64,
        spec_commit=spec_commit,
        name=name,
        version=version,
        release="1",
        summary="summary",
        license="MIT",
        url=None,
        description=None,
        buildsystem="cmake",
        go_module=None,
        sources=sources,
        subpackages=(),
        patch_cves=(),
        changelog_cves=(),
        lockfiles=(),
        vendor_artifacts=(),
        bundled_provides=(),
        targets=MappingProxyType({}),
    )


def test_nvchecker_output_preserves_track_types_and_overrides_file_paths(
    shipped_catalog: ResolvedCatalog,
) -> None:
    rendered = render_nvchecker_toml(
        shipped_catalog.tracks,
        {
            **shipped_catalog.track_options,
            "oldver": "old.json",
            "newver": "new.json",
            "keyfile": "/etc/shadow",
        },
        keyfile_path=Path("/tmp/lookout-keys.toml"),
    )
    parsed = tomllib.loads(rendered)
    cfg = parsed.pop("__config__")
    assert "oldver" not in cfg and "newver" not in cfg
    assert cfg["keyfile"] == "/tmp/lookout-keys.toml"
    assert parsed.keys() == shipped_catalog.tracks.keys()
    for tid, track in shipped_catalog.tracks.items():
        expected = {"source": track.source, **track.options}
        if track.series:
            expected["series"] = track.series
        # Python dict equality would accept 1 in place of true.
        assert parsed[tid] == expected, tid
        for key, value in expected.items():
            assert type(parsed[tid][key]) is type(value), (tid, key)

    key_doc = tomllib.loads(render_github_keyfile_toml(SecretToken("ghp_example_secret")))
    assert key_doc == {"keys": {"github.com": "ghp_example_secret"}}


_RPM_VER_STRATEGY = st.from_regex(r"[0-9A-Za-z._+~^]{1,24}", fullmatch=True)


@settings(max_examples=200)
@given(a=_RPM_VER_STRATEGY, b=_RPM_VER_STRATEGY, c=_RPM_VER_STRATEGY)
def test_rpm_vercmp_order_laws(a: str, b: str, c: str) -> None:
    assert rpm_vercmp(a, a) == 0
    ab = rpm_vercmp(a, b)
    assert ab == -rpm_vercmp(b, a)
    if ab <= 0 and rpm_vercmp(b, c) <= 0:
        assert rpm_vercmp(a, c) <= 0


@pytest.fixture(scope="module")
def native_rpm() -> Any:
    return pytest.importorskip("rpm", reason="differential check requires native python3-rpm")


@settings(max_examples=200)
@given(left=_RPM_VER_STRATEGY, right=_RPM_VER_STRATEGY)
def test_rpm_vercmp_matches_librpm(native_rpm: Any, left: str, right: str) -> None:
    result = native_rpm.labelCompare(("0", left, "0"), ("0", right, "0"))
    assert rpm_vercmp(left, right) == (result > 0) - (result < 0)


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        ("1.0~rc1", "1.0", -1),
        ("1.0~~", "1.0~", -1),
        ("1.0", "1.0^git20260101", -1),
        ("1.0^git20260101", "1.0.1", -1),
        ("1.01", "1.1", 0),
        ("1.0.", "1.0", 0),
        ("1.0a", "1.0.1", -1),
        ("3.3.2", "3.4.0", -1),
    ],
)
def test_rpm_vercmp_known_boundary_vectors(left: str, right: str, expected: int) -> None:
    assert rpm_vercmp(left, right) == expected


def test_commit_comparison_uses_corroborated_source0_never_spec_commit() -> None:
    repo = "https://github.com/example/widget"
    track = VersionTrack(
        "widget@commits",
        "git",
        MappingProxyType({"git": f"{repo}.git", "use_commit": True, "branch": "main"}),
    )
    policy = PackagePolicy("widget", comparison_track="widget@commits")
    src_url = f"{repo}/archive/{_CURRENT_SHA}.tar.gz#/widget.tar.gz"
    spec = _make_spec(
        version=f"0+git20260203.{_CURRENT_SHA[:7]}",
        sources=(SpecFileRef(0, src_url),),
        spec_commit=_LATEST_SHA,
    )

    ev_same = TrackProbeEvidence("widget@commits", "git", track.fingerprint, _CURRENT_SHA)
    res_same = evaluate_package_version("widget", policy, track, spec, ev_same, spec_usable=True)
    assert res_same.fact_state == "current"
    assert res_same.latest_version is None
    assert res_same.revision is not None
    assert res_same.revision.current_commit == _CURRENT_SHA
    assert res_same.revision.packaged_date == "2026-02-03"

    # Shares first 6 hex characters with _CURRENT_SHA; must still detect 'changed'.
    ev_diff = TrackProbeEvidence("widget@commits", "git", track.fingerprint, _LATEST_SHA)
    res_diff = evaluate_package_version("widget", policy, track, spec, ev_diff, spec_usable=True)
    assert res_diff.fact_state == "changed"

    # Even when SpecFact.spec_commit equals _LATEST_SHA, missing Source0 commit yields 'unknown'.
    local_spec = _make_spec(
        version=f"0+git20260203.{_LATEST_SHA[:7]}",
        sources=(SpecFileRef(0, "widget-local.tar.gz"),),
        spec_commit=_LATEST_SHA,
    )
    res_unverified = evaluate_package_version(
        "widget", policy, track, local_spec, ev_diff, spec_usable=True
    )
    assert res_unverified.fact_state == "unknown"
    assert res_unverified.reason == "Source0 commit and tracked branch cannot be reliably compared"

    roundtripped = decode_upstream_version_fact(
        encode_upstream_version_fact(res_diff), expected_name="widget"
    )
    assert roundtripped == res_diff
    assert (
        decode_track_probe_evidence(
            encode_track_probe_evidence(ev_diff), expected_track_id="widget@commits"
        )
        == ev_diff
    )


@pytest.mark.parametrize("other_id, version", [
    ("other", "2.1.0"), ("syn", "3.0.0"), ("syn", "2.1.0-rc.1"),
])
def test_only_selected_releases_authorize_upgrades(other_id: str, version: str) -> None:
    track = VersionTrack("syn", "crates_index", {"cratesio": "syn"}, series="2")
    policy = PackagePolicy("widget", "syn")
    spec = _make_spec(version="2.0.0")
    evidence = TrackProbeEvidence(other_id, track.source, track.fingerprint, version)
    fact = evaluate_package_version("widget", policy, track, spec, evidence, spec_usable=True)
    assert (fact.fact_state, fact.latest_version) == ("unknown", None)
    if other_id == "syn":
        old = replace(fact, fact_state="outdated", latest_version=version)
        assert not old.release_candidate(
            policy, track, spec_commit=spec.spec_commit, packaged_version=spec.version
        )


def test_contradictory_source_targets_are_not_an_absent_source() -> None:
    sources = tuple(
        SpecFileRef(0, f"https://static.crates.io/crates/Widget/{v}/download")
        for v in ("1.0.0", "1.0.1")
    )
    track = VersionTrack("widget", "crates_index", {"cratesio": "Widget"})
    ev = TrackProbeEvidence("widget", track.source, track.fingerprint, "1.1.0")

    def compare(refs: tuple[SpecFileRef, ...]) -> UpstreamVersionFact:
        return evaluate_package_version(
            "widget", PackagePolicy("widget", "widget"), track,
            _make_spec(sources=refs), ev, spec_usable=True,
        )

    assert compare(sources).fact_state == "unknown"
    assert compare(sources[:1]).fact_state == "outdated"


def test_ecosystem_release_comparison_and_source0_identity_conflict() -> None:
    crates_track = VersionTrack("serde", "crates_index", MappingProxyType({"cratesio": "serde"}))
    policy = PackagePolicy("rust-serde", comparison_track="serde")

    # Pre-release 1.0.210-rc.1 packaged as 1.0.210~rc.1 against formal 1.0.210 is outdated.
    rc_spec = _make_spec(
        name="rust-serde",
        version="1.0.210~rc.1",
        sources=(SpecFileRef(0, "https://static.crates.io/crates/serde/1.0.210-rc.1/download"),),
    )
    ev = TrackProbeEvidence("serde", "crates_index", crates_track.fingerprint, "1.0.210")
    rc_fact = evaluate_package_version(
        "rust-serde", policy, crates_track, rc_spec, ev, spec_usable=True
    )
    assert rc_fact.fact_state == "outdated"

    # Conflicting Source0 crate (tokio vs configured serde) refuses comparison as 'unknown'.
    wrong_spec = _make_spec(
        name="rust-serde",
        version="1.0.210",
        sources=(SpecFileRef(0, "https://static.crates.io/crates/tokio/1.0.210/download"),),
    )
    conflict = evaluate_package_version(
        "rust-serde", policy, crates_track, wrong_spec, ev, spec_usable=True
    )
    assert conflict.fact_state == "unknown"
    assert conflict.reason == "Source0 release identity differs from configured upstream track"


@pytest.mark.parametrize("archive_name", ["serde", "tokio"])
def test_contradictory_source0_must_not_fall_back_to_rpm(archive_name: str) -> None:
    track = VersionTrack("serde", "crates_index", {"cratesio": "serde"})
    source = f"https://static.crates.io/crates/{archive_name}/1.0.1/download"
    spec = _make_spec(version="1.0.0", sources=(SpecFileRef(0, source),))
    fact = evaluate_package_version(
        "widget",
        PackagePolicy("widget", comparison_track="serde"),
        track,
        spec,
        TrackProbeEvidence("serde", track.source, track.fingerprint, "1.1.0"),
        spec_usable=True,
    )
    assert fact.fact_state == "unknown"
    assert fact.source_release is None
    assert fact.latest_version == "1.1.0"


def test_watch_only_tracking_invalidates_on_same_name_source_change(
    fixture_catalog: ResolvedCatalog,
) -> None:
    policy = fixture_catalog.policy_for("avahi", "creek")
    (watch,) = fixture_catalog.active_watches(policy)
    fact = evaluate_package_version(
        "avahi", policy, None, None, None, spec_usable=False,
        watches=(WatchedTrackFact(watch.track_id, watch.source, watch.fingerprint, "0.8"),),
    )
    assert fact.fact_state == "not_applicable"
    assert fact.matches_tracking(policy, None, (watch,))
    changed = VersionTrack(watch.track_id, "pypi", {"pypi": "other"})
    assert not fact.matches_tracking(policy, None, (changed,))


def test_candidate_binds_the_project_and_spec_but_not_the_display_label() -> None:
    track = VersionTrack("widget", "pypi", {"pypi": "widget"})
    policy = PackagePolicy("widget", comparison_track="widget")
    fact = evaluate_package_version(
        "widget", policy, track, _make_spec(),
        TrackProbeEvidence("widget", "pypi", track.fingerprint, "2.0"), spec_usable=True,
    )

    def candidate(record: UpstreamVersionFact) -> tuple[str, str] | None:
        return record.release_candidate(
            policy, track, spec_commit=_PACKAGING_SPEC_COMMIT, packaged_version="1.0.0"
        )

    assert candidate(replace(fact, track_label="mainline")) == ("PyPI:widget", "2.0")
    assert candidate(replace(fact, upstream_id="PyPI:other")) is None
    assert candidate(replace(fact, spec_commit="a" * 40)) is None
    assert candidate(replace(fact, comparison_track_fingerprint="old")) is None


def test_search_id_is_not_a_transport_credential() -> None:
    def search_id(url: str) -> str | None:
        return track_upstream_id(VersionTrack("pkg", "git", {"git": url}))

    repo = "https://host.test/owner/repo.git"
    assert search_id(repo) == repo
    assert search_id("https://user:secret@host.test/owner/repo.git") is None
    assert search_id(repo + "?token=example") is None


def test_decode_rejects_type_coercion_without_exposing_payload() -> None:
    raw = '{"source":"gh","track_id":"x","track_fingerprint":"sample","version":12}'
    with pytest.raises(ValueError) as caught:
        decode_track_probe_evidence(raw)
    assert "sample" not in str(caught.value)
    assert caught.value.__context__ is None


def test_shared_cargo_index_checks_each_winner_without_falling_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "nvchecker.api", SimpleNamespace(GetVersionError=RuntimeError))
    releases = ("2.0.0", "2.1.0+a", "2.1.0+b", "1.0.0", "1.1.0+--abc")
    cache = Mock(get=AsyncMock(return_value=("syn", releases)))
    tracks = {
        n: VersionTrack(n, "crates_index", {"cratesio": "syn"}, series=n) for n in ("1", "2")
    }
    config = tomllib.loads(render_nvchecker_toml(tracks, {}))
    with pytest.raises(RuntimeError, match="ambiguous"):
        asyncio.run(crates_index.get_version("2", config["2"], cache=cache))
    assert asyncio.run(crates_index.get_version("1", config["1"], cache=cache)) == ["1.1.0"]


def test_custom_nvchecker_source_plugins_contracts(monkeypatch: pytest.MonkeyPatch) -> None:
    records = [
        {"name": "widget", "vers": "2.1.0", "yanked": False},
        {"name": "widget", "vers": "2.2.0", "yanked": True},
    ]
    body = "\n".join(json.dumps(r) for r in records).encode("utf-8")
    get_mock = AsyncMock(return_value=SimpleNamespace(body=body))
    api = SimpleNamespace(GetVersionError=RuntimeError, session=SimpleNamespace(get=get_mock))
    monkeypatch.setitem(sys.modules, "nvchecker.api", api)

    store: dict[str, Any] = {}

    class SimpleCache:
        async def get_json(self, url: str) -> Any:
            return store[url]

        async def get(self, key: str, fn: Any) -> Any:
            if key not in store:
                store[key] = await fn(key)
            return store[key]

    cache = SimpleCache()

    async def exercise() -> None:
        a = await crates_index.get_version(
            "t1", {"source": "crates_index", "cratesio": "widget"}, cache=cache
        )
        b = await crates_index.get_version(
            "t2",
            {"source": "crates_index", "url": "https://index.crates.io/wi/dg/widget"},
            cache=cache,
        )
        assert a == ["2.1.0"] and b == ["2.1.0"] and a is not b
        with pytest.raises(RuntimeError, match="project mismatch"):
            await crates_index.get_version(
                "t3", {"source": "crates_index", "cratesio": "Widget"}, cache=cache
            )
        assert get_mock.await_count == 1

        anitya_url = "https://release-monitoring.org/api/v2/versions/?project_id=5401"
        store[anitya_url] = {"stable_versions": ["2.40", "3100"], "latest_version": "999-rc1"}
        assert await anitya_stable.get_version(
            "glibc", {"source": "anitya_stable", "anitya_id": 5401}, cache=cache
        ) == ["2.40"]

        go_url = "https://proxy.golang.org/github.com/!team/!widget/v2/@latest"
        store[go_url] = {"Version": "v2.1.0"}
        assert await go_proxy.get_version(
            "go-w", {"source": "go_proxy", "url": go_url}, cache=cache
        ) == ["v2.1.0"]
        store[go_url] = {"Version": "v0.0.0-20260101000000-abcdef123456"}
        assert (
            await go_proxy.get_version("go-w", {"source": "go_proxy", "url": go_url}, cache=cache)
            == []
        )

        for plugin, bad_rule in (
            (crates_index, {"source": "crates_index", "cratesio": "w", "url": "https://x"}),
            (crates_index, {"source": "crates_index", "cratesio": "../secret"}),
            (anitya_stable, {"source": "anitya_stable", "anitya_id": True}),
            (anitya_stable, {"source": "anitya_stable", "anitya_id": 0}),
            (go_proxy, {"source": "go_proxy"}),
        ):
            snap = deepcopy(bad_rule)
            with pytest.raises(RuntimeError):
                await plugin.get_version("bad", bad_rule, cache=cache)
            assert bad_rule == snap

    asyncio.run(exercise())
    assert track_registry_identity(
        "go_proxy", {"url": "https://proxy.golang.com.cn/github.com/!team/!widget/v2/@latest"}
    ) == ("Go", "github.com/Team/Widget/v2")


@pytest.mark.parametrize(
    ("host", "path", "tag"),
    [
        ("github.com", "archive/refs/tags/v1.0.0.tar.gz", "v1.0.0"),
        ("github.com", "archive/1.0.0/a.tar.gz", "1.0.0"),
        ("github.com", "releases/download/cpp-1.0.0/a.tar.xz", "cpp-1.0.0"),
        ("gitlab.com", "-/archive/a-1.0.0/a-1.0.0.tar.bz2", "a-1.0.0"),
    ],
)
def test_source_tag_preserves_upstream_spelling(host: str, path: str, tag: str) -> None:
    url = f"https://{host}/Org/a/{path}#/local.tar.gz"
    spec = _make_spec(sources=(SpecFileRef(0, url),))
    assert source_tag(spec) == (f"https://{host}/Org/a", tag)


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/o/a/archive/v11.0.0.tar.gz",
        "https://github.com/o/a/archive/main.tar.gz",
        "https://github.com/o/a/archive/v1.0.0.tar.gz?token=hidden",
        "https://hidden@github.com/o/a/archive/1.0.0.zip",
        "https://github.com/o/../archive/1.0.0.zip",
        "https://internal.example/o/a/-/archive/1.0.0/x.tar.gz",
    ],
)
def test_source_tag_is_not_a_guess(url: str) -> None:
    assert source_tag(_make_spec(sources=(SpecFileRef(0, url),))) is None


def test_security_source_is_independent_of_comparison_and_rejects_conflicting_targets() -> None:
    tag = SpecFileRef(0, "https://github.com/o/lib/archive/v1.0.0.tar.gz")
    sha = SpecFileRef(0, f"https://github.com/o/lib/archive/{_CURRENT_SHA}.tar.gz")
    assert not source_tag(_make_spec(sources=(tag, sha)))
    assert not source_tag(_make_spec(sources=(SpecFileRef(1, tag.location),)))
    spec = _make_spec(version="0+git20261201.123456a", sources=(sha,))
    snapshot = source_snapshot(spec)
    assert snapshot and snapshot[1] == _CURRENT_SHA != spec.spec_commit
    assert not source_snapshot(_make_spec(version="0+git20261201.123456b", sources=(sha,)))
