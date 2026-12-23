# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Offline operational checks. A difference is evidence to inspect, not a verdict."""

import hashlib
import json
import zipfile
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx2
import pytest

from lookout.config import ResolvedCatalog
from scripts import p1_preflight as pre
from scripts import shadow_reconcile as rec
from tests.domains.rpm_spec.conftest import init_origin_repo, run_git


@pytest.mark.parametrize("suffix", ["", "-shm", "-wal", "-journal"])
def test_fresh_location_rejects_even_empty_files(tmp_path: Path, suffix: str) -> None:
    db = tmp_path / "lookout.sqlite3"
    assert pre.probe_host_and_paths(db, tmp_path, expect_empty_db=True).status == "ok"
    assert not list(tmp_path.iterdir())
    db.with_name(db.name + suffix).touch()
    assert pre.probe_host_and_paths(db, tmp_path, expect_empty_db=True).status == "fail"


def test_existing_database_must_pass_schema_check(tmp_path: Path) -> None:
    path = tmp_path / "unknown.sqlite3"
    path.write_bytes(b"not a Lookout database")
    assert pre.probe_host_and_paths(path, tmp_path, expect_empty_db=False).status == "fail"
    assert path.read_bytes() == b"not a Lookout database"


def test_preflight_git_requires_exact_branch(
    tmp_path: Path, fixture_catalog: ResolvedCatalog
) -> None:
    origin = tmp_path / "origin"
    init_origin_repo(origin, "release/main")
    run_git(origin, "commit", "--allow-empty", "-m", "init")
    stream = replace(fixture_catalog.streams["creek"], git_repo_url=str(origin))
    assert pre.probe_git_remote(stream).status == "fail"  # main != release/main
    assert pre.probe_git_remote(replace(stream, git_branch="release/main")).status == "ok"
    error = pre.probe_git_remote(replace(stream, git_repo_url=str(origin / "private")))
    assert error.status == "fail" and "private" not in error.detail


def test_preflight_obs_requires_all_target_coordinates(
    monkeypatch: pytest.MonkeyPatch, fixture_catalog: ResolvedCatalog
) -> None:
    stream = fixture_catalog.streams["creek"]
    targets = [
        f'<repository name="{t.repository}"><arch>{t.architecture}</arch></repository>'
        for t in stream.targets.values()
    ]

    def payload(_client: object, _path: str) -> bytes:
        return f'<project name="{stream.obs_project}">{"".join(targets)}</project>'.encode()

    monkeypatch.setattr(pre.ObsClient, "get_bytes", payload)
    assert pre.probe_obs_api(stream).status == "ok"
    targets.pop()
    assert pre.probe_obs_api(stream).status == "fail"


def test_preflight_counts_http_status_not_object_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        _, name, version, _ = request.url.path.rsplit("/", 3)
        if name == "requests" and request.headers.get("if-none-match"):
            return httpx2.Response(304)
        headers = {} if name == "pytest" else {"ETag": '"v1"'}
        raw = json.dumps({"info": {"name": name, "version": version, "requires_dist": []}})
        return httpx2.Response(200, headers=headers, stream=httpx2.ByteStream(raw.encode()))

    def mock_client() -> httpx2.Client:
        return httpx2.Client(transport=httpx2.MockTransport(respond))

    monkeypatch.setattr(pre, "open_pypi_client", mock_client)
    outcome = pre.probe_pypi_pool()
    assert outcome.status == "ok" and "etags=2 http_200=4 revalidated_304=1" in outcome.detail


def test_failed_local_check_does_not_contact_network(
    tmp_path: Path,
    fixture_catalog_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    overlay = tmp_path / "runtime.toml"
    overlay.write_text(
        f'[runtime]\ndb_path="{tmp_path}/db"\ndata_dir="{tmp_path}"\n', encoding="utf-8"
    )
    (tmp_path / "db-wal").touch()

    def fail_network(stream: object) -> None:
        pytest.fail("unexpected network")

    def sandbox(stream: object) -> pre.ProbeOutcome:
        return pre.ProbeOutcome("rpm_sandbox", "ok", 1, "")

    monkeypatch.setattr(pre, "probe_git_remote", fail_network)
    monkeypatch.setattr(pre, "probe_rpm_sandbox", sandbox)
    assert (
        pre.main(
            [
                "--catalog-dir",
                str(fixture_catalog_dir),
                "--overlay",
                str(overlay),
                "--expect-empty-db",
                "--json",
            ]
        )
        == 1
    )
    report = json.loads(capsys.readouterr().out)
    catalog = pre.CatalogManager(fixture_catalog_dir, overlay_path=overlay).current
    assert report["scope"] == "local"
    assert report["catalog_digest"] == catalog.catalog_digest
    assert report["stream_fingerprint"] == catalog.streams["creek"].fingerprint
    assert not (tmp_path / "db").exists()


def test_reconcile_requires_same_published_complete_inventory(
    fixture_catalog: ResolvedCatalog,
) -> None:
    stream = fixture_catalog.streams["creek"]
    targets = [
        dict(target_id=k, repository=v.repository, architecture=v.architecture)
        for k, v in stream.targets.items()
    ]
    item: rec.Row = dict(
        name="a",
        stream_id="creek",
        is_stale=False,
        has_check_error=False,
        packaged_version="1",
        spec_commit="abc",
        target_builds={},
        upstream_version="2",
        version_state="outdated",
    )
    status: rec.Row = dict(
        stream_id="creek",
        total=2,
        domains=[],
        now=1,
        revision=10,
        catalog_digest="digest",
        inventory_published=True,
        git_head_commit="a" * 40,
        stream_fingerprint=stream.fingerprint,
    )
    listing = dict(
        status,
        targets=targets,
        q="",
        select=[],
        sort="name",
        sampled_at=2,
        items=[item, dict(item, name="b")],
        monitoring={"a": {"github": _signal("active")}},
    )
    coords = {k: (v.repository, v.architecture) for k, v in stream.targets.items()}
    old = rec.Snapshot({"total": 1}, coords, {"a": {"monitors": {}}})
    calls: list[str] = []
    answers = iter([status, dict(listing, revision=11), status, listing])

    def fetch(url: str) -> rec.Row:
        calls.append(url)
        return next(answers)

    report = rec.compare_live(old, "http://localhost", stream, fetch)
    assert report["ng_sampled_at"] == 2 and report["only_in_ng"] == ["b"]
    assert len(calls) == 4 and calls[0] == calls[2] and "/worklist?" in calls[1]
    assert "monitoring=true" in calls[1]
    assert report["monitoring"]["review"][0]["package"] == "a"
    for invalid in (dict(status, inventory_published=False), dict(status, stream_fingerprint="x")):
        answers = iter([invalid])
        with pytest.raises(ValueError):
            rec.load_ng_snapshot("http://localhost", stream, fetch)
    for invalid in (
        dict(listing, monitoring={"other": {}}),
        dict(listing, items=[item, item]),
        dict(listing, items=[item]),
        dict(listing, targets=[]),
        dict(listing, select=["check=error"]),
        dict(listing, catalog_digest="other"),
        dict(listing, git_head_commit="f" * 40),
    ):
        answers = iter([status, invalid])
        with pytest.raises(ValueError):
            rec.load_ng_snapshot("http://localhost", stream, fetch)
    answers = iter([dict(status, revision=9), listing] * 3)
    with pytest.raises(rec.SnapshotDriftError):
        rec.compare_live(old, "http://localhost", stream, fetch)


def test_reject_wrong_legacy_branch_and_duplicate_packages(
    fixture_catalog: ResolvedCatalog, tmp_path: Path,
) -> None:
    stream = fixture_catalog.streams["creek"]
    source = dict(url=stream.git_repo_url, branch=stream.git_branch, revision="h")
    export: rec.Row = dict(
        schema=2,
        collection=dict(packages=1, generation=1, source_repository=source, last_attempt=None),
        targets=[dict(id="a", repository="repo", architecture="riscv64")],
        packages=[{"name": "x"}],
    )

    def fetch(url: str) -> rec.Row:
        assert url.endswith("/api/v2/export")
        return export

    assert rec.load_legacy_export("http://localhost", fetch, stream).packages.keys() == {"x"}
    path = tmp_path / "legacy.json"
    raw = json.dumps(export, indent=2).encode() + b"\n"
    path.write_bytes(raw)
    frozen = rec.load_legacy_export(path, fetch, stream)
    assert frozen.meta["export_sha256"] == hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError, match="branch"):
        rec.load_legacy_export("http://localhost", fetch, replace(stream, git_branch="other"))
    export["packages"] *= 2
    with pytest.raises(ValueError, match="duplicate"):
        rec.load_legacy_export("http://localhost", fetch, stream)


@pytest.fixture
def evidence() -> tuple[rec.Snapshot, rec.Snapshot, rec.Row]:
    def monitor(**data: Any) -> rec.Row:
        return dict(check=dict(status="ok", stale=False), data=data)

    coord = {"rva23": ("riscv64", "riscv64"), "rva20": ("rva20", "riscv64")}
    build = [
        dict(
            target=k,
            repository=r,
            architecture=a,
            raw_status="failed",
            stale=k == "rva20",
            matches_source=True,
        )
        for k, (r, a) in coord.items()
    ]
    requirement = monitor(
        current_version="1",
        target_version="2",
        findings=[],
        requirements=[
            dict(
                kind="runtime",
                relationship="requires",
                satisfaction="satisfied",
                target_satisfaction="unsatisfied",
            )
        ],
    )
    version = monitor(
        relation="outdated",
        latest="2",
        source_release=dict(ecosystem="PyPI", name="demo", version="1"),
    )
    monitors = dict(
        source=monitor(version="1", head="a"),
        build=monitor(targets=build),
        version=version,
        requires=requirement,
    )
    legacy = rec.Snapshot({"total": 1}, coord, {"demo": {"monitors": monitors}})
    item: rec.Row = dict(
        name="demo",
        packaged_version="1",
        spec_commit="a",
        is_stale=False,
        has_check_error=False,
        target_builds=dict.fromkeys(coord, "succeeded"),
        upstream_version="2",
        version_state="outdated",
        upstream_requirements_state="blocked",
        requires_state="ok",
    )
    ng = rec.Snapshot(
        dict(total=1, stream_id="creek", revision=3, now=0, domains=[]), coord, {"demo": item}
    )
    detail: rec.Row = dict(
        inventory_published=True,
        item=item,
        stream_id="creek",
        revision=3,
        upstream_requirements_historical=False,
        observations=[dict(domain="upstream_requirements", check_state="ok", is_stale=False)],
        upstream_requirements=dict(
            ecosystem="PyPI",
            upstream_name="demo",
            spec_commit="a",
            current=dict(version="1", status="ok"),
            upgrade=dict(version="2", status="ok"),
            fact_state="blocked",
        ),
    )

    return legacy, ng, detail


type Evidence = tuple[rec.Snapshot, rec.Snapshot, rec.Row]


def _dimensions(evidence: Evidence) -> rec.Row:
    legacy, ng, detail = evidence
    return rec.reconcile_snapshots(legacy, ng, lambda _: detail)["dimensions"]


def test_obs_discrepancy_does_not_assign_blame_or_drop_other_targets(evidence: Evidence) -> None:
    legacy, ng, detail = evidence
    dims = _dimensions(evidence)
    assert dims["obs_target"]["different"] == 1 and dims["obs_target"]["not_comparable"] == 1
    assert dims["obs_target"]["differences"][0]["target"] == "rva23"
    ng.packages["demo"]["has_check_error"] = True
    legacy.packages["demo"]["monitors"]["build"]["data"]["targets"][1]["stale"] = False
    detail["observations"].append(dict(domain="obs_build", check_state="degraded", is_stale=False))
    detail["obs_build"] = {
        "targets": {"rva23": {"status_error": "missing"}, "rva20": {"status_error": None}}
    }
    assert _dimensions(evidence)["obs_target"]["differences"][0]["target"] == "rva20"


def test_compare_current_declarations_not_local_requires_or_list_placeholders(
    evidence: Evidence,
) -> None:
    legacy, _, detail = evidence
    assert _dimensions(evidence)["upgrade_requirements"]["agreement_pct"] == 100
    detail["upstream_requirements_historical"] = True
    assert _dimensions(evidence)["upgrade_requirements"]["agreement_pct"] is None
    detail["upstream_requirements_historical"] = False
    data = legacy.packages["demo"]["monitors"]["requires"]["data"]
    data.pop("findings")
    data["requirements"] = []
    assert _dimensions(evidence)["upgrade_requirements"]["compared"] == 0


def test_candidate_change_or_failed_check_is_not_an_agreement(evidence: Evidence) -> None:
    legacy, ng, detail = evidence
    detail["revision"] = 4
    with pytest.raises(rec.SnapshotDriftError):
        _dimensions(evidence)
    detail["revision"] = 3
    ng.packages["demo"]["upstream_version"] = "3"
    dims = _dimensions(evidence)
    assert dims["upstream_release"]["different"] == 1 and dims["upstream_version"]["compared"] == 0
    assert dims["upgrade_requirements"]["compared"] == 0
    ng.packages["demo"]["upstream_version"] = "2"
    legacy.packages["demo"]["monitors"]["version"]["check"]["status"] = "error"
    assert _dimensions(evidence)["upstream_version"]["compared"] == 0


def test_mixed_legacy_generations_never_form_a_snapshot(
    tmp_path: Path, fixture_catalog: ResolvedCatalog
) -> None:
    path = tmp_path / "snapshot.zip"
    with zipfile.ZipFile(path, "w") as z:
        for n in (1, 2):
            page = dict(
                page=n,
                pages=2,
                total=2,
                per_page=1,
                targets=[],
                pagination_version="stable",
                collection={"generation": n},
                items=[{"name": str(n)}],
            )
            z.writestr(f"{n:03d}.json", json.dumps(page))
    with pytest.raises(rec.SnapshotDriftError, match="generation"):
        rec.load_legacy_export(path, lambda url: pytest.fail(url), fixture_catalog.streams["creek"])


def test_inventory_head_unlocks_version_not_evaluation_or_upgrade(evidence: Evidence) -> None:
    legacy, ng, _ = evidence
    legacy.meta["head"] = "a" * 40
    legacy.packages["demo"]["monitors"]["source"]["data"]["head"] = "b" * 40
    row = ng.packages["demo"]
    row["spec_commit"] = "c" * 40
    ng.meta["git_head_commit"] = legacy.meta["head"]
    assert _dimensions(evidence)["upstream_release"]["compared"] == 0  # no stream binding
    ng.meta["stream_fingerprint"] = "verified"
    assert _dimensions(evidence)["upstream_release"]["compared"] == 0  # sync alone
    ng.meta["inventory_published"] = True
    dims = _dimensions(evidence)
    assert dims["spec_commit"]["different"] == 1
    assert dims["upstream_version"]["matched"] == 1
    assert dims["upgrade_requirements"]["compared"] == 0
    for other in (None, "d" * 40):
        ng.meta["git_head_commit"] = other
        assert _dimensions(evidence)["upstream_release"]["compared"] == 0
    ng.meta["git_head_commit"] = legacy.meta["head"]
    row["spec_commit"] = None
    assert _dimensions(evidence)["upstream_release"]["compared"] == 0
    row["spec_commit"] = "c" * 40
    row["packaged_version"] = "1.1"
    assert _dimensions(evidence)["upstream_release"]["compared"] == 0


def test_git_relation_requires_the_same_branch_and_tip(evidence: Evidence) -> None:
    legacy, ng, detail = evidence
    monitors = legacy.packages["demo"]["monitors"]
    monitors.pop("requires")  # Only the Git track should trigger the detail request.
    identity = dict(repository="https://example.org/demo", branch="main")
    monitors["version"]["data"].update(
        relation="changed",
        latest="b" * 40,
        revision=dict(identity, current="a" * 40, latest="b" * 40),
    )
    ng.packages["demo"].update(upstream_version=None, version_state="changed")
    rev = dict(identity, current_commit="a" * 40, latest_commit="c" * 40)
    detail["upstream_version"] = dict(
        revision=rev, packaged_version="1", spec_commit="a", fact_state="changed"
    )
    dims = _dimensions(evidence)
    assert dims["upstream_release"]["compared"] == 0
    assert dims["git_commit"]["different"] == 1 and dims["git_relation"]["compared"] == 0
    rev["latest_commit"] = "b" * 40
    assert _dimensions(evidence)["git_relation"]["matched"] == 1
    rev["branch"] = "other"
    assert _dimensions(evidence)["git_commit"]["compared"] == 0
    detail["revision"] = 99
    with pytest.raises(rec.SnapshotDriftError):
        _dimensions(evidence)


def _legacy_check(*labels: str) -> rec.Row:
    return {
        "check": {"status": "ok", "stale": False},
        "data": {"labels": [{"label": label, "stale": False} for label in labels]},
    }


def _signal(state: str, **overrides: Any) -> rec.Row:
    return {
        "state": state,
        "packaged_version": "1",
        "ecosystem": "PyPI",
        "project": "demo",
        "version": "1",
        "check_state": "ok",
        "disabled": False,
        "is_stale": False,
        "historical": False,
        "summary": "evidence",
        **overrides,
    }


_PR = ["https://github.com/demo/repo/pull/1", "PR #1 · changed path"]
_ISSUE = ["https://github.com/demo/repo/issues/2", "Issue #2 · title"]


@pytest.mark.parametrize(
    ("labels", "fact", "expected"),
    [
        (["PR"], _signal("active", details=_ISSUE), "different_github_kinds"),
        (["Issue"], _signal("active", details=_PR + _ISSUE), "different_github_kinds"),
        (["PR", "Issue"], _signal("active", details=_PR), "different_github_kinds"),
        (["PR", "Issue"], _signal("active", details=_ISSUE + _PR + _PR), "both_signal"),
        ([], _signal("active", details=_ISSUE), "ng_only_signal"),
        (["PR"], _signal("active"), "missing_github_links"),
        (["PR"], _signal("active", details=_PR + [_ISSUE[0]]), "missing_github_links"),
        (["PR"], _signal("active", details=["invalid", "PR #1"]), "missing_github_links"),
        (["PR"], _signal("active", details=_PR, is_stale=True), "ng_unavailable"),
    ],
)
def test_github_compares_current_link_kinds(
    evidence: Evidence, labels: list[str], fact: rec.Row, expected: str
) -> None:
    old, ng, _ = evidence
    old.packages["demo"]["monitors"]["github"] = _legacy_check(*labels)
    ng.monitoring["demo"] = {"github": fact}
    report = rec.monitor_report(old, ng)
    assert report["review"][0]["signals"]["github"]["outcome"] == expected
    stats = report["domains"]["github"]
    assert stats["both_signal"] == int(expected == "both_signal")
    assert stats["both_clear"] == stats["legacy_only_signal"] == 0
    assert stats["ng_only_signal"] == int(expected == "ng_only_signal")
    assert stats["exclusions"] == ({} if expected.endswith("_signal") else {expected: 1})


def test_monitor_comparison_is_bidirectional_and_ranks_kev_first(evidence: Evidence) -> None:
    old, ng, _ = evidence
    old.packages["demo"]["monitors"].update(
        security=_legacy_check("Advisory", "KEV"),
        yanked=_legacy_check("Yanked"),
        github=_legacy_check("PR"),
        eol=_legacy_check(),
        license=_legacy_check(),
    )
    old.packages["demo"]["monitors"]["security"]["data"]["findings"] = [
        {
            "title": "CVE-2026-1234",
            "tags": ["KEV"],
            "facts": [{"key": "Query commit", "code": "query", "value": "c" * 40}],
        }
    ]
    ng.monitoring["demo"] = {
        "security": _signal(
            "advisory", query=["commit", "", "c" * 40], advisory_ids=["CVE-2026-1234"]
        ),
        "yanked": _signal("available"),
        "eol": _signal("eol"),
        "license": _signal("same", candidate="2"),
    }
    ng.packages["abc"] = {"name": "abc"}
    ng.monitoring["abc"] = {"github": _signal("active")}
    report = rec.monitor_report(old, ng)
    demo, abc = report["review"]
    assert demo["package"] == "demo" and abc["package"] == "abc"
    assert abc["signals"]["github"]["outcome"] == "legacy_unavailable"
    assert demo["signals"]["github"]["outcome"] == "ng_missing"
    assert demo["signals"]["security"]["ng"]["advisory_ids"] == ["CVE-2026-1234"]
    domains = report["domains"]
    assert domains["security"]["both_signal"] == 1
    assert domains["yanked"]["legacy_only_signal"] == 1
    assert domains["eol"]["ng_only_signal"] == 1
    assert domains["license"]["both_clear"] == 1
    assert domains["license"]["legacy_negative_sample"] == ["demo"]
    assert demo["signals"]["security"]["legacy_kev_ids"] == ["CVE-2026-1234"]
    assert demo["signals"]["security"]["legacy_ids_not_seen"] == []
    assert demo["signals"]["security"]["legacy_kev_not_confirmed"] is None
    ng.monitoring["demo"]["security"].update(advisory_ids=["OTHER"], kev_ids=[])
    diff = rec.monitor_report(old, ng)["review"][0]["signals"]["security"]
    assert diff["legacy_ids_not_seen"] == diff["legacy_kev_not_confirmed"] == ["CVE-2026-1234"]
    ng.monitoring["demo"]["security"]["query"][2] = "d" * 40
    ng.monitoring["demo"]["license"]["candidate"] = "3"
    ng.monitoring["demo"]["yanked"]["project"] = "other"
    check = rec.monitor_report(old, ng)["domains"]
    assert check["security"]["exclusions"]["different_or_missing_query"] == 1
    assert check["license"]["exclusions"]["different_or_missing_candidate"] == 1
    assert check["yanked"]["exclusions"]["different_or_missing_release"] == 1


@pytest.mark.parametrize(
    "fact",
    [
        _signal("partial"),
        _signal("unknown"),
        _signal("no_match", historical=True),
        _signal("no_match", disabled=True),
        _signal("no_match", is_stale=True),
        _signal("advisory", check_state="error"),
        _signal("no_match", packaged_version="2"),
        _signal("no_match"),
    ],
)
def test_unsafe_signal_is_not_a_negative(evidence: Evidence, fact: rec.Row) -> None:
    old, ng, _ = evidence
    old.packages["demo"]["monitors"]["security"] = _legacy_check("Advisory")
    ng.monitoring["demo"] = {"security": fact}
    report = rec.monitor_report(old, ng)
    assert report["domains"]["security"]["not_comparable"] == 1
    assert report["domains"]["security"]["legacy_only_signal"] == 0
    assert report["review"][0]["package"] == "demo"


def test_stale_label_is_not_a_negative_control(evidence: Evidence) -> None:
    old, ng, _ = evidence
    monitor = _legacy_check("Yanked")
    monitor["data"]["labels"][0]["stale"] = True
    old.packages["demo"]["monitors"]["yanked"] = monitor
    ng.monitoring["demo"] = {"yanked": _signal("available")}
    report = rec.monitor_report(old, ng)
    assert report["review"] == []
    assert report["domains"]["yanked"]["exclusions"] == {"legacy_stale": 1}
    assert report["domains"]["yanked"]["legacy_negative_sample"] == []


def _assert_unverified_withdrawal(old: rec.Snapshot, ng: rec.Snapshot) -> None:
    report = rec.monitor_report(old, ng)["domains"]["yanked"]
    assert report["exclusions"] == {"different_or_missing_release": 1}


def test_untracked_withdrawal_uses_verified_source_not_upgrade(evidence: Evidence) -> None:
    old, ng, _ = evidence
    monitors = old.packages["demo"]["monitors"]
    monitors.update(yanked=_legacy_check("Yanked"), license=_legacy_check("License"))
    monitors["source"]["data"]["version"] = "1.0.0"
    release: rec.Row = dict(
        ecosystem="crates.io",
        name="lib",
        version="1.0.0+vendor",
        url="https://static.crates.io/crates/lib/1.0.0+vendor/download",
    )
    version = monitors["version"]
    version["check"]["status"] = "not_configured"
    version["data"].update(source_release=release, current="1.0.0")
    fact = _signal(
        "yanked",
        ecosystem="crates.io",
        project="lib",
        version="1.0.0+vendor",
        packaged_version="1.0.0",
    )
    ng.monitoring["demo"] = {"yanked": fact, "license": dict(fact, state="same", candidate="2")}
    signals = rec.monitor_report(old, ng)["review"][0]["signals"]
    assert signals["yanked"]["outcome"] == "both_signal"
    assert signals["yanked"]["legacy_release"] == release
    assert signals["license"]["outcome"] == "different_or_missing_release"

    for row, key, value in (
        (version["check"], "stale", True),
        (version["check"], "status", "error"),
        (version["data"], "stale", True),
        (version["data"], "current", "2.0.0"),
        (release, "url", None),
        (release, "url", "https://static.crates.io/crates/other/1.0.0+vendor/download"),
        (fact, "version", "1.0.0"),
    ):
        original = row.get(key)
        row[key] = value
        _assert_unverified_withdrawal(old, ng)
        row[key] = original


def test_go_withdrawal_binds_current_not_publisher_of_retraction(evidence: Evidence) -> None:
    old, ng, _ = evidence
    monitors = old.packages["demo"]["monitors"]
    monitors["source"]["data"]["version"] = "1.0.0"
    module = "github.com/Org/lib"
    path = "github.com/!org/lib"
    url = f"https://proxy.golang.org/{path}/@v/v1.0.1.mod"
    track: rec.Row = dict(source="go_proxy", url=f"https://proxy.golang.com.cn/{path}/@latest")
    monitors["version"]["data"].update(
        current="1.0.0", source_release=None, upstream={"source": track}
    )
    assertion: rec.Row = dict(
        code="release_yanked", source="Go module proxy", status="observed", value=True, url=url
    )
    finding: rec.Row = dict(
        title=f"{module} 1.0.0", scope="current", stale=False, facts=[assertion], evidence_url=url
    )
    monitors["yanked"] = _legacy_check("Yanked")
    monitors["yanked"]["data"]["findings"] = [finding]
    fact = _signal(
        "available", ecosystem="Go", project=module, version="1.0.0", packaged_version="1.0.0"
    )
    ng.monitoring["demo"] = {"yanked": fact}
    report = rec.monitor_report(old, ng)["review"][0]["signals"]["yanked"]
    assert report["outcome"] == "legacy_only_signal"
    assert report["legacy_release"]["version"] == "1.0.0"
    assert report["legacy_release"]["url"] == url

    for row, key, value in (
        (track, "url", "https://proxy.golang.org/github.com/org/lib/@latest"),
        (finding, "scope", "upgrade"),
        (finding, "title", f"{module} 1.0.1"),
        (finding, "stale", True),
        (assertion, "status", "error"),
        (assertion, "value", False),
        (assertion, "url", "https://example.org"),
        (fact, "project", module.lower()),
        (fact, "version", "1.0.1"),
    ):
        original = row[key]
        row[key] = value
        _assert_unverified_withdrawal(old, ng)
        row[key] = original
    finding["evidence_url"] = assertion["url"] = url.replace("/lib/", "/other/")
    _assert_unverified_withdrawal(old, ng)
    monitors["yanked"] = _legacy_check()
    _assert_unverified_withdrawal(old, ng)


@pytest.mark.parametrize("missing", ["dist", "__python"])
def test_preflight_requires_explicit_stream_profile(
    shipped_catalog: ResolvedCatalog, missing: str,
) -> None:
    creek = shipped_catalog.streams["creek"]
    profile = {k: v for k, v in creek.spec_macros.items() if k != missing}
    outcome = pre.probe_rpm_sandbox(replace(creek, spec_macros=profile))
    assert outcome.status == "fail" and missing in outcome.detail
