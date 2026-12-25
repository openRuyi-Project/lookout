# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""No live registry, no production database: exercise the real publication boundary."""

import json
import time
from contextlib import closing, suppress
from dataclasses import replace
from itertools import chain
from pathlib import Path
from shutil import copytree
from typing import Any

import httpx2
import pytest
from fastapi.testclient import TestClient

from lookout.cli import main
from lookout.cli.collect import collection_writer
from lookout.config import CatalogManager, PackagePolicy, SecretToken
from lookout.config.packages import parse_packages
from lookout.domains.monitoring import advisory, registry
from lookout.domains.monitoring.collector import run_checks
from lookout.domains.monitoring.collector.http import BudgetReached, EvidenceClient, FetchError
from lookout.domains.monitoring.inventory import (
    Entry,
    TrackProposal,
    load_inventory,
    monitor_scope,
    track_proposal,
)
from lookout.domains.monitoring.kev import KEV_URL, parse_catalog, read_kev
from lookout.domains.monitoring.models import (
    REVIEW_STATES,
    SCOPES,
    Finding,
    ProbeDeferred,
    Subject,
    resource_key,
)
from lookout.domains.monitoring.review import source_review
from lookout.domains.rpm_spec.models import (
    DisabledCheck,
    SourceIdentity,
    SpecFact,
    SpecFileRef,
    TargetSpecSummary,
    encode_spec_fact,
)
from lookout.domains.upstream_requirements.collector._pypi import fetch_pypi_release_requirements
from lookout.domains.upstream_requirements.models import (
    encode_release_requirements,
    pypi_subject_key,
)
from lookout.domains.upstream_version.models import (
    UpstreamVersionFact,
    encode_upstream_version_fact,
    track_upstream_id,
)
from lookout.kernel import (
    ObservationWrite,
    PackageSourceWrite,
    SpecInventory,
    UpstreamEvidenceWrite,
    commit_package_batch,
    open_reader,
    open_writer,
    sync_catalog_streams,
)
from lookout.kernel.db import read_meta_state, write_tx
from lookout.kernel.projection import MONITOR_DOMAINS, MonitorPoll, StalePublicationError
from lookout.kernel.query import PackageQuery
from lookout.web.actions import action_scope
from lookout.web.app import create_app
from lookout.web.detail import DOMAIN_LABELS, worklist_monitoring

_HEAD = "b" * 40
_NAMES = ("rust-syn-1", "rust-syn-2")


def _spec(name: str, version: str, now: int) -> ObservationWrite:
    spec = SpecFact(
        spec_path=f"SPECS/{name}/{name}.spec",
        spec_sha256="a" * 64,
        spec_commit=_HEAD,
        name=name,
        version=version,
        release="1",
        summary=name,
        license="MIT",
        url=None,
        description=None,
        buildsystem="cargo" if name in _NAMES else None,
        go_module=None,
        sources=(SpecFileRef(0, f"https://static.crates.io/crates/syn/{version}/download"),)
        if name in _NAMES else (),
        subpackages=(),
        patch_cves=(),
        changelog_cves=(),
        lockfiles=(),
        vendor_artifacts=(),
        bundled_provides=(),
        targets={
            "rva23": TargetSpecSummary("rva23", "riscv64", "ok", version, "1"),
            "rva20": TargetSpecSummary(
                "rva20", "riscv64", "ok", version, "1",
                check_state="comments", disabled_by=DisabledCheck(21, "tests"),
            ),
        },
    )
    return ObservationWrite.fresh(
        stream_id="creek",
        name=name,
        domain="rpm_spec",
        fact_state="ok",
        input_fingerprint=name,
        fact_json=encode_spec_fact(spec),
        next_due_at=now + 500,
        stale_after_sec=7200,
    )


@pytest.fixture
def published(tmp_path: Path, fixture_catalog_dir: Path) -> tuple[Path, list[str]]:
    return _publish(tmp_path, fixture_catalog_dir)


def _publish(
    tmp_path: Path, fixture_catalog_dir: Path, packages: dict[str, str] | None = None,
) -> tuple[Path, list[str]]:
    db = tmp_path / "catalog.db"
    overlay = tmp_path / "lookout.toml"
    overlay.write_text(f'[runtime]\ndb_path="{db.as_posix()}"\n', encoding="utf-8")
    now = int(time.time())
    catalog = CatalogManager(fixture_catalog_dir, overlay).current
    if packages is None:
        packages = dict(zip(_NAMES, ("1.0.0", "2.0.0"), strict=True))
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, catalog)
        commit_package_batch(
            writer,
            sources=[
                PackageSourceWrite("creek", n, spec_commit=_HEAD, packaged_version=v)
                for n, v in packages.items()
            ],
            observations=[_spec(n, v, now) for n, v in packages.items()],
            publication=SpecInventory("creek", catalog, None, _HEAD, frozenset(packages)),
            now=now,
        )
    return db, [
        "--catalog-dir",
        str(fixture_catalog_dir),
        "--overlay",
        str(overlay),
        "--stream",
        "creek",
    ]


def test_repository_proxy_is_opt_in_and_never_falls_back(
    published: tuple[Path, list[str]], monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _, args = published
    cmd = ["repo-check", *args, "--base-url", "https://repo.example/creek"]
    monkeypatch.setattr("lookout.kernel.http.getproxies", lambda: {"https": "bad://secret@"})
    monkeypatch.setattr("lookout.kernel.http.proxy_bypass", {"example.org"}.__contains__)
    assert main(cmd) == 0  # No recorded gaps, no network.
    assert main([*cmd, "--host-proxy"]) == 2
    error = capsys.readouterr().err
    assert "transport configuration" in error and "secret" not in error


def test_explain_no_track_and_gaps(
    published: tuple[Path, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    _, args = published
    assert main(["explain", *args, _NAMES[0]]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["targets"]["rva23"] == {"evaluation": "ok", "check_section": None}
    assert info["targets"]["rva20"]["disabled_by"] == {"line": 21, "option": "tests"}
    assert info["origin"] == "source0" and not info["track"]
    assert info["project"] == "syn" and info["exact_version"] == "1.0.0" and not info["candidate"]
    assert main(["gaps", *args, "--limit", "1"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["total"] == 2 and len(report["items"]) == 1
    assert report["items"][0]["proposed_track"] == {
        "source": "crates_index", "cratesio": "syn", "series": "1",
    }
    assert main(["explain", *args, "absent"]) == 2


def test_gaps_respect_an_explicit_removal_even_without_a_base_track(
    published: tuple[Path, list[str]], capsys: pytest.CaptureFixture[str]
) -> None:
    db, args = published
    with (db.parent / "lookout.toml").open("a", encoding="utf-8") as f:
        f.write("\n[versions]\nrust-syn-1 = false\n")
    assert main(["gaps", *args]) == 0
    first, second = json.loads(capsys.readouterr().out)["items"]
    assert first["proposed_track"] is None and first["review_reason"] == "overlay_removed"
    assert second["proposed_track"]["series"] == "2"


@pytest.mark.parametrize(
    ("name", "version", "project", "expected"),
    [
        (
            "rust-lib-x-0.2", "0.2.1", "lib_x",
            {"source": "crates_index", "cratesio": "lib_x", "series": "0.2"},
        ),
        ("rust-syn-1", "2.0.1", "syn", None),
        ("rust-syn-2", "2.0.1", "other", None),
        ("rust-syn-2", "2.0.1+git", "syn", None),
        ("rust-syn-2", "2.0.1-rc.1", "syn", None),
        ("rust-syn-0.0.1", "0.0.1", "syn", None),
        ("python-foo", "1.0", "foo", {"source": "pypi", "pypi": "foo"}),
        ("python-foo", "1.0b2", "foo", None),
    ],
)
def test_track_proposals_require_release_identity_and_policy(
    name: str, version: str, project: str, expected: dict[str, str] | None,
) -> None:
    ecosystem = "PyPI" if project == "foo" else "crates.io"
    subject = Subject(name, version, ecosystem, project, rpm_version=version)
    entry = Entry(subject, _HEAD, 10, 0, "source0", None, "untracked", 0, (), False)
    policy = PackagePolicy(name, name)
    assert _suggest(entry, policy).proposed_track == expected
    if expected:
        assert _suggest(replace(entry, origin="conflict"), policy).proposed_track is None
        assert _suggest(entry, replace(policy, comparison_track=None)).proposed_track is None
        assert _suggest(entry, replace(policy, watch=("foo",))).proposed_track is None
        assert _suggest(replace(entry, track=name), policy).proposed_track is None


@pytest.mark.parametrize(
    ("release", "series"), [("0.9.0+wasi-snapshot-preview1", "0.9"), ("0.9.0-rc.1+build", None)]
)
def test_cargo_series_is_not_the_exact_withdrawal_key(release: str, series: str | None) -> None:
    name = "rust-wasi-0.9"
    subject = Subject(name, release, "crates.io", "wasi", rpm_version="0.9.0")
    entry = Entry(subject, _HEAD, 10, 0, "source0", None, "untracked", 0, (), False)
    proposal = _suggest(entry, PackagePolicy(name, name)).proposed_track
    assert (proposal and proposal["series"]) == series

    def fetch(url: str, **kwargs: object) -> bytes:
        return json.dumps({"name": "wasi", "vers": release, "yanked": True}).encode()

    (withdrawal,) = registry.check(subject, fetch)
    assert withdrawal.state == "yanked"


def _suggest(entry: Entry, policy: PackagePolicy) -> TrackProposal:
    return track_proposal(entry, policy, known=frozenset(), removed=frozenset())


def test_source_review_keeps_distinct_inputs_without_inventing_a_branch() -> None:
    url = "https://src.fedoraproject.org/rpms/example"
    local = SourceIdentity("widget", _HEAD, "1", (SpecFileRef(0, "series"),), url)
    ref = source_review(local, "untracked")
    assert ref and ref.kind == "dist_git" and ref.reference == url
    assert ref.distribution_url == "https://packages.fedoraproject.org/pkgs/example/"
    for bad in (url + "?token=bad", url.replace("src.", "user@src."), url + "/../../other"):
        ref = source_review(replace(local, url=bad), "untracked")
        assert ref and ref.kind == "local" and ref.reference == "series"
        assert ref.distribution_url is None
    assert source_review(local, "disabled") is None
    assert source_review(local, "watching") is None
    archive = f"https://github.com/example/thing/archive/{_HEAD}.tar.gz"
    parts = tuple(SpecFileRef(i, archive) for i in (0, 2))
    review = source_review(replace(local, sources=parts), "untracked")
    assert review and review.kind == "components"
    assert [n for n, _, _ in review.components] == [0, 2]
    ambiguous = source_review(replace(local, sources=parts[:1] * 2), "untracked")
    assert ambiguous and ambiguous.kind == "unresolved"


def test_go_proposal_requires_the_exact_module_and_a_root_tag() -> None:
    repo = "github.com/Team/sample"
    subject = Subject(
        "widget", "v2.0.1", "GIT", f"https://{repo}", rpm_version="2.0.1", go_module=repo + "/v2"
    )
    entry = Entry(
        subject, _HEAD, 10, 0, "source_tag", None, "untracked", 0, (), False,
        source0=f"https://{repo}/archive/v2.0.1.tar.gz",
    )
    policy = PackagePolicy("widget", "widget")
    result = _suggest(entry, policy)
    key = "widget@release"
    assert result.proposed_track is None
    assert result.proposed_watch and result.proposed_watch["track_id"] == key
    rule = result.proposed_watch["track"]
    assert isinstance(rule, dict) and rule["source"] == "go_proxy"
    assert rule["url"] == "https://proxy.golang.org/github.com/!team/sample/v2/@latest"
    for known, removed, reason in (
        ({key}, set[str](), "auxiliary_exists"), (set[str](), {key}, "overlay_removed")
    ):
        assert track_proposal(entry, policy, known=known, removed=frozenset(removed)) == (
            TrackProposal(reason)
        )
    for asset in ("releases/download/v2.0.1/asset.tar.gz", "archive/v2.0.1.tar.xz"):
        other = replace(entry, source0=f"https://{repo}/{asset}")
        assert _suggest(other, policy).proposed_watch is None
    for module in (None, repo, repo + "/v3", repo + "/submodule/v2"):
        other = replace(entry, subject=replace(subject, go_module=module))
        assert _suggest(other, policy).proposed_watch is None


@pytest.mark.parametrize("check", ["security", "registry"])
def test_partial_selection_rejects_unknown_package_before_fetch(
    published: tuple[Path, list[str]], capsys: pytest.CaptureFixture[str], check: str
) -> None:
    _, args = published
    cmd = ["monitor", *args, "--check", check, "--max-requests", "0"]
    assert main([*cmd, "--package", _NAMES[0], "--package", "absent"]) == 2
    assert "not in the published inventory" in capsys.readouterr().err


def test_selected_registry_needs_only_the_mapped_compiler(
    tmp_path: Path, fixture_catalog_dir: Path
) -> None:
    rules = tmp_path / "lookout.toml"
    rules.write_text('[dependencies.packages]\nrust = "rust-branch"\n', encoding="utf-8")
    catalog = CatalogManager(fixture_catalog_dir, rules).current
    selected = frozenset(_NAMES)
    assert monitor_scope("registry", selected, catalog) == {*selected, "rust-branch"}
    assert not monitor_scope("registry", frozenset(), catalog)
    assert not monitor_scope("ecosystems", selected, catalog)
    assert monitor_scope("license", selected, catalog) == selected


def test_monitor_scopes_cover_publication_review_and_display() -> None:
    assert set(chain.from_iterable(SCOPES.values())) == MONITOR_DOMAINS == REVIEW_STATES.keys()
    assert DOMAIN_LABELS.keys() >= MONITOR_DOMAINS
    switches = MONITOR_DOMAINS | {"requires", "upstream_requirements"}
    raw = {"demo": {"monitors": dict.fromkeys(switches, False)}}
    assert parse_packages(raw, "policy")["demo"].shared.disabled_monitors == switches


def test_explain_inherited_disable_is_not_an_unrun_check(
    tmp_path: Path, fixture_catalog_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = copytree(fixture_catalog_dir, tmp_path / "catalog")
    name = _NAMES[0]
    with (cfg / "packages.toml").open("a", encoding="utf-8") as f:
        f.write(f"\n[{name}.monitors]\nupstream_requirements = false\n")
    db, args = _publish(tmp_path, cfg)
    assert main(["explain", *args, name]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["disabled"] == ["ecosystem_requires", "upstream_requirements"]
    assert info["declared_disabled"] == ["upstream_requirements"]
    assert "ecosystem_requires" not in info["not_run"] and "yanked" in info["not_run"]

    with TestClient(create_app(db_path=db, catalog=CatalogManager(cfg).current)) as client:
        detail = client.get(f"/api/v1/packages/{name}?stream=creek").raise_for_status().json()
        work = client.get("/api/v1/worklist?stream=creek&monitoring=true").raise_for_status().json()
    assert detail["monitoring"]["ecosystem_requires"]["disabled"]
    assert name not in work["monitoring"]


def test_go_queue_depends_only_on_this_manifest_and_its_compiler(
    tmp_path: Path,
    fixture_catalog_dir: Path,
) -> None:
    cfg = copytree(fixture_catalog_dir, tmp_path / "catalog")
    proxy = "https://proxy.golang.org/example.com"
    with (cfg / "versions.toml").open("a", encoding="utf-8") as f:
        for name in ("a", "b"):
            f.write(f'\n[{name}]\nsource="go_proxy"\nurl="{proxy}/{name}/@latest"\n')
    packages = {"a": "1.0.0", "b": "1.0.0", "go": "1.21.0", "go-next": "1.23.0"}
    db, _ = _publish(tmp_path, cfg, packages)
    cat = CatalogManager(cfg).current
    now = int(time.time())

    def serve(request: httpx2.Request) -> httpx2.Response:
        module, suffix = request.url.path.strip("/").split("/@v/")
        body = "v1.0.0" if suffix == "list" else f"module {module}\ngo 1.22.0"
        return httpx2.Response(200, stream=httpx2.ByteStream(body.encode()))

    with (
        closing(open_writer(db)) as conn,
        httpx2.Client(transport=httpx2.MockTransport(serve)) as http,
    ):

        def poll(*names: str) -> int:
            inventory = load_inventory(conn, cat, "creek", now)
            report = run_checks(
                conn,
                inventory,
                cat,
                "ecosystems",
                frozenset(names),
                EvidenceClient(conn, http, now, 0, 30),
            )
            assert not report["requests"] and not report["interrupted"]
            return int(report["observations_written"])

        def queue(t: int) -> tuple[str, ...] | None:
            return action_scope(conn, cat, PackageQuery("creek"), "ecosystem_requires", t).names

        # The withdrawal list expires before either module's own go.mod.
        for name, ttl in (("a", 1000), ("b", 5)):
            for path, remaining in (("list", 1), ("v1.0.0.mod", ttl)):
                seed = EvidenceClient(conn, http, now, 1, 5)
                seed(f"{proxy}/{name}/@v/{path}", ttl=remaining)
                commit_package_batch(conn, upstream_evidence=tuple(seed.writes.values()), now=now)
        assert poll("a", "b") == 4
        assert poll() == 0  # A bulk retraction pass cannot clear or renew sampled floors.
        assert set(queue(now + 1) or ()) == {"a", "b"}
        assert queue(now + 5) == ("a",) and queue(now + 1000) == ()

        # Both compilers remain installed. Only a change to the selected one retires the floor.
        overlay = tmp_path / "mapping.toml"
        for tool, before_count, writes, after_count in (
            ("go", 2, 0, 2),  # Implicit and explicit bindings to go are equivalent.
            ("go-next", 0, 2, 0),
            ("go", 0, 2, 2),
        ):
            overlay.write_text(
                f'[dependencies.packages]\ngo="{tool}"\n"pypi.torch"="other"\n', encoding="utf-8"
            )
            cat = CatalogManager(cfg, overlay).current
            sync_catalog_streams(conn, cat)
            commit_package_batch(
                conn, now=now,
                publication=SpecInventory("creek", cat, _HEAD, _HEAD, frozenset(packages)),
            )
            assert poll() == 0 and len(queue(now) or ()) == before_count
            assert poll("a", "b") == writes
            assert len(queue(now) or ()) == after_count

        def upgrade(name: str) -> None:
            commit_package_batch(
                conn,
                now=now,
                sources=[
                    PackageSourceWrite("creek", name, spec_commit=_HEAD, packaged_version="1.23.0")
                ],
                observations=[_spec(name, "1.23.0", now)],
            )

        upgrade("b")
        assert poll("a") == 0 and queue(now) == ("a",)
        assert poll() == 2 and poll() == 0  # b: refresh retraction and retire sampled floor.
        compiler = replace(_spec("go", "1.21.0", now), stale_after_sec=10)
        commit_package_batch(conn, now=now, observations=[compiler])
        assert poll("a") == 0  # Only the local compiler lease changed.
        assert queue(now + 9) == ("a",) and queue(now + 10) == ()
        with TestClient(create_app(db_path=db, catalog=cat, clock=lambda: now)) as web:
            url = "/api/v1/packages/a?stream=creek"
            before = web.get(url).raise_for_status()
            check = before.json()["monitoring"]["ecosystem_requires"]
            assert not check["historical"] and check["providers"] == [["go", "1.21.0"]]
            upgrade("go")
            after = web.get(url, headers={"If-None-Match": before.headers["etag"]})
            assert after.json()["monitoring"]["ecosystem_requires"]["historical"]
        assert queue(now) == ()  # Retire the old verdict before the next monitor pass.
        assert poll("a") == 1 and queue(now) == ()


def _registry(monkeypatch: pytest.MonkeyPatch, code: int) -> list[str]:
    calls: list[str] = []

    def reply(request: httpx2.Request) -> httpx2.Response:
        assert not request.headers.get("authorization")
        calls.append(str(request.url))
        body = (
            b'{"name":"syn","vers":"1.0.0","yanked":true}\n'
            b'{"name":"syn","vers":"2.0.0","yanked":false}'
        )
        return httpx2.Response(code, stream=httpx2.ByteStream(body))

    real = httpx2.Client

    def client(**kw: Any) -> httpx2.Client:
        return real(transport=httpx2.MockTransport(reply), **kw)

    monkeypatch.setattr(httpx2, "Client", client)
    return calls


def test_one_index_two_lines_offline_replay_and_revision_guard(
    published: tuple[Path, list[str]],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _registry(monkeypatch, 200)
    db, args = published
    cmd = ["monitor", *args, "--check", "registry"]
    assert main(cmd) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["review"] == [{"package": _NAMES[0], "domain": "yanked", "state": "yanked"}]
    assert data["outcomes"] == {"yanked:yanked": 1, "yanked:available": 1}
    assert main([*cmd, "--max-requests", "0"]) == 0
    repeat = json.loads(capsys.readouterr().out)
    assert len(calls) == 1 and repeat["requests"] == {}
    assert repeat["revision"] == data["revision"] and repeat["observations_written"] == 0
    with closing(open_writer(db)) as conn:
        assert dict(conn.execute("select name,yanked_state from package_projection")) == dict(
            zip(_NAMES, ("yanked", "available"), strict=True)
        )
        notes = dict(conn.execute(
            "SELECT name,json_extract(fact_json,'$.details[0]') FROM observations "
            "JOIN packages USING(pkg_id) WHERE domain='yanked'"
        ))
        assert notes[_NAMES[0]].startswith("Release review: 2.0.0") and not notes[_NAMES[1]]
        with pytest.raises(StalePublicationError):
            commit_package_batch(
                conn,
                publication=MonitorPoll("creek", data["revision"] - 1),
                observations=[
                    ObservationWrite.failed(
                        stream_id="creek",
                        name=_NAMES[0],
                        domain="yanked",
                        input_fingerprint="late",
                        error="late",
                        stale_after_sec=60,
                        next_due_at=100,
                    )
                ],
            )


def test_limit_and_cooldown_not_package_health(
    published: tuple[Path, list[str]],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _registry(monkeypatch, 429)
    db, args = published
    cmd = ["monitor", *args, "--check", "registry"]
    for budget in ("0", "1", "1"):
        assert main([*cmd, "--max-requests", budget]) == 1
        report = json.loads(capsys.readouterr().out)
        assert (
            report["interrupted"] and not report["outcomes"] and not report["observations_written"]
        )
    assert len(calls) == 1
    with closing(open_reader(db)) as conn:
        assert (
            conn.execute("select sum(has_check_error) from package_projection").fetchone()[0] == 0
        )
        assert (
            conn.execute(
                "select count(*) from upstream_evidence where domain='monitor_http' "
                "and check_state='error'"
            ).fetchone()[0]
            == 1
        )


def test_exact_profile_short_ttl_and_no_unbacked_304(tmp_path: Path) -> None:
    data = {
        "info": {"name": "demo", "version": "1.0", "license_expression": "MIT"},
        "urls": [{"filename": "demo-1.0.tar.gz", "yanked": True, "extra": "unused"}],
    }
    url = "https://pypi.org/pypi/demo/1.0/json"

    def reply(request: httpx2.Request) -> httpx2.Response:
        assert str(request.url) == url
        return httpx2.Response(200, stream=httpx2.ByteStream(json.dumps(data).encode()))

    with (
        closing(open_writer(tmp_path / "db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as client,
    ):
        release = fetch_pypi_release_requirements(client, "demo", "1.0").release
        assert release
        commit_package_batch(
            conn,
            upstream_evidence=[
                UpstreamEvidenceWrite.fresh(
                    domain="upstream_requirements",
                    input_fingerprint="release",
                    subject_key=pypi_subject_key("demo", "1.0"),
                    evidence_json=encode_release_requirements(release),
                    stale_after_sec=90000,
                    next_due_at=80000,
                )
            ],
            now=100,
        )
        offline = EvidenceClient(conn, client, 101, 0, 10)
        profile = json.loads(offline(url))
        assert profile["urls"] == [{"filename": "demo-1.0.tar.gz", "yanked": True}]
        assert not offline.sent and offline.deadline == 21700
        with pytest.raises(BudgetReached):
            EvidenceClient(conn, client, 21700, 0, 10)(url)
        with pytest.raises(FetchError):
            offline("https://pypi.org.example.invalid/")


@pytest.mark.parametrize(
    "tag,keep",
    [
        ('""', True),
        ('W/"abc"', True),
        ('"' + "x" * 256 + '"', True),
        ('"' + "x" * 257 + '"', False),
        ('"one", "two"', False),
    ],
)
def test_pypi_and_monitor_accept_the_same_identity_and_etag(
    tmp_path: Path, tag: str, keep: bool
) -> None:
    data = b'{"info":{"name":"demo","version":"1.0","requires_dist":[]}}'

    def reply(request: httpx2.Request) -> httpx2.Response:
        assert request.headers["accept-encoding"] == "identity"
        return httpx2.Response(
            200,
            headers={"ETag": tag, "Content-Encoding": "Identity"},
            stream=httpx2.ByteStream(data),
        )

    with (
        closing(open_writer(tmp_path / "db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as http,
    ):
        release = fetch_pypi_release_requirements(http, "demo", "1.0")
        assert release.release is not None
        read = EvidenceClient(conn, http, 101, 1, 10)
        assert read("https://pypi.org/pypi/demo/1.0/json") == data
        (write,) = read.writes.values()
        assert release.etag == write.etag == (tag if keep else None)


def test_index_revalidation_and_withdrawal_without_version_change(tmp_path: Path) -> None:
    tags: list[str | None] = []
    url = "https://index.crates.io/3/s/syn"

    def reply(req: httpx2.Request) -> httpx2.Response:
        tags.append(req.headers.get("if-none-match"))
        if len(tags) == 2:
            return httpx2.Response(304)
        body = json.dumps(
            {"name": "syn", "vers": "1.0.0", "yanked": len(tags) == 3, "deps": ["drop"]}
        )
        return httpx2.Response(
            200, headers={"ETag": '"index-v1"'}, stream=httpx2.ByteStream(body.encode())
        )

    with (
        closing(open_writer(tmp_path / "test.db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as client,
    ):
        for ts in (100, 110, 120):
            read = EvidenceClient(conn, client, ts, 1, 10)
            record = json.loads(read(url, ttl=10))
            assert "deps" not in record and record["yanked"] is (ts == 120)
            commit_package_batch(conn, upstream_evidence=tuple(read.writes.values()), now=ts)
    assert tags == [None, '"index-v1"', '"index-v1"']


def test_interrupted_scan_can_resume_with_cached_responses(tmp_path: Path) -> None:
    def reply(req: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, stream=httpx2.ByteStream(b'{"name":"syn","vers":"1.0.0"}'))

    with (
        closing(open_writer(tmp_path / "test.db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as client,
    ):
        read = EvidenceClient(conn, client, 100, 1, 10)
        first = "https://index.crates.io/3/s/syn"
        raw = read(first)
        with pytest.raises(BudgetReached):
            read("https://index.crates.io/3/l/log")
        commit_package_batch(conn, upstream_evidence=tuple(read.writes.values()), now=100)
        assert EvidenceClient(conn, client, 101, 0, 10)(first) == raw


def test_slow_osv_tags_do_not_block_releases_or_retire_unfinished_work(
    published: tuple[Path, list[str]],
    fixture_catalog_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db, _ = published
    catalog = CatalogManager(fixture_catalog_dir).current
    now = int(time.time())
    release, tag = _NAMES
    calls: list[str] = []

    def respond(req: httpx2.Request) -> httpx2.Response:
        queries = json.loads(req.content)["queries"]
        assert len(queries) == 1  # A mixed batch gives both packages the slowest deadline.
        ecosystem = queries[0]["package"]["ecosystem"]
        calls.append(ecosystem)
        timeout = req.extensions["timeout"]
        assert timeout["connect"] <= 12
        if ecosystem == "GIT" and timeout["read"] < 16.37:
            elapsed = time.monotonic() + timeout["read"]
            monkeypatch.setattr(time, "monotonic", lambda: elapsed)
            raise httpx2.ReadTimeout("slow tag", request=req)
        return httpx2.Response(200, stream=httpx2.ByteStream(b'{"results":[{}]}'))

    with (
        closing(open_writer(db)) as conn,
        httpx2.Client(transport=httpx2.MockTransport(respond)) as http,
    ):
        def poll(t: int, seconds: int, selected: frozenset[str], version: str) -> dict[str, Any]:
            inv = load_inventory(conn, catalog, "creek", t)
            entry = inv.entries[tag]
            subject = replace(
                entry.subject, ecosystem="GIT", project="https://github.com/x/y", version=version
            )
            inv.entries[tag] = replace(entry, subject=subject)
            return run_checks(
                conn, inv, catalog, "security", selected, EvidenceClient(conn, http, t, 2, seconds)
            )

        assert not poll(now, 45, frozenset({tag}), "v1")["interrupted"]
        calls.clear()
        report = poll(now + 1, 5, frozenset(), "v2")
        assert calls == ["crates.io", "GIT"] and report["interrupted"]
        assert report["observations_written"] == 1
        assert report["outcomes"] == {"security:no_match": 1}
        timestamps = conn.execute(
            "SELECT p.name, o.checked_at FROM observations o JOIN packages p USING(pkg_id) "
            "WHERE o.domain='security'"
        )
        assert dict(timestamps) == {release: now + 1, tag: now}
        # A local deadline, unlike a provider outage, permits an immediate retry.
        assert not poll(now + 2, 45, frozenset({tag}), "v2")["interrupted"]


def test_github_budget_resumes_and_only_complete_passes_retire_links(
    published: tuple[Path, list[str]],
    fixture_catalog_dir: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db, args = published
    cmd = ["monitor", *args, "--check", "github", "--max-requests"]
    catalog = CatalogManager(fixture_catalog_dir).current
    with closing(open_reader(db)) as reader:
        due = reader.execute(
            "SELECT min(stale_at) FROM observations WHERE domain='rpm_spec'"
        ).fetchone()[0]
    now = due - 602  # The resumed scan below finishes one second before SPEC expires.
    pulls = [1, 2]
    stamp = "2026-01-01T00:00:00Z"
    calls: list[str] = []

    def fixed_now(_: object) -> int:
        return now

    def reply(req: httpx2.Request) -> httpx2.Response:
        path = req.url.path
        calls.append(path)
        rows: list[dict[str, object]]
        if path.endswith("/issues"):
            rows = [
                {
                    "number": i,
                    "title": "Update",
                    "state": "open",
                    "pull_request": {},
                    "updated_at": stamp if i == 1 else None,
                }
                for i in pulls
            ]
        else:
            name = _NAMES[int("/pulls/2/" in path)]
            rows = [{"filename": f"SPECS/{name}/{name}.spec"}]
        return httpx2.Response(200, stream=httpx2.ByteStream(json.dumps(rows).encode()))

    real = httpx2.Client

    def client(**kw: Any) -> httpx2.Client:
        return real(transport=httpx2.MockTransport(reply), **kw)

    monkeypatch.setattr(httpx2, "Client", client)
    monkeypatch.setattr("lookout.domains.monitoring.collector.http._SPACING", {"api.github.com": 0})
    monkeypatch.setattr("lookout.cli.monitor.now_sec", fixed_now)
    assert main([*cmd, "2"]) == 1
    first = json.loads(capsys.readouterr().out)
    assert not first["github_complete"] and first["interrupted"]
    assert first["github_pages_at"] is None
    assert first["review"] == [{"package": _NAMES[0], "domain": "github", "state": "active"}]
    assert first["observations_written"] == 1
    now += 601  # The issue listing expired, but PR #1 has not changed.
    assert main([*cmd, "2"]) == 0
    resumed = json.loads(capsys.readouterr().out)
    assert resumed["github_complete"] and resumed["outcomes"] == {"github:active": 2}
    assert resumed["github_full_scope"] and resumed["github_pages_at"] == now
    assert len(calls) == 4 and calls[-1].endswith("/pulls/2/files")

    # The same GitHub pages must not move to history when only SPEC expires.
    now = due
    assert main([*cmd, "0"]) == 0
    replay = json.loads(capsys.readouterr().out)
    assert replay["observations_written"] == 0 and replay["requests"] == {}
    assert replay["github_pages_at"] == resumed["github_pages_at"]
    with closing(open_reader(db)) as reader:
        query = PackageQuery("creek")
        assert set(action_scope(reader, catalog, query, "open_pr", now).names or ()) == set(_NAMES)
        assert action_scope(reader, catalog, query, "open_pr", now + 599).names
        assert action_scope(reader, catalog, query, "open_pr", now + 3598).names
        assert action_scope(reader, catalog, query, "open_pr", now + 3599).names == ()

    now += 601
    stamp = "2026-01-02T00:00:00Z"
    assert main([*cmd, "3"]) == 0
    updated = json.loads(capsys.readouterr().out)
    assert updated["requests"] == {"api.github.com": 3}
    assert calls[-2].endswith("/pulls/1/files")

    # A different first page after expiry proves neither previous link has closed.
    now += 601
    pulls[:] = [3, 4]
    assert main([*cmd, "2"]) == 1
    deferred = json.loads(capsys.readouterr().out)
    assert deferred["observations_written"] == 0
    assert deferred["github_deferred"] == [_NAMES[0]] and not deferred["review"]
    with closing(open_reader(db)) as reader:
        links = reader.execute(
            "SELECT fact_json FROM observations WHERE domain='github' AND check_state='ok'"
        )
        assert {json.loads(row[0])["details"][0].rsplit("/", 1)[1] for row in links} == {"1", "2"}
    now += 601
    pulls.clear()
    assert main([*cmd, "1"]) == 0
    assert json.loads(capsys.readouterr().out)["observations_written"] == 2


def test_global_kev_has_no_package_watermark(
    tmp_path: Path,
    fixture_catalog_dir: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = tmp_path / "empty.db"
    overlay = tmp_path / "overlay.toml"
    overlay.write_text(f'[runtime]\ndb_path="{db.as_posix()}"\n', encoding="utf-8")
    cmd = [
        "monitor", "--catalog-dir", str(fixture_catalog_dir), "--overlay", str(overlay),
        "--stream", "creek", "--check", "kev",
    ]
    now = 100
    calls: list[str | None] = []
    row = dict(vendorProject="demo", product="app", cveID="CVE-2026-0001", dateAdded="2026-01-01")
    latest = row | dict(cveID="CVE-2026-0002", dateAdded="2026-01-02")

    def reply(req: httpx2.Request) -> httpx2.Response:
        assert str(req.url) == KEV_URL and req.method == "GET"
        calls.append(req.headers.get("if-none-match"))
        if len(calls) == 3:
            return httpx2.Response(304)
        records = [row, latest] if len(calls) == 1 else [row, row]
        data = dict(catalogVersion="2026.01.02", count=2, vulnerabilities=records)
        return httpx2.Response(
            200, headers={"etag": f'"{len(calls)}"'},
            stream=httpx2.ByteStream(json.dumps(data).encode()),
        )

    real = httpx2.Client

    def client(**kw: Any) -> httpx2.Client:
        return real(transport=httpx2.MockTransport(reply), **kw)

    def clock(_: object) -> int:
        return now

    monkeypatch.setattr(httpx2, "Client", client)
    monkeypatch.setattr("lookout.cli.monitor.now_sec", clock)
    with closing(open_writer(db)) as conn:
        assert read_kev(conn, now).state == "missing"
        assert main([*cmd, "--package", "demo"]) == 2 and not calls
        assert main([*cmd, "--max-requests", "0"]) == 1 and not calls
        capsys.readouterr()
        assert main(cmd) == 0
        report = json.loads(capsys.readouterr().out)
        good = read_kev(conn, now)
        assert report["catalog_state"] == good.state == "current"
        assert good.version == "2026.01.02" and good.stale_at
        assert [e.cve_id for e in good.entries] == [latest["cveID"], row["cveID"]]
        assert main([*cmd, "--max-requests", "0"]) == 0
        assert json.loads(capsys.readouterr().out)["requests"] == {}
        with client() as http:
            cache = EvidenceClient(conn, http, now, 0, 5)
            finding = Finding("security", "advisory", "demo", advisory_ids=(row["cveID"],))
            assert advisory.prioritize({"a": finding}, cache)["a"].kev_ids == finding.advisory_ids
            late = EvidenceClient(conn, http, good.stale_at - 1, 0, 5)
            assert advisory.prioritize({"a": finding}, late)["a"].kev_ids == finding.advisory_ids
            assert late.expires("a", "security") > good.stale_at
        now = good.stale_at
        assert read_kev(conn, now).state == "stale"
        assert main(cmd) == 1
        failed = read_kev(conn, now)
        assert failed.state == "failed" and failed.entries == good.entries
        assert failed.checked_at == 100 and failed.last_attempt_at == now
        now += 600
        assert main(cmd) == 0 and calls == [None, '"1"', '"1"']
        renewed = read_kev(conn, now)
        assert renewed.state == "current" and renewed.checked_at == now
        assert not conn.execute("SELECT 1 FROM observation_checks").fetchone()


def test_kev_rejects_non_calendar_day() -> None:
    record = dict(cveID="CVE-2026-0001", vendorProject="V", product="P", dateAdded="2026-02-30")
    with pytest.raises(ValueError):
        parse_catalog(json.dumps(dict(count=1, catalogVersion="v1", vulnerabilities=[record])))


def _expiry_reply(request: httpx2.Request) -> httpx2.Response:
    if request.url.host == "index.crates.io":
        data = '{"name":"syn","vers":"1.0.0","yanked":true}'
    elif request.url.host == "crates.io":
        data = json.dumps({"versions": [
            {"crate": "syn", "num": version, "yanked": False, "license": "MIT"}
            for version in ("1.0.0", "1.1.0")
        ]})
    else:
        assert request.url.host == "proxy.golang.org"
        data = "v1.0.0" if request.url.path.endswith("/list") else "module example.org/syn"
    return httpx2.Response(200, stream=httpx2.ByteStream(data.encode()))


@pytest.mark.parametrize(
    ("scope", "budget", "expected"),
    [("registry", 1, "yanked:yanked"), ("license", 1, "license:same"),
     ("ecosystems", 2, "yanked:available")],
)
def test_hot_keys_survive_a_cold_miss_in_either_order(
    tmp_path: Path, fixture_catalog_dir: Path, scope: str, budget: int, expected: str
) -> None:
    catalog = CatalogManager(fixture_catalog_dir).current
    db, _ = _publish(tmp_path, fixture_catalog_dir, dict.fromkeys(("a", "b", "c"), "1.0.0"))
    now = int(time.time())
    with (
        closing(open_writer(db)) as conn,
        httpx2.Client(transport=httpx2.MockTransport(_expiry_reply)) as http,
    ):
        for elapsed, limit, count in [(0, budget, 2), (60, 0, 0)]:
            tick = now + elapsed
            inv = load_inventory(conn, catalog, "creek", tick)
            for name, entry in inv.entries.items():
                project = "cold" if name == "b" else "syn"
                go = scope == "ecosystems"
                subject = replace(
                    entry.subject, ecosystem="Go" if go else "crates.io",
                    project=f"example.org/{project}" if go else project,
                    candidate="1.1.0" if scope == "license" else None,
                )
                inv.entries[name] = replace(entry, subject=subject, candidate_deadline=now + 900000)
            report = run_checks(
                conn, inv, catalog, scope, frozenset(), EvidenceClient(conn, http, tick, limit, 10)
            )
            assert report["interrupted"] and report["outcomes"] == {expected: 2}
            assert sum(report["requests"].values()) == limit
            assert report["http_renewals"] == report["requests"]
            assert report["observations_written"] == count
            rows = conn.execute(
                "SELECT name FROM observations JOIN packages USING(pkg_id) "
                "WHERE domain!='rpm_spec' ORDER BY name"
            )
            assert [r[0] for r in rows] == ["a", "c"]


def test_registry_cooldown_keeps_other_hosts_and_next_due_key_runnable(
    tmp_path: Path, fixture_catalog_dir: Path
) -> None:
    catalog = CatalogManager(fixture_catalog_dir).current
    db, _ = _publish(tmp_path, fixture_catalog_dir, dict.fromkeys(("a", "b", "c"), "1.0.0"))
    now = int(time.time())
    requests: list[str] = []

    def reply(request: httpx2.Request) -> httpx2.Response:
        requests.append(request.url.path)
        if request.url.path.endswith("/bad"):
            return httpx2.Response(503)
        if request.url.host == "index.crates.io":
            return _expiry_reply(request)
        data = {
            "info": {"name": "demo", "version": "1.0.0"},
            "urls": [{"filename": "demo-1.0.0.tar.gz", "yanked": False}],
        }
        return httpx2.Response(200, stream=httpx2.ByteStream(json.dumps(data).encode()))

    with (
        closing(open_writer(db)) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as http,
    ):
        def poll(elapsed: int, budget: int) -> dict[str, Any]:
            tick = now + elapsed
            inv = load_inventory(conn, catalog, "creek", tick)
            for name, project in zip(("a", "b", "c"), ("bad", "syn", "demo"), strict=True):
                entry = inv.entries[name]
                subject = replace(
                    entry.subject, project=project,
                    ecosystem="PyPI" if name == "c" else "crates.io",
                    source_url="https://files.pythonhosted.org/demo-1.0.0.tar.gz",
                )
                inv.entries[name] = replace(entry, subject=subject)
            return run_checks(
                conn, inv, catalog, "registry", frozenset(),
                EvidenceClient(conn, http, tick, budget, 10),
            )

        # A bad Cargo lookup must not suppress PyPI or hammer the same provider.
        first = poll(0, 3)
        assert first["interrupted"] and first["outcomes"] == {"yanked:available": 1}
        assert requests == ["/3/b/bad", "/pypi/demo/1.0.0/json"]
        assert first["http_renewals"] == {"pypi.org": 1}
        assert poll(599, 3)["requests"] == {}
        # At the retry boundary, one slot must go to the unattempted crate.
        resumed = poll(600, 1)
        assert resumed["interrupted"] and resumed["outcomes"] == {
            "yanked:yanked": 1, "yanked:available": 1,
        }
        assert requests == ["/3/b/bad", "/pypi/demo/1.0.0/json", "/3/s/syn"]
        assert resumed["observations_written"] == 1


@pytest.mark.parametrize(
    ("name", "old", "latest", "track"),
    [
        ("perl-Net-SSLeay", "1.96", "2.00", 'source="cpan", cpan="Net-SSLeay"'),
        ("go-getopt", "2.1.0", "2.2.0",
         'source="go_proxy", url="https://proxy.golang.org/example.org/getopt/v2/@latest"'),
    ],
)
def test_landed_candidate_retires_even_during_a_partial_poll(
    fixture_catalog_dir: Path, tmp_path: Path, name: str, old: str, latest: str, track: str,
) -> None:
    cfg = copytree(fixture_catalog_dir, tmp_path / "cfg")
    with (cfg / "versions.toml").open("a", encoding="utf-8") as file:
        file.write(f"\n{name} = {{{track}}}\n")
        file.write(
            'cold = {source="go_proxy", url="https://proxy.golang.org/example.org/cold/@latest"}\n'
        )
    cat = CatalogManager(cfg).current
    db, _ = _publish(tmp_path, cfg, {name: old, "cold": "1.0.0"})
    now = int(time.time())
    domain = "ecosystem_requires"
    binding = cat.tracks[name]

    def comparison(version: str) -> ObservationWrite:
        fact = UpstreamVersionFact(
            name, "outdated" if version == old else "current", version, _HEAD, name,
            binding.source, binding.fingerprint, None, latest, track_upstream_id(binding),
        )
        return ObservationWrite.fresh(
            stream_id="creek", name=name, domain="upstream_version", fact_state=fact.fact_state,
            input_fingerprint=version, fact_json=encode_upstream_version_fact(fact),
            stale_after_sec=60, next_due_at=now + 60,
        )

    def serve(request: httpx2.Request) -> httpx2.Response:
        if request.url.host == "fastapi.metacpan.org":
            terms = json.loads(request.content)["query"]["bool"]["filter"]
            row = {k: v for term in terms for k, v in term["term"].items()}
            row["metadata"] = {"dynamic_config": False, "meta-spec": {"version": 2}}
            body = json.dumps({"hits": {"hits": [{"_source": row}]}})
        else:
            body = "v2.1.0" if request.url.path.endswith("/list") else (
                "module example.org/getopt/v2\ngo 1.22.0"
            )
        return httpx2.Response(200, stream=httpx2.ByteStream(body.encode()))

    with (
        closing(open_writer(db)) as conn,
        httpx2.Client(transport=httpx2.MockTransport(serve)) as http,
    ):
        def poll(ts: int, budget: int) -> int:
            report = run_checks(
                conn, load_inventory(conn, cat, "creek", ts), cat, "ecosystems",
                frozenset({name}) if budget else frozenset(),
                EvidenceClient(conn, http, ts, budget, 10),
            )
            if not budget:
                assert report["interrupted"] and report["requests"] == {}
            return report["observations_written"]

        def stored() -> tuple[str, int | None, str, str]:
            return tuple(conn.execute(
                "SELECT o.check_state, o.stale_at, o.fact_json, "
                "json_extract(x.summary_json,'$.domains.ecosystem_requires.fact_state') "
                "FROM observations o JOIN package_projection x USING(pkg_id) WHERE o.domain=?",
                (domain,),
            ).fetchone())

        expected_expiry = now + (7 * 86400 if name == "go-getopt" else 21600)
        commit_package_batch(conn, observations=[comparison(old)], now=now)
        assert poll(now, 5) >= 1
        check, expiry, payload, _ = stored()
        assert (check, expiry, json.loads(payload)["candidate"]) == ("ok", expected_expiry, latest)
        assert poll(now + 60, 0) == 0  # Candidate lease expiry alone is not an upgrade.
        with TestClient(create_app(db_path=db, catalog=cat, clock=lambda: now + 60)) as client:
            rows = client.get("/api/v1/status?stream=creek").raise_for_status().json()["domains"]
            assert next(r for r in rows if r["domain"] == domain)["stale"] == 0
            detail = client.get(f"/api/v1/packages/{name}?stream=creek").raise_for_status().json()
            assert detail["monitoring"][domain]["historical"] is True
        # Renewing the same comparison does not rewrite remote evidence; read plane revives it.
        commit_package_batch(conn, observations=[comparison(old)], now=now + 60)
        assert poll(now + 60, 0) == 0
        assert stored()[:2] == ("ok", expected_expiry)
        with TestClient(create_app(db_path=db, catalog=cat, clock=lambda: now + 60)) as client:
            detail = client.get(f"/api/v1/packages/{name}?stream=creek").raise_for_status().json()
            assert detail["monitoring"][domain]["historical"] is False
        commit_package_batch(
            conn, now=now + 61,
            sources=[PackageSourceWrite("creek", name, spec_commit=_HEAD, packaged_version=latest)],
            observations=[_spec(name, latest, now), comparison(latest)],
        )
        assert poll(now + 61, 0) == (2 if name == "go-getopt" else 1)
        assert stored() == ("not_applicable", None, payload, "not_applicable")
        assert poll(now + 62, 0) == 0

        # Re-sampling a current release is an independent, non-renewable lease.
        assert poll(now + 63, 5) == 1
        state, until, sample, _ = stored()
        assert state == "ok" and until and json.loads(sample)["candidate"] is None
        assert poll(now + 64, 0) == 0
        commit_package_batch(
            conn, now=until,
            observations=[_spec(name, latest, until), _spec("cold", "1.0.0", until)],
        )
        assert poll(until, 0) == 1
        assert stored() == ("not_applicable", None, sample, "not_applicable")
    with TestClient(create_app(db_path=db, catalog=cat, clock=lambda: until + 1)) as client:
        rows = client.get("/api/v1/status?stream=creek").raise_for_status().json()["domains"]
        row = next(r for r in rows if r["domain"] == domain)
        assert (row["active"], row["stale"], row["not_applicable"]) == (0, 0, 1)


def test_removed_track_retires_each_owned_check_despite_unrelated_cold_keys(
    tmp_path: Path, fixture_catalog_dir: Path,
) -> None:
    cfg = copytree(fixture_catalog_dir, tmp_path / "cfg")
    with (cfg / "versions.toml").open("a", encoding="utf-8") as file:
        for name in ("demo", "cold"):
            file.write(
                f'\n{name} = {{source="go_proxy", '
                f'url="https://proxy.golang.org/example.org/{name}/@latest"}}\n'
            )
    packages: dict[str, str] = dict.fromkeys(("demo", "cold", _NAMES[0]), "1.0.0")
    db, _ = _publish(tmp_path, cfg, packages)
    cat = CatalogManager(cfg).current
    now = int(time.time())

    def serve(req: httpx2.Request) -> httpx2.Response:
        module, suffix = req.url.path.strip("/").split("/@v/")
        body = b"v1.0.0" if suffix == "list" else f"module {module}\ngo 1.22".encode()
        return httpx2.Response(200, stream=httpx2.ByteStream(body))

    with (
        closing(open_writer(db)) as conn,
        httpx2.Client(transport=httpx2.MockTransport(serve)) as http,
    ):
        def poll(scope: str, budget: int) -> int:
            result = run_checks(
                conn, load_inventory(conn, cat, "creek", now), cat, scope,
                frozenset({"demo", "cold"}) if budget else frozenset(),
                EvidenceClient(conn, http, now, budget, 10),
            )
            if not budget:
                assert result["interrupted"] and not result["requests"]
            return int(result["observations_written"])

        assert poll("ecosystems", 5) == 4
        now += 6 * 3600  # Both Go lists expire. Only demo loses its track.
        overlay = tmp_path / "remove.toml"
        overlay.write_text("[versions]\ndemo = false\n", encoding="utf-8")
        cat = CatalogManager(cfg, overlay).current
        sync_catalog_streams(conn, cat)
        commit_package_batch(
            conn, now=now,
            observations=[_spec(n, v, now) for n, v in packages.items()],
            publication=SpecInventory("creek", cat, _HEAD, _HEAD, frozenset(packages)),
        )

        # No Go identity remains. The two checks now have different owners.
        for scope, domain in (("ecosystems", "ecosystem_requires"), ("registry", "yanked")):
            assert poll(scope, 0) == 1 and poll(scope, 0) == 0
            rows = conn.execute(
                "SELECT json_extract(fact_json, '$.project'), check_state "
                "FROM observations WHERE domain=?", (domain,),
            )
            assert dict(rows) == {"example.org/demo": "not_applicable", "example.org/cold": "ok"}


def test_license_prioritizes_the_first_missing_release_not_a_retrying_crate(
    tmp_path: Path, fixture_catalog_dir: Path,
) -> None:
    cat = CatalogManager(fixture_catalog_dir).current
    db, _ = _publish(tmp_path, fixture_catalog_dir, {"a": "1.0.0", "z": "1.0.0"})
    now = int(time.time())
    calls: list[str] = []

    def serve(req: httpx2.Request) -> httpx2.Response:
        calls.append(req.url.path)
        if req.url.host == "crates.io":
            return httpx2.Response(503)
        info = {"name": "demo", "version": req.url.path.split("/")[-2],
                "license_expression": "MIT", "yanked": False}
        return httpx2.Response(200, stream=httpx2.ByteStream(json.dumps({"info": info}).encode()))

    with (
        closing(open_writer(db)) as conn,
        httpx2.Client(transport=httpx2.MockTransport(serve)) as http,
    ):
        def poll(ts: int) -> dict[str, Any]:
            inv = load_inventory(conn, cat, "creek", ts)
            for n, eco, project in (("a", "crates.io", "syn"), ("z", "PyPI", "demo")):
                e = inv.entries[n]
                s = replace(e.subject, ecosystem=eco, project=project, candidate="1.1.0")
                inv.entries[n] = replace(e, subject=s, candidate_deadline=now + 86400)
            return run_checks(
                conn, inv, cat, "license", frozenset(), EvidenceClient(conn, http, ts, 1, 5),
            )

        checked = now - 20999
        seed = EvidenceClient(conn, http, checked, 1, 5)
        seed("https://pypi.org/pypi/demo/1.0.0/json")
        commit_package_batch(conn, upstream_evidence=list(seed.writes.values()), now=checked)
        assert poll(now)["interrupted"]
        # The current release has only one second left. Do not prefetch it over a cold candidate.
        assert poll(now + 600)["outcomes"] == {"license:same": 1}
        assert calls == ["/pypi/demo/1.0.0/json", "/api/v1/crates/syn", "/pypi/demo/1.1.0/json"]


def test_revalidating_spec_revives_a_matching_finding_without_rewriting_it(
    tmp_path: Path, fixture_catalog_dir: Path,
) -> None:
    catalog = CatalogManager(fixture_catalog_dir).current
    db, _ = _publish(tmp_path, fixture_catalog_dir)
    with (
        closing(open_writer(db)) as conn,
        httpx2.Client(transport=httpx2.MockTransport(_expiry_reply)) as http,
    ):
        due = conn.execute(
            "SELECT min(stale_at) FROM observations WHERE domain='rpm_spec'"
        ).fetchone()[0]

        def poll(ts: int, budget: int) -> int:
            report = run_checks(
                conn, load_inventory(conn, catalog, "creek", ts), catalog, "registry",
                frozenset({_NAMES[0]}), EvidenceClient(conn, http, ts, budget, 10),
            )
            assert not report["interrupted"]
            return int(report["observations_written"])

        def active(ts: int) -> bool:
            signals = worklist_monitoring(conn, catalog, "creek", (_NAMES[0],), ts)
            return not signals[_NAMES[0]]["yanked"].historical

        assert poll(due - 1, 1) == 1
        assert active(due - 1) and not active(due)
        revision = read_meta_state(conn).revision
        assert poll(due, 0) == 0 and not active(due)
        assert read_meta_state(conn).revision == revision
        commit_package_batch(conn, observations=[_spec(_NAMES[0], "1.0.0", due)], now=due)
        assert active(due) and poll(due + 1, 0) == 0
        assert conn.execute(
            "SELECT stale_at FROM observations WHERE domain='yanked'"
        ).fetchone()[0] == due - 1 + 21600


@pytest.mark.parametrize("replace_source", [True, False])
def test_monitor_only_locks_for_publication(
    published: tuple[Path, list[str]], fixture_catalog_dir: Path,
    monkeypatch: pytest.MonkeyPatch, replace_source: bool,
) -> None:
    db, args = published
    catalog = CatalogManager(fixture_catalog_dir).current
    tick = int(time.time()) + 30
    calls = 0

    def serve(_: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        # Take the real writer from inside the probe, not a simulated lock flag.
        with (
            collection_writer(db, catalog, [catalog.streams["creek"]], status_only=True) as w,
            write_tx(w, now=tick),
        ):
            w.execute("UPDATE package_projection SET updated_at=?", (tick,))
            if replace_source:
                w.execute("UPDATE packages SET spec_commit=?", ("c" * 40,))
        body = b'{"name":"syn","vers":"1.0.0","yanked":true}'
        return httpx2.Response(200, stream=httpx2.ByteStream(body))

    def mock(timeout: float) -> httpx2.Client:
        return httpx2.Client(transport=httpx2.MockTransport(serve), timeout=timeout)

    monkeypatch.setattr("lookout.kernel.http.open_client", mock)
    rc = main(["monitor", *args, "--check", "registry", "--package", _NAMES[0]])
    assert calls == 1
    assert rc == (75 if replace_source else 0)
    with closing(open_reader(db)) as r:
        assert read_meta_state(r).updated_at == tick
        assert r.execute("SELECT min(updated_at) FROM package_projection").fetchone()[0] == tick
        for table, domain in (("observations", "yanked"), ("upstream_evidence", "monitor_http")):
            count = r.execute(f"SELECT count(*) FROM {table} WHERE domain=?", (domain,))
            assert count.fetchone()[0] == int(not replace_source)


@pytest.mark.parametrize(("names", "failed", "calls", "successes"), [
    ("abcde", "c", "abccde", "abde"),
    ("abbcd", "abcd", "aabbcc", ""),
    ("abcdef", "abde", "aabbcddeef", "cf"),
])
def test_transport_streak_counts_distinct_resources_not_attempts(
    tmp_path: Path,
    names: str, failed: str, calls: str, successes: str,
) -> None:
    sent: list[str] = []

    def reply(req: httpx2.Request) -> httpx2.Response:
        sent.append(req.url.path[-1])
        if sent[-1] in failed:
            raise httpx2.ReadTimeout("private diagnostic", request=req)
        return _expiry_reply(req)

    with (
        closing(open_writer(tmp_path / "http.db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as client,
    ):
        read = EvidenceClient(conn, client, 100, 10, 30)
        ok: list[str] = []
        for name in names:
            try:
                read("https://index.crates.io/" + name)
            except BudgetReached:
                continue
            ok.append(name)
        assert ("".join(sent), "".join(ok), read.remaining) == (calls, successes, 10 - len(calls))
        commit_package_batch(conn, upstream_evidence=tuple(read.writes.values()), now=100)
        replay = EvidenceClient(conn, client, 699, 1, 10)
        with pytest.raises(BudgetReached):
            replay("https://index.crates.io/" + failed[0])
        assert replay.remaining == 1 and not replay.writes


def test_retry_is_charged_and_never_replays_post(
    tmp_path: Path,
) -> None:
    calls: list[str] = []

    def reply(req: httpx2.Request) -> httpx2.Response:
        calls.append(req.method)
        if len(calls) != 2:
            raise ConnectionResetError
        return _expiry_reply(req)

    with (
        closing(open_writer(tmp_path / "http.db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as client,
    ):
        read = EvidenceClient(conn, client, 100, 5, 30)
        assert read("https://index.crates.io/syn")
        with pytest.raises(BudgetReached):
            read("https://api.osv.dev/v1/querybatch", body={"queries": []})
        assert calls == ["GET", "GET", "POST"] and read.remaining == 2
        assert [w.error for w in read.writes.values()] == [None, "Transport failure"]


def test_early_refresh_needs_spare_capacity_and_never_extends_an_offline_lease(
    tmp_path: Path,
) -> None:
    url = "https://index.crates.io/3/s/syn"
    with (
        closing(open_writer(tmp_path / "http.db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(_expiry_reply)) as http,
    ):
        seed = EvidenceClient(conn, http, 100, 1, 30)
        raw = seed(url)
        commit_package_batch(conn, upstream_evidence=tuple(seed.writes.values()), now=100)
        end = 100 + 21600
        for tick, budget, renewed in (
            (end - 3601, 1, False), (end - 1, 0, False), (end - 1, 1, True),
        ):
            read = EvidenceClient(conn, http, tick, budget, 30)
            read.refresh_order({url})
            assert read(url) == raw
            assert bool(read.sent) is renewed
            assert read.deadline == (tick + 21600 if renewed else end)
        with pytest.raises(BudgetReached):
            EvidenceClient(conn, http, end, 0, 30)(url)


@pytest.mark.parametrize("prior", ["older", "cooldown", "absent"])
def test_new_pypi_profile_supersedes_direct_cache_and_gets_an_early_slot(
    tmp_path: Path, prior: str,
) -> None:
    url = "https://pypi.org/pypi/demo/1/json"
    data = {"info": {"name": "demo", "version": "1"}, "urls": [{"yanked": True}]}

    def reply(request: httpx2.Request) -> httpx2.Response:
        assert "if-none-match" not in request.headers
        return httpx2.Response(200, stream=httpx2.ByteStream(json.dumps(data).encode()))

    with (
        closing(open_writer(tmp_path / "db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as http,
    ):
        if prior != "absent":
            key = resource_key("pypi.org", url)
            old = (
                UpstreamEvidenceWrite.failed(
                    domain="monitor_http", subject_key=key, input_fingerprint=key,
                    next_due_at=700, stale_after_sec=21600, error="Provider unavailable",
                )
                if prior == "cooldown"
                else UpstreamEvidenceWrite.fresh(
                    domain="monitor_http", subject_key=key, input_fingerprint=key,
                    next_due_at=21700, stale_after_sec=21600, etag='"old"',
                    evidence_json=json.dumps('{"urls":[{"yanked":false}]}'),
                )
            )
            commit_package_batch(conn, upstream_evidence=[old], now=100)
        release = fetch_pypi_release_requirements(http, "demo", "1").release
        assert release
        new = UpstreamEvidenceWrite.fresh(
            domain="upstream_requirements", subject_key=pypi_subject_key("demo", "1"),
            input_fingerprint="release", next_due_at=90000, stale_after_sec=90000,
            evidence_json=encode_release_requirements(release), etag='"borrowed"',
        )
        commit_package_batch(conn, upstream_evidence=[new], now=200)
        offline = EvidenceClient(conn, http, 201, 0, 10)
        assert json.loads(offline(url))["urls"][0]["yanked"] is True
        assert not offline.writes and offline.deadline == 21800

        early = EvidenceClient(conn, http, 21799, 1, 10)
        early.refresh_order({url})
        early(url)
        assert early.sent == {"pypi.org": 1} and early.deadline == 43399


def test_go_signals_survive_independent_budget_stops(
    tmp_path: Path, fixture_catalog_dir: Path
) -> None:
    catalog = CatalogManager(fixture_catalog_dir).current
    db, _ = _publish(tmp_path, fixture_catalog_dir, {"demo": "1.0.0"})
    now = int(time.time())

    def reply(request: httpx2.Request) -> httpx2.Response:
        text = "module example.org/demo\ngo 1.22\nretract v1.0.0"
        if request.url.path.endswith("/list"):
            text = "v1.0.0\nv1.0.1"
        return httpx2.Response(200, stream=httpx2.ByteStream(text.encode()))

    with (
        closing(open_writer(db)) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as http,
    ):
        def poll(limit: int) -> dict[str, Any]:
            inv = load_inventory(conn, catalog, "creek", now)
            entry = inv.entries["demo"]
            subject = replace(
                entry.subject, ecosystem="Go", project="example.org/demo", candidate="1.0.1",
                versions={"go": "1.24.0"}, mappings={"go": "go"},
            )
            inv.entries["demo"] = replace(entry, subject=subject, candidate_deadline=now + 86400)
            return run_checks(
                conn, inv, catalog, "ecosystems", frozenset(),
                EvidenceClient(conn, http, now, limit, 10),
            )

        partial = poll(2)
        assert partial["interrupted"] and partial["outcomes"] == {"yanked:yanked": 1}
        assert partial["observations_written"] == 1
        assert poll(1)["outcomes"] == {"yanked:yanked": 1, "ecosystem_requires:compatible": 1}
        key = resource_key("proxy.golang.org", "https://proxy.golang.org/example.org/demo/@v/list")
        conn.execute("DELETE FROM upstream_evidence WHERE subject_key=?", (key,))
        cached = poll(0)
        assert cached["interrupted"] and cached["outcomes"] == {"ecosystem_requires:compatible": 1}
        assert cached["observations_written"] == 0


def test_github_scan_contract_and_explicit_token(
    published: tuple[Path, list[str]], capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scripts.shadow_soak import GitHubRun

    db, args = published
    secret = db.with_name("monitor.token")
    secret.write_text("test-only-value\n", encoding="ascii")
    secret.chmod(0o600)
    cmd = ["monitor", *args, "--github-token-file", str(secret), "--summary", "--check"]

    def reply(req: httpx2.Request) -> httpx2.Response:
        assert req.headers["Authorization"] == "Bearer test-only-value"
        return httpx2.Response(200, stream=httpx2.ByteStream(b"[]"))

    real = httpx2.Client

    def client(**kw: Any) -> httpx2.Client:
        return real(transport=httpx2.MockTransport(reply), **kw)

    monkeypatch.setattr(httpx2, "Client", client)
    assert main([*cmd, "security"]) == 2
    assert main([*cmd, "github", "--package", _NAMES[0]]) == 0
    sample = GitHubRun.model_validate_json(capsys.readouterr().out, strict=True)
    assert not sample.github_full_scope
    assert main([*cmd, "github"]) == 0
    out = capsys.readouterr().out
    full = GitHubRun.model_validate_json(out, strict=True)
    assert full.github_full_scope and full.github_complete
    assert full.github_pages_at == sample.github_pages_at and "review" not in json.loads(out)
    assert "test-only-value" not in out
    secret.chmod(0o644)
    assert main([*cmd, "github"]) == 2
    assert "test-only-value" not in capsys.readouterr().err


def test_github_credentials_do_not_follow_other_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def reply(req: httpx2.Request) -> httpx2.Response:
        if req.url.path.endswith("/files"):
            assert req.headers["Authorization"] == "Bearer test-only"
            return httpx2.Response(302, headers={"Location": "https://pypi.org/redirect"})
        assert req.url.path != "/redirect" and "Authorization" not in req.headers
        return httpx2.Response(200, stream=httpx2.ByteStream(b"[]"))

    monkeypatch.setattr("lookout.domains.monitoring.collector.http._SPACING", {})
    with (
        closing(open_writer(tmp_path / "db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply), follow_redirects=True) as http,
    ):
        read = EvidenceClient(conn, http, 100, 3, 5, github_token=SecretToken("test-only"))
        with pytest.raises(FetchError):
            read("https://api.github.com/repos/org/name/pulls/2/files")
        assert read("https://pypi.org/pypi/foo/1/json") == b"[]"
        assert read("https://api.github.com/other") == b"[]"
        assert "test-only" not in repr(read.writes)


def _reviewed(name: str) -> Subject:
    return Subject(name, "1", monitors={"security": {"vendor": "demo", "product": name}})


@pytest.mark.parametrize(("budget", "stop"), [(2, BudgetReached), (3, ProbeDeferred)])
def test_nvd_local_slot_miss_leaves_osv_its_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, budget: int, stop: type[BudgetReached],
) -> None:
    nvd = "services.nvd.nist.gov"
    monkeypatch.setattr("lookout.domains.monitoring.collector.http._SPACING", {nvd: 120})

    def reply(req: httpx2.Request) -> httpx2.Response:
        data = (
            b'{"totalResults":0,"startIndex":0,"vulnerabilities":[]}'
            if req.url.host == nvd else b'{"results":[{}]}'
        )
        return httpx2.Response(200, stream=httpx2.ByteStream(data))

    subjects = [_reviewed("a"), _reviewed("b"), Subject("c", "1", "PyPI", "c")]
    with (
        closing(open_writer(tmp_path / "db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as http,
    ):
        read = EvidenceClient(conn, http, 100, budget, 30)
        findings: dict[str, Finding] = {}
        with pytest.raises(stop) as caught:
            for name, result in advisory.scan(
                subjects, read, refresh_order=read.refresh_order, slot_ready=read.slot_ready,
            ):
                findings[name] = result
        assert type(caught.value) is stop
        assert read.sent == {nvd: 1, "api.osv.dev": 1}
        assert set(findings) == {"a", "c"}
        assert all(r.state == "no_match" for r in findings.values())


def test_nvd_early_slot_prefers_oldest_and_never_renews_on_failure(tmp_path: Path) -> None:
    def reply(req: httpx2.Request) -> httpx2.Response:
        if req.headers.get("If-None-Match") == '"old"':
            return httpx2.Response(503)
        body = b'{"totalResults":0,"startIndex":0,"vulnerabilities":[]}'
        return httpx2.Response(200, headers={"ETag": '"old"'}, stream=httpx2.ByteStream(body))

    with (
        closing(open_writer(tmp_path / "db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as http,
    ):
        subjects = [_reviewed("later"), _reviewed("earlier")]

        def poll(t: int, batch: list[Subject], budget: int = 1) -> EvidenceClient:
            read = EvidenceClient(conn, http, t, budget, 30)
            try:
                list(advisory.scan(batch, read, refresh_order=read.refresh_order))
            finally:
                if read.writes:
                    commit_package_batch(conn, upstream_evidence=tuple(read.writes.values()), now=t)
            return read

        poll(100, subjects[1:])
        poll(200, subjects[:1])
        assert not poll(21700 - 1, subjects, 0).sent
        with pytest.raises(ProbeDeferred):
            poll(21700 - 1, subjects)
        rows = conn.execute(
            "SELECT checked_at, stale_at, check_state FROM upstream_evidence ORDER BY checked_at"
        )
        assert [tuple(row) for row in rows] == [(100, 21700, "degraded"), (200, 21800, "ok")]


def test_due_nvd_then_osv_then_early_nvd(tmp_path: Path) -> None:
    def reply(req: httpx2.Request) -> httpx2.Response:
        if req.url.host == "api.osv.dev":
            return httpx2.Response(200, stream=httpx2.ByteStream(b'{"results":[{}]}'))
        if "If-None-Match" in req.headers:
            return httpx2.Response(304)
        body = b'{"totalResults":0,"startIndex":0,"vulnerabilities":[]}'
        return httpx2.Response(200, headers={"ETag": '"ok"'}, stream=httpx2.ByteStream(body))

    with (
        closing(open_writer(tmp_path / "db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as http,
    ):
        def tick(t: int, *subjects: Subject) -> list[str]:
            read = EvidenceClient(conn, http, t, 1, 30)
            with suppress(BudgetReached):
                list(advisory.scan(subjects, read, refresh_order=read.refresh_order))
            commit_package_batch(conn, upstream_evidence=tuple(read.writes.values()), now=t)
            return list(read.renewed)

        nvd = "services.nvd.nist.gov"
        older, newer = _reviewed("old"), _reviewed("new")
        assert tick(100, older) == tick(200, newer) == [nvd]
        work = newer, older, Subject("lib", "1", "PyPI", "lib")
        assert tick(21701, *work) == [nvd]
        assert tick(21702, *work) == ["api.osv.dev"]
        assert tick(21703, *work) == [nvd]
        assert [r[0] for r in conn.execute(
            "SELECT checked_at FROM upstream_evidence WHERE etag IS NOT NULL ORDER BY 1"
        )] == [21701, 21703]
