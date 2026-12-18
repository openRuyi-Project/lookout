# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""No live registry, no production database: exercise the real publication boundary."""

import json
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx2
import pytest

from lookout.cli import main
from lookout.config import CatalogManager
from lookout.domains.monitoring.collector.http import BudgetReached, EvidenceClient, FetchError
from lookout.domains.rpm_spec.models import (
    DisabledCheck,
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
from lookout.kernel.projection import MonitorPoll, StalePublicationError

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
        buildsystem="cargo",
        go_module=None,
        sources=(SpecFileRef(0, f"https://static.crates.io/crates/syn/{version}/download"),),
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
    db = tmp_path / "catalog.db"
    overlay = tmp_path / "lookout.toml"
    overlay.write_text(f'[runtime]\ndb_path="{db.as_posix()}"\n', encoding="utf-8")
    now = int(time.time())
    catalog = CatalogManager(fixture_catalog_dir, overlay).current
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
    assert main(["explain", *args, "absent"]) == 2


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


def test_github_budget_resumes_and_only_complete_passes_retire_links(
    published: tuple[Path, list[str]],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db, args = published
    cmd = ["monitor", *args, "--check", "github", "--max-requests"]
    now = int(time.time())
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
    assert first["review"] == [{"package": _NAMES[0], "domain": "github", "state": "active"}]
    assert first["observations_written"] == 1
    now += 601  # The issue listing expired, but PR #1 has not changed.
    assert main([*cmd, "2"]) == 0
    resumed = json.loads(capsys.readouterr().out)
    assert resumed["github_complete"] and resumed["outcomes"] == {"github:active": 2}
    assert len(calls) == 4 and calls[-1].endswith("/pulls/2/files")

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
    assert json.loads(capsys.readouterr().out)["observations_written"] == 0
    with closing(open_reader(db)) as reader:
        links = reader.execute(
            "SELECT fact_json FROM observations WHERE domain='github' AND check_state='ok'"
        )
        assert {json.loads(row[0])["details"][0].rsplit("/", 1)[1] for row in links} == {"1", "2"}
    now += 601
    pulls.clear()
    assert main([*cmd, "1"]) == 0
    assert json.loads(capsys.readouterr().out)["observations_written"] == 2
