# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Offline protocol examples for source-scoped Go and CPAN checks."""

import json
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx2
import pytest

from lookout.domains.monitoring.collector.http import EvidenceClient
from lookout.domains.monitoring.ecosystems import check_many, poll_order
from lookout.domains.monitoring.models import BudgetReached, FetchError, FetchNotFound, Subject
from lookout.kernel import commit_package_batch, open_writer

_BASE = "https://proxy.golang.org/example.com/!lib/@v/"
_GO = Subject(
    "pkg",
    "1.2.0",
    "Go",
    "example.com/Lib",
    candidate="1.3.0",
    versions={"compiler": "1.22.1"},
    mappings={"go": "compiler"},
)
_PERL = Subject("perl-x", "2.4", "CPAN", "X", candidate="2.5", versions={"perl": "5.32.0"})


def test_one_slot_rotates_across_ecosystems_without_reordering_peers() -> None:
    go = [replace(_GO, name=n) for n in ("go-z", "go-a", "go-b")]
    skipped = replace(_PERL, candidate=None, name="provider")
    subjects = [*go, skipped, _PERL]
    # A current-only provider can supply evidence without taking a polling slot.
    assert poll_order(subjects, 435, explicit=False) == [go[0], _PERL, *go[1:]]
    assert poll_order(subjects, 1036, explicit=False) == [_PERL, *go]
    assert poll_order(subjects, 1036, explicit=True) == [skipped, go[0], _PERL, *go[1:]]


class _Fixture:
    def __init__(self, records: dict[str, str]) -> None:
        self.records = records
        self.asked: list[str] = []

    def for_signals(self, *signals: tuple[str, str]) -> _Fixture:
        return self

    def __call__(self, url: str, *, body: dict[str, Any] | None = None, ttl: int = 21600) -> bytes:
        if body is not None:
            assert url == "https://fastapi.metacpan.org/v1/release/_search"
            terms = body["query"]["bool"]["filter"]
            assert terms[2]["term"]["authorized"] is True
            url = terms[0]["term"]["distribution"] + "@" + terms[1]["term"]["version"]
        self.asked.append(url)
        if url not in self.records:
            raise FetchError("private detail")
        return self.records[url].encode()


def _release(project: str, version: str, **metadata: object) -> str:
    record = {
        "authorized": True,
        "distribution": project,
        "version": version,
        "metadata": {"meta-spec": {"version": "2"}, "dynamic_config": False, **metadata},
    }
    return json.dumps({"hits": {"hits": [{"_source": record}]}})


def test_go_declarations_are_independent_of_toolchain_and_latest() -> None:
    fixture = _Fixture(
        {
            _BASE + "list": "v1.2.0\nv1.3.0\nv1.4.0\nv1.5.0-rc.1",
            _BASE
            + "v1.4.0.mod": "module example.com/Lib\nretract (\n [v1.0.0,v1.2.0]\n v1.4.0\n)\n",
            _BASE + "v1.2.0.mod": "module example.com/Lib\ngo 1.21\n",
            _BASE + "v1.3.0.mod": 'module "example.com/Lib"\ngo 1.22.2\ntoolchain go1.25.0\n',
        }
    )
    yanked, floor = check_many([_GO], fixture)["pkg"]
    assert yanked.state == "yanked" and floor.state == "blocked"
    assert "current 1.2.0: compatible" in floor.summary
    fixture.records[_BASE + "v1.2.0.mod"] = "module example.com/Lib\ngo 1.22.2"
    assert "current 1.2.0: blocked" in check_many([_GO], fixture)["pkg"][1].summary
    ready = replace(_GO, versions={"compiler": "1.22.2"}, disabled=frozenset({"yanked"}))
    assert check_many([ready], fixture)["pkg"][0].state == "compatible"
    assert not any("@latest" in url for url in fixture.asked)


@pytest.mark.parametrize(
    "document",
    [
        "module example.com/Other\ngo 1.21",
        "module example.com/Lib\ntoolchain go1.22",
        "module example.com/Lib\ngo 1.21\ngo 1.22",
    ],
)
def test_bad_go_evidence_is_not_a_decision(document: str) -> None:
    fixture = _Fixture({_BASE + "v1.3.0.mod": document})
    withdrawal, minimum = check_many([_GO], fixture)["pkg"]
    assert withdrawal.state == "error" and minimum.state == "unknown"
    assert "private detail" not in withdrawal.summary


def test_go_sibling_uses_same_archive_and_strongest_floor() -> None:
    repo = "github.com/acme/libs"
    include = {"module": repo + "/child", "from_module": repo + "/parser", "path": "child"}
    subject = replace(
        _GO,
        project=repo,
        disabled=frozenset({"yanked"}),
        sources=("https://github.com/acme/libs/archive/refs/tags/parser/v0.1.0.tar.gz#/foo.tgz",),
        monitors={"upstream_requirements": {"go": {"include": (include,)}}},
    )
    base = "https://raw.githubusercontent.com/acme/libs/refs/tags/parser/v0.1.0/"
    fixture = _Fixture(
        {
            base + f"{part}/go.mod": f"module {repo}/{part}\ngo {version}"
            for part, version in (("parser", "1.21"), ("child", "1.23"))
        }
    )
    (floor,) = check_many([subject], fixture)["pkg"]
    assert (
        floor.state == "blocked"
        and "Current components" in floor.summary
        and len(floor.details) == 2
    )
    assert check_many([replace(subject, sources=())], fixture)["pkg"][0].state == "unknown"


def test_perl_module_version_is_not_the_owner_distribution_version() -> None:
    target = replace(_PERL, mappings={"cpanmodule.some.pkg": "owner"})
    owner = Subject("owner", "99.1", "CPAN", "Bundle")
    fixture = _Fixture(
        {
            "X@2.5": _release(
                "X",
                "2.5",
                prereqs={"runtime": {"requires": {"Some::Pkg": "v1.20.1", "perl": "5.010"}}},
            ),
            "Bundle@99.1": _release("Bundle", "99.1", provides={"Some::Pkg": {"version": "1.02"}}),
        }
    )
    result = check_many([target, owner], fixture, selected=frozenset({target.name}))
    assert set(result) == {target.name}
    assert result[target.name][0].state == "blocked"
    assert result[target.name][0].providers == (("owner", "99.1"), ("perl", "5.32.0"))
    verdict = result[target.name][0]
    assert verdict.bindings_current(target.mappings)
    assert not verdict.bindings_current({"cpanmodule.some.pkg": "other"})
    assert not verdict.bindings_current({**target.mappings, "perl": "perl-next"})
    assert "current 2.4: error" in verdict.summary
    fixture.records["X@2.4"] = _release(
        "X", "2.4", prereqs={"runtime": {"requires": {"Some::Pkg": "1.03"}}}
    )
    assert "current 2.4: blocked" in check_many([target, owner], fixture)[target.name][0].summary
    fixture.records["Bundle@99.1"] = _release("Bundle", "99.1")
    assert check_many([target, owner], fixture)[target.name][0].state == "unknown"
    fixture.records["Bundle@99.1"] = _release(
        "Bundle", "99.1", provides={"Some::Pkg": {"version": "1.020001"}}
    )
    assert check_many([target, owner], fixture)[target.name][0].state == "compatible"


def test_unverified_cpan_provider_does_not_mask_blocked_prerequisite() -> None:
    target = replace(_PERL, mappings={"cpanmodule.some.pkg": "owner"})
    owner = Subject("owner", "99.1", "CPAN", "Bundle")
    other = Subject("perl-other", "1.0", "CPAN", "Other-Mod")
    reqs = {"Some::Pkg": "v1.20.1", "Other::Mod": "1.0"}
    fixture = _Fixture(
        {
            "X@2.4": _release("X", "2.4", prereqs={"runtime": {"requires": reqs}}),
            "X@2.5": _release("X", "2.5", prereqs={"runtime": {"requires": reqs}}),
            "Bundle@99.1": _release("Bundle", "99.1", provides={"Some::Pkg": {"version": "1.02"}}),
            "Other-Mod@1.0": '{"hits":{"hits":[]}}',
        }
    )
    (blocked,) = check_many([target, owner, other], fixture, selected=frozenset({target.name}))[
        target.name
    ]
    assert blocked.state == "blocked"
    assert blocked.providers == (("owner", "99.1"), ("perl-other", "1.0"))
    assert not blocked.bindings_current({**target.mappings, "cpanmodule.other.mod": "new"})
    assert any("Other::Mod requires 1.0: unknown (unknown)" in d for d in blocked.details)
    fixture.records["Bundle@99.1"] = _release(
        "Bundle", "99.1", provides={"Some::Pkg": {"version": "1.020001"}}
    )
    (unknown,) = check_many([target, owner, other], fixture, selected=frozenset({target.name}))[
        target.name
    ]
    assert unknown.state == "unknown"


@pytest.mark.parametrize(
    "payload",
    [
        _release("X", "2.5", dynamic_config=True),
        _release("X", "2.5", prereqs={"runtime": {"conflicts": {"Foo": "0"}}}),
        _release("X", "2.4"),
        '{"hits":{"hits":[]}}',
    ],
)
def test_unverified_release_or_dynamic_declarations_are_unknown(payload: str) -> None:
    fixture = _Fixture({"X@2.5": payload})
    assert check_many([_PERL], fixture)[_PERL.name][0].state == "unknown"


def test_no_candidate_or_disabled_checks_do_not_fetch() -> None:
    fixture = _Fixture({})
    current = replace(_PERL, candidate=None)
    disabled = replace(_GO, disabled=frozenset({"yanked", "upstream_requirements"}))
    assert not any(check_many([current, disabled], fixture).values())
    assert fixture.asked == []
    scheduled = replace(current, monitors={"upstream_requirements": {"current": True}})
    for package, selection in ((scheduled, frozenset[str]()), (current, frozenset({current.name}))):
        assert check_many([package], fixture, selected=selection)[current.name][0].state == "error"
        assert fixture.asked == ["X@2.4"]
        fixture.asked.clear()


def test_go_contradictory_module_identity_suppresses_all_queries() -> None:
    item = replace(_GO, go_module="example.com/Other")
    fixture = _Fixture({})
    results = check_many([item], fixture)["pkg"]
    assert [m.state for m in results] == ["unknown", "unknown"]
    assert not fixture.asked


def test_candidate_fetch_error_does_not_discard_current_declarations() -> None:
    fixture = _Fixture(
        {"X@2.4": _release("X", "2.4", prereqs={"runtime": {"requires": {"perl": "5.030"}}})}
    )
    (candidate,) = check_many([_PERL], fixture)[_PERL.name]
    assert candidate.state == "error" and "current 2.4: compatible" in candidate.summary
    assert any("perl requires 5.030" in d for d in candidate.details)


@pytest.mark.parametrize("status", [404, 410])
def test_go_proxy_missing_major_is_short_lived_evidence(tmp_path: Path, status: int) -> None:
    item = replace(_GO, candidate="2.3.1", disabled=frozenset({"yanked"}))

    def reply(req: httpx2.Request) -> httpx2.Response:
        if str(req.url) == _BASE + "v1.2.0.mod":
            return httpx2.Response(
                200, stream=httpx2.ByteStream(b"module example.com/Lib\ngo 1.21\n")
            )
        assert str(req.url) == _BASE + "v2.3.1.mod"
        return httpx2.Response(status, content=b"private detail")

    with (
        closing(open_writer(tmp_path / "go.db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as http,
    ):
        fresh = EvidenceClient(conn, http, 100, 2, 10)
        (floor,) = check_many([item], fresh)["pkg"]
        assert floor.state == "unknown" and "current 1.2.0: compatible" in floor.summary
        assert f"HTTP {status}" in floor.details[-1] and "private detail" not in str(floor)
        assert fresh.expires("pkg", "ecosystem_requires") == 3700
        assert fresh.sent["proxy.golang.org"] == 2 and fresh.renewed["proxy.golang.org"] == 1
        assert all(w.kind == "fresh" for w in fresh.writes.values())
        assert check_many([item], fresh)["pkg"] == (floor,)
        commit_package_batch(conn, upstream_evidence=tuple(fresh.writes.values()), now=100)
        hot = EvidenceClient(conn, http, 3699, 0, 10)
        assert check_many([item], hot)["pkg"] == (floor,)
        assert hot.expires("pkg", "ecosystem_requires") == 3700
        with pytest.raises(BudgetReached):
            check_many([item], EvidenceClient(conn, http, 3700, 0, 10))


@pytest.mark.parametrize(
    ("module", "version", "failure"),
    [
        ("example.com/Lib", "2.3.1", FetchError("network")),
        ("example.com/Lib", "1.3.1", FetchNotFound("HTTP 404")),
        ("example.com/Lib/v2", "2.3.1", FetchNotFound("HTTP 404")),
        ("gopkg.in/Lib.v2", "2.3.1", FetchNotFound("HTTP 410")),
    ],
)
def test_go_unrelated_failures_are_still_errors(
    module: str, version: str, failure: FetchError
) -> None:
    class Missing(_Fixture):
        def __call__(self, url: str, **kwargs: Any) -> bytes:
            raise failure

    item = replace(_GO, project=module, candidate=version, disabled=frozenset({"yanked"}))
    assert check_many([item], Missing({}))["pkg"][0].state == "error"


def test_new_go_tag_can_retract_a_release_while_its_manifest_is_cached(tmp_path: Path) -> None:
    item = replace(_GO, candidate=None)
    tags = ["v1.2.0"]

    def reply(req: httpx2.Request) -> httpx2.Response:
        if req.url.path.endswith("/list"):
            body = "\n".join(tags)
        else:
            assert str(req.url) == _BASE + tags[-1] + ".mod"
            body = 'module "example.com/Lib"\ngo 1.21\n'
            if len(tags) > 1:
                body += "retract v1.2.0"
        return httpx2.Response(200, stream=httpx2.ByteStream(body.encode()))

    with (
        closing(open_writer(tmp_path / "go.db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as http,
    ):
        for elapsed, budget, state in [
            (0, 2, "available"),
            (21600, 1, "available"),
            (43200, 2, "yanked"),
        ]:
            if state == "yanked":
                tags.append("v1.3.0")
            client = EvidenceClient(conn, http, 100 + elapsed, budget, 10)
            result = check_many([item], client, selected=frozenset({"pkg"}))
            assert [r.state for r in result["pkg"]] == [state, "compatible"]
            assert client.expires("pkg", "yanked") == client.now + 21600
            assert client.expires("pkg", "ecosystem_requires") == 100 + 7 * 86400
            assert client.renewed == {"proxy.golang.org": budget}
            commit_package_batch(
                conn, upstream_evidence=tuple(client.writes.values()), now=client.now
            )


@pytest.mark.parametrize(
    ("document", "lease"),
    [
        ("module example.com/Lib\ngo 1.21", 7 * 86400),
        ("module example.com/lib\ngo 1.21", 3600),
        ("module example.com/Lib\nretract [v2.0.0,v1.0.0]", 3600),
        ("module example.com/Lib\ngo 1.20\ngo 1.21", 3600),
    ],
)
def test_proxy_304_does_not_promote_unverified_manifest(
    tmp_path: Path, document: str, lease: int
) -> None:
    item = replace(_GO, candidate=None, disabled=frozenset({"yanked"}))

    def reply(req: httpx2.Request) -> httpx2.Response:
        if "if-none-match" in req.headers:
            return httpx2.Response(304, headers={"etag": '"v1"'})
        return httpx2.Response(
            200, headers={"etag": '"v1"'}, stream=httpx2.ByteStream(document.encode())
        )

    with (
        closing(open_writer(tmp_path / "go.db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as http,
    ):
        for now, kind in [(100, "fresh"), (100 + lease, "revalidated")]:
            client = EvidenceClient(conn, http, now, 1, 10)
            check_many([item], client, selected=frozenset({"pkg"}))
            (write,) = client.writes.values()
            assert write.kind == kind and write.stale_after_sec == lease
            assert client.renewed == {"proxy.golang.org": 1}
            commit_package_batch(conn, upstream_evidence=(write,), now=now)
