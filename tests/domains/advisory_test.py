# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Offline tests of registry identity, result attribution and calendar boundaries."""

import json
from collections import deque
from datetime import date
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from lookout.domains.monitoring import advisory, lifecycle
from lookout.domains.monitoring.models import (
    AdvisoryEvidence,
    BudgetReached,
    FetchError,
    Finding,
    FixEvent,
    ProbeDeferred,
    Subject,
    is_advisory_url,
)

_OSV = "https://api.osv.dev/v1"
_SUMMARY = {"id": "PYSEC-2026-17", "modified": "2026-09-22T11:00:00.000001Z"}
_CVE = "CVE-2026-0017"


class Replay:
    def __init__(self, *responses: Any):
        self.responses = deque(responses)
        self.calls: list[tuple[str, dict[str, Any] | None]] = []

        self.owners: list[set[str]] = []

    def for_signals(self, *signals: tuple[str, str]) -> Replay:
        self.owners.append({name for name, _ in signals})
        return self

    def __call__(self, url: str, *, body: dict[str, Any] | None = None, ttl: int = 21600) -> bytes:
        self.calls.append((url, body))
        data = self.responses.popleft()
        if isinstance(data, BudgetReached):
            raise data
        if data is None:
            raise FetchError("private content")
        return json.dumps(data).encode()


def _check(subjects: list[Subject], fetch: Replay) -> dict[str, Finding]:
    return dict(advisory.scan(subjects, fetch))


def test_advisory_pagination_preserves_owners_and_local_context() -> None:
    project = {"ecosystem": "PyPI", "name": "a"}
    fetch = Replay(
        {"results": [{"next_page_token": "a2"}, {}]},
        {"results": [{"vulns": [_SUMMARY]}]},
        {**_SUMMARY, "aliases": [_CVE], "modified": "2026-09-22T11:00:00.000001502Z"},
    )
    findings = _check(
        [
            Subject("other", "2.0", "PyPI", "b"),
            Subject("copy", "1.0", "PyPI", "a", "2.0"),
            Subject("demo", "1.0", "PyPI", "a", cves=(_CVE,)),
        ],
        fetch,
    )
    assert len(fetch.calls) == 3
    assert fetch.owners == [{"copy", "demo", "other"}, {"copy", "demo"}, {"copy", "demo"}]
    assert fetch.calls[1] == (
        f"{_OSV}/querybatch",
        {"queries": [{"package": project, "version": "1.0", "page_token": "a2"}]},
    )
    assert findings["other"].state == "no_match"
    assert findings["demo"].state == findings["copy"].state == "advisory"
    assert findings["demo"].advisory_ids == (_CVE, _SUMMARY["id"])
    assert _CVE in findings["demo"].details[-1] and _CVE not in findings["copy"].details[-1]


def test_incomplete_or_inconsistent_advisory_responses_are_not_clean() -> None:
    pkg = Subject("one", "0.8.1", "crates.io", "other_name")
    malformed: list[Any] = [None, {"results": []}, {"results": [{"fail": "private content"}]}]
    for bad in malformed:
        finding = _check([pkg], Replay(bad))["one"]
        assert finding.state == "error" and "private" not in finding.summary
    token = {"next_page_token": "b"}
    result = _check(
        [pkg, Subject("two", "1.2.0", "crates.io", "z")],
        Replay({"results": [token, {}]}, {"results": [token]}),
    )
    assert result["one"].state == "error" and result["two"].state == "no_match"


def test_changed_detail_cannot_supply_aliases_or_hide_a_batch_hit() -> None:
    pkg = Subject("one", "0.8.1", "PyPI", "other-name")
    page = {"results": [{"vulns": [_SUMMARY]}]}
    for detail in (
        None,
        {**_SUMMARY, "id": "other"},
        {
            **_SUMMARY,
            "modified": "2025-12-20T00:00:00Z",
            "aliases": [_CVE],
            "references": [{"url": "https://example.org/outdated"}],
        },
    ):
        finding = _check([pkg], Replay(page, detail))["one"]
        assert finding.advisory_ids == (_SUMMARY["id"],)
        assert finding.advisories == (
            AdvisoryEvidence(_SUMMARY["id"], "https://osv.dev/vulnerability/PYSEC-2026-17"),
        )
        assert "could not be verified" in finding.details[-1]
    withdrawn = {**_SUMMARY, "withdrawn": "2026-12-21T00:00:00Z"}
    assert _check([pkg], Replay(page, withdrawn))["one"].state == "no_match"


def test_fix_is_attributed_to_one_advisory_package_and_release_interval() -> None:
    pkg = Subject("one", "2.0rc2", "PyPI", "some-package")
    project = {"ecosystem": "PyPI", "name": "Some_Package"}
    events = [
        {"introduced": "0"},
        {"fixed": "2.0rc1"},
        {"fixed": "2.0"},
        {"introduced": "2.0rc2"},
    ]
    span = {"type": "ECOSYSTEM", "events": events}
    unrelated = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9"}]}
    other = {"id": "OTHER-2026-1", "modified": _SUMMARY["modified"]}
    fetch = Replay(
        {"results": [{"vulns": [_SUMMARY, other]}]},
        {
            **_SUMMARY,
            "aliases": [_CVE],
            "affected": [
                {"package": {**project, "name": "other"}, "ranges": [unrelated]},
                {"package": {**project, "ecosystem": "npm"}, "ranges": [unrelated]},
                {
                    "package": project,
                    "ranges": [
                        span,
                        span,
                        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0rc2"}]},
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"last_affected": "9"}],
                        },
                        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"limit": "9"}]},
                        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "bad"}]},
                    ],
                },
            ],
            "references": [
                {"url": url, "type": "FIX" if url.endswith("4") else "WEB"}
                for url in (
                    "http://example.com",
                    "javascript:alert(1)",
                    "https://user@host.tld",
                    "https://example.org/1",
                    "https://example.org/1",
                    "https://example.org/2",
                    "https://example.org/3",
                    "https://example.org/4",
                )
            ],
        },
        other,
    )
    result = _check([pkg], fetch)["one"]
    assert len(fetch.calls) == 3
    assert result.advisories == (
        AdvisoryEvidence(other["id"], "https://osv.dev/vulnerability/OTHER-2026-1"),
        AdvisoryEvidence(
            _SUMMARY["id"],
            "https://osv.dev/vulnerability/PYSEC-2026-17",
            ("https://example.org/4", "https://example.org/1", "https://example.org/2"),
            (FixEvent("ECOSYSTEM", "2.0rc2", "2.0"),),
        ),
    )
    for bad in (
        "https://example.org\\@example.net",
        "https://example.org/\n",
        "https://127.0.0.1/",
        "https://dev.localhost/",
        "https://example.org/" + "a" * 2048,
    ):
        assert not is_advisory_url(bad)


def test_semver_and_git_ranges_do_not_exchange_version_or_repository_evidence() -> None:
    repo = "https://github.com/org/pkg"
    project = {"ecosystem": "Go", "name": "github.com/org/pkg"}
    release = Subject("module", "v1.8.0", "Go", project["name"])
    commit = "c" * 40
    source = Subject("snapshot", "0+git", source_commit=commit, source_repository=repo)
    fork = Subject("fork", "0+git", source_commit=commit, source_repository=repo + "2")
    version_range = {
        "type": "SEMVER",
        "events": [{"introduced": "1.7.0"}, {"fixed": "1.10.0"}],
    }
    git_range = {
        "type": "GIT",
        "repo": repo + ".git",
        "events": [{"introduced": "0"}, {"fixed": "a" * 40}],
    }
    detail = {
        **_SUMMARY,
        "affected": [
            {"package": project, "ranges": [version_range]},
            {"ranges": [git_range, {**git_range, "repo": repo + "-other"}]},
        ],
    }
    page = {"vulns": [_SUMMARY]}
    fetch = Replay({"results": [page, page]}, detail, detail)
    results = _check([source, release, fork], fetch)
    by_name = {k: v.advisories[0].fixed_events for k, v in results.items() if v.advisories}
    assert by_name == {
        "module": (FixEvent("SEMVER", "1.7.0", "1.10.0"),),
        "snapshot": (FixEvent("GIT", "0", "a" * 40, repo),),
        "fork": (),
    }
    ambiguous = {**detail, "affected": [{"ranges": [git_range, git_range]}]}
    result = _check([source], Replay({"results": [page]}, ambiguous))["snapshot"]
    assert result.advisories and not result.advisories[0].fixed_events


def test_no_inferred_public_release_for_a_snapshot_or_disabled_monitor() -> None:
    commit = "0123456789" * 4
    fetch = Replay({"results": [{}]})
    result = _check(
        [
            Subject("a", "1+local", "PyPI", "a"),
            Subject("b", "0+git", "Go", "example.com/b", source_commit=commit),
            Subject("c", "1.2", "PyPI", "c", disabled=frozenset({"security"})),
        ],
        fetch,
    )
    assert result["a"].state == "unknown" and "c" not in result
    assert result["b"].state == "no_match" and "repository" in result["b"].summary
    assert fetch.calls == [(f"{_OSV}/querybatch", {"queries": [{"commit": commit}]})]


def test_cpe_requires_explicit_provider_match_and_complete_pages() -> None:
    rule = {"security": {"vendor": "demo", "product": "pkg", "part": "o"}}
    pkg = Subject("kernel", "1.1", monitors=rule)
    assert (
        _check([Subject("kernel", "1.1+git", monitors=rule)], Replay())["kernel"].state
        == "unknown"
    )
    match = {"vulnerable": True, "criteria": "cpe:2.3:o:demo:pkg:*:*:*:*:*:*:*:*"}
    node = {"nodes": [{"cpeMatch": [match]}]}
    entry = {
        "id": _CVE,
        "vulnStatus": "Analyzed",
        "configurations": [node],
        "references": [{"url": "https://vendor.example/fix"}],
    }
    page = {"totalResults": 1, "startIndex": 0, "vulnerabilities": [{"cve": entry}]}
    fetch = Replay(page)
    finding = _check([pkg], fetch)["kernel"]
    assert finding.advisory_ids == (_CVE,)
    assert finding.advisories == (
        AdvisoryEvidence(
            _CVE, f"https://nvd.nist.gov/vuln/detail/{_CVE}", ("https://vendor.example/fix",)
        ),
    )
    assert len(fetch.calls) == 1
    params = parse_qs(urlsplit(fetch.calls[0][0]).query, keep_blank_values=True)
    assert params["cpeName"] == ["cpe:2.3:o:demo:pkg:1.1:*:*:*:*:*:*:*"]
    assert "isVulnerable" in params
    assert _check([pkg], Replay({**page, "startIndex": 1}))["kernel"].state == "error"
    match["vulnerable"] = False
    assert _check([pkg], Replay(page))["kernel"].state == "error"


def test_lifecycle_resolves_by_local_date_and_rejects_ambiguous_mapping() -> None:
    name = "gorilla"
    package = Subject("demo", "1.2.4", "Go", "github.com/gorilla/mux")
    row = {"identifier": "pkg:golang/github.com/gorilla/mux", "product": {"name": name}}
    index = {"result": [row], "total": 1}
    cycle = {"name": "1.2", "latest": {"name": "1.2.9"}, "isEol": False, "eolFrom": "2027-01-02"}
    calendar = {"result": {"name": name, "releases": [cycle]}}
    for day, expected in [(1, "not_eol"), (2, "eol")]:
        result = lifecycle.check(package, Replay(index, calendar), date(2027, 1, day))
        assert result and result.state == expected
    today = date(2027, 1, 2)
    ambiguous = {"result": [row, {**row, "product": {"name": "another"}}]}
    result = lifecycle.check(package, Replay(ambiguous), today)
    assert result and result.state == "unknown"
    two = {"result": {"name": name, "releases": [cycle, {**cycle, "name": "1"}]}}
    result = lifecycle.check(package, Replay(index, two), today)
    assert result and result.state == "unknown"
    explicit = Subject("demo", "1.2.4", monitors={"eol": {"product": name, "cycle_parts": 2}})
    result = lifecycle.check(explicit, Replay(two), today)
    assert result and result.state == "eol"
    result = lifecycle.check(
        explicit, Replay({"result": {"name": "other", "releases": [cycle]}}), today
    )
    assert result and result.state == "error"


def test_git_tag_key_and_kev_prioritization_are_independent_of_build_diagnosis() -> None:
    repo = "https://github.com/org/project"
    pkg = Subject("app", "v1.2", "GIT", repo, rpm_version="1.2")
    fetch = Replay({"results": [{"vulns": [_SUMMARY]}]}, {**_SUMMARY, "aliases": [_CVE]})
    findings = _check([pkg], fetch)
    assert findings["app"].query == ("GIT", repo, "v1.2")
    assert fetch.calls[0][1] == {
        "queries": [{"package": {"ecosystem": "GIT", "name": repo}, "version": "v1.2"}]
    }
    rows = [dict(cveID=_CVE, vendorProject="org", product="demo", dateAdded="2026-01-01")]
    catalog = dict(catalogVersion="1", count=1, vulnerabilities=rows)
    feed = Replay(catalog)
    ranked = advisory.prioritize(findings | {"copy": findings["app"]}, feed)
    assert len(feed.calls) == 1
    assert ranked["copy"].kev_ids == ranked["app"].kev_ids == (_CVE,)
    assert ranked["app"].state == "advisory"
    assert advisory.prioritize(findings, Replay(None)) == findings
    assert advisory.prioritize(findings, Replay(catalog | {"count": 2})) == findings

    assert advisory.prioritize(findings, Replay(BudgetReached()))["app"].kev_ids is None
    clean = _check([pkg], Replay({"results": [{}]}))
    assert advisory.prioritize(clean, Replay()) == clean


def test_nvd_cooldown_does_not_discard_an_independent_osv_batch() -> None:
    replay = Replay(ProbeDeferred("NVD cooldown"), {"results": [{}]})
    rpm = Subject("kernel", "1.1", monitors={"security": {"vendor": "demo", "product": "pkg"}})
    work = advisory.scan([rpm, Subject("lib", "1.0", "PyPI", "lib")], replay)
    name, result = next(work)
    assert name == "lib" and result.state == "no_match"
    with pytest.raises(ProbeDeferred, match="NVD cooldown"):
        next(work)


def test_due_nvd_spacing_is_available_to_multiple_osv_batches() -> None:
    page: dict[str, object] = {"totalResults": 0, "startIndex": 0, "vulnerabilities": []}
    replay = Replay(page, {"results": [{}] * 128}, {"results": [{}]}, page)
    rpms = [
        Subject(n, "1", monitors={"security": {"vendor": "demo", "product": n}})
        for n in ("first", "second")
    ]
    libs = [Subject(f"lib{i}", "1", "PyPI", f"lib{i}") for i in range(129)]
    slots = iter((True, False))
    results = dict(advisory.scan(rpms + libs, replay, slot_ready=lambda _: next(slots)))
    assert len(results) == 131 and all(f.state == "no_match" for f in results.values())
    assert [urlsplit(url).hostname for url, _ in replay.calls] == [
        "services.nvd.nist.gov", "api.osv.dev", "api.osv.dev", "services.nvd.nist.gov",
    ]
