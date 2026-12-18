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

from lookout.domains.monitoring import advisory, lifecycle
from lookout.domains.monitoring.models import FetchError, Subject

_OSV = "https://api.osv.dev/v1"
_SUMMARY = {"id": "PYSEC-2026-17", "modified": "2026-09-22T11:00:00.000001Z"}
_CVE = "CVE-2026-0017"


class Replay:
    def __init__(self, *responses: Any):
        self.responses = deque(responses)
        self.calls: list[tuple[str, dict[str, Any] | None]] = []

    def __call__(self, url: str, *, body: dict[str, Any] | None = None, ttl: int = 21600) -> bytes:
        self.calls.append((url, body))
        data = self.responses.popleft()
        if data is None:
            raise FetchError("private content")
        return json.dumps(data).encode()


def test_advisory_pagination_preserves_owners_and_local_context() -> None:
    project = {"ecosystem": "PyPI", "name": "a"}
    fetch = Replay(
        {"results": [{"next_page_token": "a2"}, {}]},
        {"results": [{"vulns": [_SUMMARY]}]},
        {**_SUMMARY, "aliases": [_CVE], "modified": "2026-09-22T11:00:00.000001502Z"},
    )
    findings = advisory.check(
        [
            Subject("other", "2.0", "PyPI", "b"),
            Subject("copy", "1.0", "PyPI", "a", "2.0"),
            Subject("demo", "1.0", "PyPI", "a", cves=(_CVE,)),
        ],
        fetch,
    )
    assert len(fetch.calls) == 3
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
        finding = advisory.check([pkg], Replay(bad))["one"]
        assert finding.state == "error" and "private" not in finding.summary
    token = {"next_page_token": "b"}
    result = advisory.check(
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
        {**_SUMMARY, "modified": "2025-12-20T00:00:00Z"},
    ):
        finding = advisory.check([pkg], Replay(page, detail))["one"]
        assert finding.advisory_ids == (_SUMMARY["id"],)
        assert "could not be verified" in finding.details[-1]
    withdrawn = {**_SUMMARY, "withdrawn": "2026-12-21T00:00:00Z"}
    assert advisory.check([pkg], Replay(page, withdrawn))["one"].state == "no_match"


def test_no_inferred_public_release_for_a_snapshot_or_disabled_monitor() -> None:
    commit = "0123456789" * 4
    fetch = Replay({"results": [{}]})
    result = advisory.check(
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
        advisory.check([Subject("kernel", "1.1+git", monitors=rule)], Replay())["kernel"].state
        == "unknown"
    )
    match = {"vulnerable": True, "criteria": "cpe:2.3:o:demo:pkg:*:*:*:*:*:*:*:*"}
    node = {"nodes": [{"cpeMatch": [match]}]}
    entry = {"id": _CVE, "vulnStatus": "Analyzed", "configurations": [node]}
    page = {"totalResults": 1, "startIndex": 0, "vulnerabilities": [{"cve": entry}]}
    fetch = Replay(page)
    assert advisory.check([pkg], fetch)["kernel"].advisory_ids == (_CVE,)
    params = parse_qs(urlsplit(fetch.calls[0][0]).query, keep_blank_values=True)
    assert params["cpeName"] == ["cpe:2.3:o:demo:pkg:1.1:*:*:*:*:*:*:*"]
    assert "isVulnerable" in params
    assert advisory.check([pkg], Replay({**page, "startIndex": 1}))["kernel"].state == "error"
    match["vulnerable"] = False
    assert advisory.check([pkg], Replay(page))["kernel"].state == "error"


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
