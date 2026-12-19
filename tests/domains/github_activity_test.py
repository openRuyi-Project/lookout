# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Open repository activity is a hint with explicit provenance, not a per-branch verdict."""

import json

import pytest

from lookout.domains.monitoring.github import check
from lookout.domains.monitoring.models import BudgetReached, FetchError

_REPO = "https://github.com/org/project"
_API = "https://api.github.com/repos/org/project"
_OPEN = f"{_API}/issues?state=open&per_page=100&page="
_NAMES = frozenset({"foo", "bar", "make", "go"})


class Api(dict[str, object]):
    def __call__(self, url: str, *, ttl: int, revision: str | None = None) -> bytes:
        assert revision is None and ttl == 600
        if url not in self:
            raise FetchError("GitHub offline")
        response = self[url]
        if isinstance(response, BudgetReached):
            raise response
        return json.dumps(response).encode()


def _issue(number: int, title: str, **fields: object) -> dict[str, object]:
    return {
        "number": number,
        "state": "open",
        "title": title,
        "body": "private text",
        "repository_url": _API,
        **fields,
    }


def test_pr_changes_precede_titles_and_activity_links_are_local_to_the_repo() -> None:
    api = Api()
    api[_OPEN + "1"] = [
        _issue(24, "go: new snapshot", pull_request={}, html_url="https://other.invalid/"),
        _issue(19, "SPECS: foo: update"),
        _issue(7, "make it go", labels=[{"name": "package: bar"}]),
        _issue(6, "make it go"),
    ]
    api[f"{_API}/pulls/24/files?per_page=100&page=1"] = [
        {"filename": "SPECS/foo/foo.spec", "previous_filename": "SPECS/bar/old.spec"},
        {"filename": "SPECS/go/../other"},
    ]
    found, reason = check(_REPO + ".git", _NAMES, api)
    assert reason is None
    assert set(found) == {"foo", "bar"}
    assert found["foo"].details == (
        _REPO + "/pull/24",
        "PR #24 · changed path",
        _REPO + "/issues/19",
        "Issue #19 · title",
    )
    assert found["bar"].details[-1] == "Issue #7 · label"
    assert found["foo"].state == "active"
    assert "private text" not in repr(found)


def test_paginate_and_reject_drift_or_missing_pages() -> None:
    api = Api()
    api[_OPEN + "1"] = [_issue(i, "work") for i in range(1, 101)]
    found, reason = check(_REPO, _NAMES, api)
    assert not found and reason
    api[_OPEN + "2"] = [_issue(100, "[foo] update")]
    with pytest.raises(FetchError):
        check(_REPO, _NAMES, api)
    api[_OPEN + "2"] = [_issue(101, "[foo] update")]
    found, reason = check(_REPO, _NAMES, api)
    assert set(found) == {"foo"} and reason is None


def test_only_complete_file_lists_allow_pr_hints() -> None:
    api = Api()
    prs = [_issue(3, "go: update", pull_request={}), _issue(4, "[make] update", pull_request={})]
    api[_OPEN + "1"] = prs
    files = _API + "/pulls/3/files?per_page=100&page=1"
    api[files] = BudgetReached("quota")
    found, reason = check(_REPO, _NAMES, api)
    assert not found and reason

    api[_OPEN + "1"] = [*prs, _issue(5, "foo: issue")]
    api[files] = [{"filename": "SPECS/bar/bar.spec"}]
    found, reason = check(_REPO, _NAMES, api)
    assert set(found) == {"bar", "foo"} and reason

    api[_API + "/pulls/4/files?per_page=100&page=1"] = [{"filename": "README.md"}]
    found, reason = check(_REPO, _NAMES, api)
    assert set(found) == {"bar", "foo", "make"} and reason is None
    assert found["make"].details[-1] == "PR #4 · title"
    api[_OPEN + "1"] = []
    assert check(_REPO, _NAMES, api) == ({}, None)


def test_activity_retains_all_links_regardless_of_issue_order() -> None:
    api = Api()
    items = [_issue(i, "foo: issue") for i in range(1, 9)]
    items.append(_issue(9, "Update", pull_request={}))
    api[_API + "/pulls/9/files?per_page=100&page=1"] = [{"filename": "SPECS/foo/foo.spec"}]
    expected = {_REPO + f"/issues/{n}" for n in range(1, 9)} | {_REPO + "/pull/9"}
    for order in (items, items[::-1]):
        api[_OPEN + "1"] = order
        found, reason = check(_REPO, _NAMES, api)
        assert reason is None
        assert set(found["foo"].details[::2]) == expected


def test_untrusted_repo_or_malformed_listing_is_not_empty_success() -> None:
    api = Api()
    api[_OPEN + "1"] = [_issue(1, "foo: work", repository_url="https://api.github.com/repos/a/b")]
    with pytest.raises(FetchError):
        check(_REPO, _NAMES, api)
    api[_OPEN + "1"] = {"error": "unavailable"}
    with pytest.raises(FetchError):
        check(_REPO, _NAMES, api)
    with pytest.raises(FetchError):
        check("https://github.com/org/..", _NAMES, api)


def test_lost_second_file_page_keeps_first_page_proof_without_claiming_completeness() -> None:
    api = Api()
    api[_OPEN + "1"] = [_issue(7, "go: work", pull_request={})]
    api[_API + "/pulls/7/files?per_page=100&page=1"] = [
        {"filename": f"SPECS/foo/patch-{i}"} for i in range(100)
    ]
    found, reason = check(_REPO, _NAMES, api)
    assert set(found) == {"foo"}
    assert found["foo"].state == "active" and reason


def test_file_cap_is_not_absence_and_does_not_starve_the_next_pr() -> None:
    api = Api()
    api[_OPEN + "1"] = [_issue(i, "Update", pull_request={}) for i in range(1, 12)]
    for page in range(1, 31):
        api[f"{_API}/pulls/1/files?per_page=100&page={page}"] = [
            {"filename": f"SPECS/foo/patch-{page}-{i}"} for i in range(100)
        ]
    for pr in range(2, 11):
        api[f"{_API}/pulls/{pr}/files?per_page=100&page=1"] = []
    api[f"{_API}/pulls/11/files?per_page=100&page=1"] = [{"filename": "SPECS/bar/bar.spec"}]
    found, reason = check(_REPO, _NAMES, api)
    assert reason and set(found) == {"foo", "bar"}
    assert found["bar"].details == (_REPO + "/pull/11", "PR #11 · changed path")
