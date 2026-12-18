# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Repository-wide work in progress; a matching PR is not proof a branch is fixed."""

import re
from collections import defaultdict
from typing import Annotated, Literal

from pydantic import BaseModel, Field, TypeAdapter

from .models import Fetch, FetchError, Finding


class _Label(BaseModel):
    name: str


class _Issue(BaseModel):
    number: int = Field(gt=0)
    title: str
    state: Literal["open"]
    repository_url: str | None = None
    pull_request: dict[str, object] | None = None
    labels: list[_Label] = Field(default_factory=list[_Label])


class _Change(BaseModel):
    filename: str
    previous_filename: str | None = None


_ISSUES = TypeAdapter(Annotated[list[_Issue], Field(max_length=100)])
_FILES = TypeAdapter(Annotated[list[_Change], Field(max_length=100)])
_TITLE = re.compile(r"^\s*(?:SPECS:\s*)?(?:\[([\w.+-]+)\]|([\w.+-]+)\s*:)")
_ROOT = re.compile(r"https://github\.com/([A-Za-z0-9-]+/[A-Za-z0-9_.-]+)")


def _issues(api: str, fetch: Fetch) -> tuple[list[_Issue], int]:
    issues: dict[int, _Issue] = {}
    for page in range(1, 21):
        url = f"{api}/issues?state=open&per_page=100&page={page}"
        batch = _ISSUES.validate_json(fetch(url, ttl=600), strict=True)
        for item in batch:
            if item.repository_url and item.repository_url.lower() != api.lower():
                raise FetchError("Unexpected GitHub repository")
            if item.number in issues:
                raise FetchError("GitHub activity changed during pagination")
            issues[item.number] = item
        if len(batch) < 100:
            # Budget per repository, not per package. Spend spare calls on recent PRs.
            return list(issues.values()), max(0, 10 - page)
    raise FetchError("GitHub issue page limit reached")


def _paths(api: str, number: int, fetch: Fetch, budget: int) -> tuple[set[str], int | None]:
    """Keep positive matches from earlier pages. None means incomplete, not a clean miss."""
    paths: set[str] = set()
    for page in range(1, budget + 1):
        url = f"{api}/pulls/{number}/files?per_page=100&page={page}"
        try:
            files = _FILES.validate_json(fetch(url, ttl=600), strict=True)
        except ValueError, FetchError:
            break
        for change in files:
            for path in (change.filename, change.previous_filename):
                if not path:
                    continue
                parts = path.split("/")
                if (
                    len(parts) > 2
                    and parts[0] == "SPECS"
                    and ".." not in parts
                    and parts[1] not in ("", ".")
                    and parts[2]
                ):
                    paths.add(parts[1])
        if len(files) < 100:
            return paths, budget - page
    return paths, None


def _hints(item: _Issue, names: frozenset[str]) -> dict[str, str]:
    # Generic prose (e.g. "go", "make") never establishes a package association.
    candidates = set(re.findall(r"`([\w.+-]+)`", item.title))
    if prefix := _TITLE.match(item.title):
        candidates.add(prefix[1] or prefix[2])
    matches = {name: "title" for name in candidates & names}
    for label in item.labels:
        if label.name.startswith("package:") and (name := label.name[8:].strip()) in names:
            matches[name] = "label"
    return matches


def check(repo_url: str, names: frozenset[str], fetch: Fetch) -> dict[str, Finding]:
    """Return positive links only. Incomplete evidence must not retire previous links."""
    match = _ROOT.fullmatch(repo_url.removesuffix("/").removesuffix(".git"))
    if not match or match[1].split("/")[1] in (".", ".."):
        raise FetchError("Not a GitHub repository")
    repo = match[1]
    api = f"https://api.github.com/repos/{repo}"
    try:
        items, budget = _issues(api, fetch)
    except ValueError:
        raise FetchError("Invalid GitHub issues response") from None

    links: dict[str, list[str]] = defaultdict(list)
    for item in items:
        paths: set[str] = set()
        is_pr = item.pull_request is not None
        if is_pr and budget is not None:
            paths, budget = _paths(api, item.number, fetch, budget)
        matches = {name: "changed path" for name in paths & names} if paths else _hints(item, names)
        kind = "pull" if is_pr else "issues"
        link = f"https://github.com/{repo}/{kind}/{item.number}"
        for name, reason in matches.items():
            links[name].extend((link, f"{'PR' if is_pr else 'Issue'} #{item.number} · {reason}"))

    return _summaries(links, budget is None)


def _summaries(links: dict[str, list[str]], partial: bool) -> dict[str, Finding]:
    if partial and not links:
        raise FetchError("Incomplete GitHub path coverage")
    note = "; partial PR path coverage" if partial else ""
    return {
        name: Finding(
            "github",
            "partial" if partial else "active",
            f"Open repository items: {len(items) // 2}{note}",
            tuple(items[:16]),
        )
        for name, items in links.items()
    }
