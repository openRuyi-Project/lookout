# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Repository-wide work in progress; a matching PR is not proof a branch is fixed."""

import re
from collections import defaultdict
from collections.abc import Iterator
from typing import Annotated, Literal, Protocol

from pydantic import AwareDatetime, BaseModel, Field, TypeAdapter

from .models import BudgetReached, FetchError, Finding

POLL_SECONDS = 600
LINK_SECONDS = 3600


class _Fetch(Protocol):
    def __call__(self, url: str, *, ttl: int, revision: str | None = None) -> bytes: ...


class _Label(BaseModel):
    name: str


class _Issue(BaseModel):
    number: int = Field(gt=0)
    title: str
    state: Literal["open"]
    updated_at: AwareDatetime | None = None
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


def _issues(api: str, fetch: _Fetch) -> tuple[list[_Issue], str | None]:
    issues: dict[int, _Issue] = {}
    for page in range(1, 21):
        url = f"{api}/issues?state=open&per_page=100&page={page}"
        try:
            batch = _ISSUES.validate_json(fetch(url, ttl=POLL_SECONDS), strict=True)
        except (BudgetReached, FetchError) as exc:
            if not issues:
                raise
            return list(issues.values()), str(exc)
        for item in batch:
            if item.repository_url and item.repository_url.lower() != api.lower():
                raise FetchError("Unexpected GitHub repository")
            if item.number in issues:
                raise FetchError("GitHub activity changed during pagination")
            issues[item.number] = item
        if len(batch) < 100:
            return list(issues.values()), None
    return list(issues.values()), "GitHub issue page limit reached"


def _paths(api: str, item: _Issue, fetch: _Fetch) -> Iterator[str]:
    # Rechecking a large repository can outlast the issue list TTL. An activity
    # timestamp invalidates cached file pages early; it is not a content hash.
    stamp = item.updated_at.isoformat() if item.updated_at else None
    # GitHub only returns the first 3,000 files. A full 30th page cannot prove absence.
    for page in range(1, 31):
        url = f"{api}/pulls/{item.number}/files?per_page=100&page={page}"
        raw = fetch(url, ttl=86400 if stamp else POLL_SECONDS, revision=stamp)
        files = _FILES.validate_json(raw, strict=True)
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
                    yield parts[1]
        if len(files) < 100:
            return
    raise FetchError("GitHub PR file limit reached")


def _hints(item: _Issue, names: frozenset[str]) -> dict[str, str]:
    # Generic prose (e.g. "go", "make") never establishes a package association.
    candidates = set(re.findall(r"`([\w.+-]+)`", item.title))
    if prefix := _TITLE.match(item.title):
        candidates.add(prefix[1] or prefix[2])
    matches = dict.fromkeys(candidates & names, "title")
    for label in item.labels:
        if label.name.startswith("package:") and (name := label.name[8:].strip()) in names:
            matches[name] = "label"
    return matches


def _repository(repo_url: str) -> str:
    match = _ROOT.fullmatch(repo_url.removesuffix("/").removesuffix(".git"))
    if not match or match[1].split("/")[1] in (".", ".."):
        raise FetchError("Not a GitHub repository")
    return match[1]


def check(
    repo_url: str, names: frozenset[str], fetch: _Fetch
) -> tuple[dict[str, Finding], str | None]:
    """Return proven links and, independently, why coverage is incomplete."""
    repo = _repository(repo_url)
    api = f"https://api.github.com/repos/{repo}"
    try:
        items, reason = _issues(api, fetch)
    except ValueError:
        raise FetchError("Invalid GitHub issues response") from None

    links: dict[str, list[str]] = defaultdict(list)
    stopped = reason is not None
    for item in items:
        paths: set[str] = set()
        is_pr = item.pull_request is not None
        use_hints = not is_pr
        if is_pr and not stopped:
            # Only the HTTP layer charges requests. Cached pages replay for free on retry.
            try:
                paths.update(_paths(api, item, fetch))
                # An unread page can still contradict a PR title. Keep paths seen before a stop.
                use_hints = not paths
            except BudgetReached as exc:
                reason = str(exc)
                stopped = True
            except ValueError, FetchError:
                reason = "Incomplete GitHub PR path coverage"
        matches = _hints(item, names) if use_hints else dict.fromkeys(paths & names, "changed path")
        kind = "pull" if is_pr else "issues"
        link = f"https://github.com/{repo}/{kind}/{item.number}"
        for name, source in matches.items():
            links[name].extend((link, f"{'PR' if is_pr else 'Issue'} #{item.number} · {source}"))

    note = "; partial repository scan" if reason else ""
    return {
        name: Finding(
            "github",
            "active",
            f"Open repository items: {len(details) // 2}{note}",
            # The work queues and partial-scan retirement guard consume this full set.
            tuple(details),
        )
        for name, details in links.items()
    }, reason
