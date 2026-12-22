# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Current-source advisory leads, never a diagnosis of the built distribution artifact."""

import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from itertools import batched, islice, starmap
from typing import Annotated, Any
from urllib.parse import quote, urlencode

from packaging.utils import canonicalize_name
from pydantic import AwareDatetime, BaseModel, Field

from lookout.domains.upstream_requirements.models import public_pypi_version
from lookout.domains.upstream_version.models import is_commit_hash, parse_semver, semver_sort_key

from .kev import KEV_URL, CveId, parse_catalog
from .models import (
    AdvisoryEvidence,
    BudgetReached,
    Fetch,
    FetchError,
    FetchPool,
    Finding,
    FixEvent,
    ProbeDeferred,
    Subject,
    is_advisory_url,
)

_OSV = "https://api.osv.dev/v1"
OSV_BATCH_URL = f"{_OSV}/querybatch"
_NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
type _Key = tuple[str, str, str]  # ecosystem, project, exact version; or ("commit", "", sha)
_Id = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9.:_-]{0,199}$")]
_ERROR = Finding("security", "error", "Advisory query unavailable or incomplete")


class _Summary(BaseModel):
    id: _Id
    modified: AwareDatetime


class _Range(BaseModel):
    type: str
    repo: str | None = None
    events: list[dict[str, str]]

    def simple(self) -> bool:
        # Neither last_affected nor limit is an upstream fix.
        return all(len(e) == 1 and e.keys() <= {"introduced", "fixed"} for e in self.events)


class _Affected(BaseModel):
    package: dict[str, Any] | None = None
    ranges: list[_Range] = Field(default_factory=list[_Range])


class _Detail(_Summary):
    aliases: list[_Id] = Field(default_factory=list[_Id])
    withdrawn: AwareDatetime | None = None
    references: list[dict[str, Any]] = Field(default_factory=list[dict[str, Any]])
    affected: list[_Affected] = Field(default_factory=list[_Affected])


class _Page(BaseModel, extra="forbid"):
    vulns: list[_Summary] = Field(default_factory=list[_Summary])
    next_page_token: str | None = Field(default=None, max_length=4096)


class _Batch(BaseModel):
    # Validate each page separately: a broken row must not lose unrelated matches.
    results: list[Any]


_PUBLIC_REPO = re.compile(
    r"https://(?:github[.]com|gitlab[.](?:freedesktop|matrix)[.]org)"
    r"(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}){2}"
)


def _reviewed_tag(s: Subject, policy: Mapping[str, Any]) -> _Key | None:
    repo, prefix = policy.get("name"), policy.get("tag_prefix", "")
    if (
        policy.keys() - {"ecosystem", "name", "tag_prefix"}
        or not isinstance(repo, str) or not _PUBLIC_REPO.fullmatch(repo)
        or not isinstance(prefix, str)
        or not re.fullmatch(r"(?:[A-Za-z][A-Za-z_-]{0,30}-)?v?", prefix)
        or not s.rpm_version or not re.fullmatch(r"[0-9]+(?:[.][0-9]+){1,3}", s.rpm_version)
    ):
        return None
    tag = prefix + s.rpm_version
    if s.ecosystem == "GIT":
        if (s.project, s.version) != (repo, tag):
            return None
    elif s.ecosystem or s.source_repository != repo:
        return None
    return "GIT", repo, tag


def _subject_key(s: Subject, policy: Mapping[str, Any]) -> _Key | None:
    if is_commit_hash(s.source_commit):
        return ("commit", "", str(s.source_commit))
    if policy.get("ecosystem") == "GIT":
        return _reviewed_tag(s, policy)
    if policy and set(policy) != {"ecosystem", "name"}:
        return None
    eco, name = policy.get("ecosystem", s.ecosystem), policy.get("name", s.project)
    if not isinstance(name, str) or not name or not isinstance(eco, str):
        return None
    if eco == "GIT":
        return eco, name, s.version
    version = (s.rpm_version or s.version) if policy else s.version
    if eco == "PyPI":
        valid = public_pypi_version(version) is not None
    elif eco in ("Go", "crates.io", "npm"):
        valid = parse_semver(version.removeprefix("v") if eco == "Go" else version) is not None
    else:
        return None
    return (eco, name, version) if valid else None


def _query(key: _Key, token: str | None) -> dict[str, Any]:
    eco, name, version = key
    data: dict[str, Any] = (
        {"commit": version}
        if eco == "commit"
        else {"package": {"ecosystem": eco, "name": name}, "version": version}
    )
    if token:
        data["page_token"] = token
    return data


type _Matches = dict[str, _Detail | _Cve | None]


def _read_page(page: _Page, fetch: Fetch, matches: _Matches) -> None:
    for summary in page.vulns:
        try:
            raw = fetch(f"{_OSV}/vulns/{quote(summary.id, safe='')}")
            detail = _Detail.model_validate_json(raw, strict=True)
            if detail.id != summary.id or detail.modified != summary.modified:
                raise ValueError("Advisory changed since query")
        except ValueError, FetchError:
            # A summary still proves an upstream match; never attach stale aliases to it.
            matches[summary.id] = None
            continue
        if detail.withdrawn is None:
            matches[detail.id] = detail
        else:
            matches.pop(detail.id, None)


def _osv(
    keys: Sequence[_Key], reader: Callable[[Iterable[_Key]], Fetch]
) -> dict[_Key, _Matches]:
    pending: dict[_Key, str | None] = dict.fromkeys(keys)
    seen: dict[_Key, set[str]] = defaultdict(set)
    complete: dict[_Key, _Matches] = {}
    matches: dict[_Key, _Matches] = defaultdict(dict)
    for _ in range(16):
        if not pending:
            break
        body = {"queries": list(starmap(_query, pending.items()))}
        try:
            raw = reader(pending)(OSV_BATCH_URL, body=body)
            pages = _Batch.model_validate_json(raw, strict=True).results
        except ValueError, FetchError:
            break
        if len(pages) != len(pending):
            break
        # Responses are positional. Subsequent requests contain only unfinished queries.
        for key, data in zip(tuple(pending), pages, strict=True):
            del pending[key]
            try:
                page = _Page.model_validate(data)
            except ValueError:
                continue
            if page.vulns:
                _read_page(page, reader((key,)), matches[key])
            token = page.next_page_token
            if not token:
                complete[key] = matches[key]
            elif token not in seen[key]:
                seen[key].add(token)
                pending[key] = token
    return complete


def _references(rows: list[dict[str, Any]]) -> tuple[str, ...]:
    links: dict[str, int] = {}
    for row in rows:
        url = row.get("url")
        if is_advisory_url(url):
            rank = {"FIX": 0, "ADVISORY": 1}.get(str(row.get("type")), 2)
            links[url] = min(links.get(url, 2), rank)
    return tuple(sorted(links, key=lambda url: (links[url], url))[:3])


def _version_order(eco: str, text: str) -> tuple[Any, ...]:
    if len(text) > 200 or not text.isprintable():
        raise ValueError("Invalid release identifier")
    if eco == "PyPI":
        value = public_pypi_version(text)
        if value is None:
            raise ValueError("Not a public version")
        return (value,)
    return semver_sort_key(text.removeprefix("v") if eco == "Go" else text)


def _version_fix(eco: str, version: str, span: _Range) -> FixEvent | None:
    kinds = ("ECOSYSTEM",) if eco == "PyPI" else ("ECOSYSTEM", "SEMVER")
    if span.type not in kinds or not span.simple():
        return None
    # A query hit is advisory-wide. Only expose the interval containing this release,
    # not a fix from another maintenance line or a last_affected/limit boundary.
    try:
        current = _version_order(eco, version)
        timeline = sorted(
            (() if event == {"introduced": "0"} else _version_order(eco, value), kind, value)
            for event in span.events
            for kind, value in event.items()
        )
    except ValueError:
        return None
    match = None
    for pair in batched(timeline, 2, strict=False):
        if len(pair) != 2:
            return match if pair[0][1] == "introduced" else None
        (lo, start, intro), (hi, end, fixed) = pair
        if start != "introduced" or end != "fixed" or lo >= hi:
            return None
        if lo <= current < hi:
            match = FixEvent(span.type, intro, fixed)
    return match


def _same_project(pkg: dict[str, Any] | None, eco: str, project: str) -> bool:
    if not pkg or pkg.get("ecosystem") != eco:
        return False
    name = pkg.get("name")
    if eco == "PyPI" and isinstance(name, str):
        return canonicalize_name(name) == canonicalize_name(project)
    return name == project


def _git_range(detail: _Detail, repository: str) -> _Range | None:
    spans = [
        span
        for item in detail.affected
        if item.package is None or _same_project(item.package, "GIT", repository)
        for span in item.ranges
        if span.type == "GIT" and (span.repo or "").rstrip("/").removesuffix(".git") == repository
    ]
    # Commit hashes have no intrinsic ordering. Without ancestry never associate
    # a fix with one of several ranges or invent a version from a commit.
    return spans[0] if len(spans) == 1 else None


def _git_fixes(detail: _Detail, repository: str | None) -> tuple[FixEvent, ...]:
    if not repository or not is_advisory_url(repository):
        return ()
    span = _git_range(detail, repository)
    if not span or not span.simple():
        return ()
    starts = [e["introduced"] for e in span.events if "introduced" in e]
    fixes = [e["fixed"] for e in span.events if "fixed" in e]
    if len(starts) != 1 or starts[0] in fixes:
        return ()
    if starts[0] != "0" and not is_commit_hash(starts[0]):
        return ()
    return tuple(
        FixEvent("GIT", starts[0], commit, repository) for commit in fixes if is_commit_hash(commit)
    )


def _fixes(s: Subject, key: _Key, detail: _Detail) -> tuple[FixEvent, ...]:
    eco, project, version = key
    if eco in ("GIT", "commit"):
        events = _git_fixes(detail, project or s.source_repository)
    else:
        events = (
            fix
            for item in detail.affected
            if _same_project(item.package, eco, project)
            for span in item.ranges
            if (fix := _version_fix(eco, version, span))
        )
    return tuple(sorted(set(events), key=lambda e: (e.kind, e.introduced, e.fixed))[:8])


def _finding(s: Subject, key: _Key, matches: _Matches) -> Finding:
    eco, project, version = key
    if eco == "NVD":
        basis = f"NVD · {project}@{version}"
    elif eco == "commit":
        basis = f"OSV · repository commit {version}"
    else:
        basis = f"OSV · {eco} {project}@{version}"
    if not matches:
        return Finding("security", "no_match", f"No matching advisory · {basis}", query=key)
    ids = set(matches)
    advisories: list[AdvisoryEvidence] = []
    root = "https://nvd.nist.gov/vuln/detail/" if eco == "NVD" else "https://osv.dev/vulnerability/"
    for item_id, record in sorted(matches.items()):
        fixes = ()
        if isinstance(record, _Detail):
            ids.update(record.aliases)
            fixes = _fixes(s, key, record)
        links = _references(record.references) if record else ()
        advisories.append(AdvisoryEvidence(item_id, root + quote(item_id, safe=""), links, fixes))
    details = ["Review upstream matches; artifact applicability and local fixes are unverified."]
    if eco in {"GIT", "commit"}:
        details.append("Repository match only; verify the packaged component and local patches.")
    if None in matches.values():
        details.append("Some advisory details or aliases could not be verified.")
    local = sorted(ids.intersection(s.cves))
    if local:
        details.append("Also mentioned in SPEC patches or changelog: " + ", ".join(local))
    return Finding(
        "security",
        "advisory",
        basis,
        tuple(details),
        tuple(sorted(ids)),
        key,
        advisories=tuple(advisories),
    )


class _Criterion(BaseModel):
    vulnerable: bool
    criteria: str


class _Node(BaseModel):
    negate: bool = False
    cpeMatch: list[_Criterion] = Field(default_factory=list[_Criterion])
    nodes: list[_Node] = Field(default_factory=lambda: list[_Node]())

    def mentions(self, prefix: str) -> bool:
        # NVD evaluates the version ranges. Check the echoed identity only.
        return not self.negate and (
            any(c.vulnerable and c.criteria.startswith(prefix) for c in self.cpeMatch)
            or any(node.mentions(prefix) for node in self.nodes)
        )


class _Cve(BaseModel):
    id: CveId
    vulnStatus: str
    configurations: list[_Node] = Field(default_factory=lambda: list[_Node]())
    references: list[dict[str, Any]] = Field(default_factory=list[dict[str, Any]])


class _Entry(BaseModel):
    cve: _Cve


class _NvdPage(BaseModel):
    totalResults: int = Field(ge=0, le=10000)
    startIndex: int
    vulnerabilities: list[_Entry]


@dataclass(frozen=True, slots=True)
class _NvdQuery:
    subject: Subject
    prefix: str
    project: str
    version: str

    def url(self, start: int = 0) -> str:
        params = urlencode(
            dict(
                cpeName=f"{self.prefix}{self.version}:*:*:*:*:*:*:*",
                isVulnerable="",
                noRejected="",
                startIndex=start,
                resultsPerPage=200,
            )
        )
        return f"{_NVD}?{params}"


def _nvd_matches(query: _NvdQuery, fetch: Fetch) -> _Matches:
    matches: _Matches = {}
    start, total = 0, None
    for _ in range(50):
        page = _NvdPage.model_validate_json(fetch(query.url(start)), strict=True)
        if page.startIndex != start or total not in (None, page.totalResults):
            break
        total = page.totalResults
        for entry in page.vulnerabilities:
            if entry.cve.vulnStatus == "Rejected":
                continue
            if not any(config.mentions(query.prefix) for config in entry.cve.configurations):
                raise ValueError("NVD CPE mismatch")
            matches[entry.cve.id] = entry.cve
        start += len(page.vulnerabilities)
        if start == total:
            return matches
        if not page.vulnerabilities or start > total:
            break
    raise ValueError("Incomplete NVD page")


def _nvd_query(s: Subject, cfg: Mapping[str, Any]) -> _NvdQuery | None:
    vendor, product, part = cfg.get("vendor"), cfg.get("product"), cfg.get("part", "a")
    version = s.rpm_version or s.version
    if (
        cfg.keys() - {"vendor", "product", "part"}
        or part not in ("a", "h", "o")
        or not all(
            isinstance(v, str) and re.fullmatch("[a-z0-9_.-]{1,120}", v) for v in (vendor, product)
        )
        or not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9._-]{0,199}", version)
    ):
        return None
    prefix = f"cpe:2.3:{part}:{vendor}:{product}:"
    project = f"{vendor}:{product}" if part == "a" else f"{part}:{vendor}:{product}"
    return _NvdQuery(s, prefix, project, version)


def _batches(keys: Iterable[_Key]) -> Iterator[tuple[_Key, ...]]:
    # Tag lookups can traverse large repository graphs. Never mix them with
    # registry releases or exact commits, even in the last underfilled batch.
    ordinary: list[_Key] = []
    tags: list[_Key] = []
    for key in sorted(keys):
        (tags if key[0] == "GIT" else ordinary).append(key)
    for group in (ordinary, tags):
        yield from batched(group, 128, strict=False)


type RefreshOrder = Callable[[set[str]], dict[str, tuple[bool, int]]]


def _nvd_lanes(
    queries: list[_NvdQuery], refresh_order: RefreshOrder | None,
) -> tuple[list[_NvdQuery], list[_NvdQuery]]:
    if not queries or not refresh_order:
        return queries, []
    jobs = [(q.url(), q) for q in queries]
    order = refresh_order({url for url, _ in jobs})
    ranked = [(order.get(url, (False, 0)), q) for url, q in jobs]
    due: list[_NvdQuery] = []
    warm: list[_NvdQuery] = []
    for (fresh, _), q in sorted(ranked, key=lambda job: job[0]):
        (warm if fresh else due).append(q)
    return due, warm


def scan(
    subjects: Sequence[Subject], pool: FetchPool, *,
    refresh_order: RefreshOrder | None = None,
    slot_ready: Callable[[str], bool] = lambda _: True,
) -> Iterator[tuple[str, Finding]]:
    """Yield only finished decisions. An interruption is not a negative OSV result."""
    # A deferred NVD lookup must not discard OSV work (or vice versa).
    deferred = None
    grouped: dict[_Key, list[Subject]] = defaultdict(list)
    queries: list[_NvdQuery] = []
    for subject in subjects:
        if "security" in subject.disabled:
            continue
        provider = subject.security_provider
        if provider is None:
            continue
        cfg = subject.monitors.get("security", {})
        if provider == "NVD":
            if query := _nvd_query(subject, cfg):
                queries.append(query)
            else:
                yield subject.name, Finding(
                    "security", "unknown", "NVD needs an exact version and a reviewed CPE"
                )
        elif key := _subject_key(subject, cfg):
            grouped[key].append(subject)
        else:
            yield subject.name, Finding("security", "unknown", "No exact release or commit")

    def nvd(batch: Iterable[_NvdQuery]) -> Iterator[tuple[str, Finding]]:
        nonlocal deferred
        for q in batch:
            name = q.subject.name
            try:
                matches = _nvd_matches(q, pool.for_signals((name, "security")))
                yield name, _finding(q.subject, ("NVD", q.project, q.version), matches)
            except ProbeDeferred as exc:
                deferred = deferred or str(exc)
            except ValueError, FetchError:
                yield name, _ERROR

    def reader(keys: Iterable[_Key]) -> Fetch:
        return pool.for_signals(*((s.name, "security") for k in keys for s in grouped[k]))

    # Give OSV a turn between rate-limited NVD starts, even after a cold restart.
    due, warm = _nvd_lanes(queries, refresh_order)
    pending = iter(due)
    for keys in _batches(grouped):
        if slot_ready(_NVD):
            yield from nvd(islice(pending, 1))
        try:
            complete = _osv(keys, reader)
        except ProbeDeferred as exc:
            deferred = deferred or str(exc)
            continue
        for key in keys:
            for s in grouped[key]:
                yield s.name, _finding(s, key, complete[key]) if key in complete else _ERROR

    yield from nvd(pending)
    yield from nvd(warm)
    if deferred:
        raise ProbeDeferred(deferred)


def prioritize(findings: dict[str, Finding], pool: FetchPool) -> dict[str, Finding]:
    """One public feed for the batch. A missing priority signal cannot erase a match."""
    candidates = {
        name: {i for i in f.advisory_ids if i.startswith("CVE-")}
        for name, f in findings.items()
        if f.advisory_ids
    }
    if not any(candidates.values()):
        return findings
    # The feed ranks leads. Its expiry does not invalidate the OSV/NVD evidence.
    try:
        catalog = parse_catalog(pool.for_signals()(KEV_URL))
    except ValueError, FetchError, BudgetReached:
        return findings
    known = {item.cve_id for item in catalog.vulnerabilities}
    return findings | {
        name: replace(findings[name], kev_ids=tuple(sorted(ids & known)))
        for name, ids in candidates.items()
        if ids
    }
