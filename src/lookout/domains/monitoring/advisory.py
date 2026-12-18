# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Current-source advisory leads, never a diagnosis of the built distribution artifact."""

import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from itertools import batched
from typing import Annotated, Any
from urllib.parse import quote, urlencode

from pydantic import AwareDatetime, BaseModel, Field

from lookout.domains.upstream_requirements.models import public_pypi_version
from lookout.domains.upstream_version.models import is_commit_hash, parse_semver

from .models import Fetch, FetchError, Finding, Subject

_OSV = "https://api.osv.dev/v1"
_NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
type _Key = tuple[str, str, str]  # ecosystem, project, exact version; or ("commit", "", sha)
_Id = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9.:_-]{0,199}$")]
_ERROR = Finding("security", "error", "Advisory query unavailable or incomplete")


class _Summary(BaseModel):
    id: _Id
    modified: AwareDatetime


class _Detail(_Summary):
    aliases: list[_Id] = Field(default_factory=list[_Id])
    withdrawn: AwareDatetime | None = None


class _Page(BaseModel, extra="forbid"):
    vulns: list[_Summary] = Field(default_factory=list[_Summary])
    next_page_token: str | None = Field(default=None, max_length=4096)


class _Batch(BaseModel):
    # Validate each page separately: a broken row must not lose unrelated matches.
    results: list[Any]


def _subject_key(s: Subject, policy: Mapping[str, Any]) -> _Key | None:
    if policy and set(policy) != {"ecosystem", "name"}:
        return None
    eco, name = policy.get("ecosystem", s.ecosystem), policy.get("name", s.project)
    if is_commit_hash(s.source_commit):
        return ("commit", "", str(s.source_commit))
    if not isinstance(name, str) or not name or not isinstance(eco, str):
        return None
    if eco == "PyPI":
        valid = public_pypi_version(s.version) is not None
    elif eco in ("Go", "crates.io", "npm"):
        valid = parse_semver(s.version.removeprefix("v") if eco == "Go" else s.version) is not None
    else:
        return None
    return (eco, name, s.version) if valid else None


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


def _page_ids(page: _Page, fetch: Fetch) -> tuple[set[str], bool]:
    ids: set[str] = set()
    partial = False
    for summary in page.vulns:
        try:
            raw = fetch(f"{_OSV}/vulns/{quote(summary.id, safe='')}")
            detail = _Detail.model_validate_json(raw, strict=True)
            if detail.id != summary.id or detail.modified != summary.modified:
                raise ValueError("Advisory changed since query")
        except ValueError, FetchError:
            # A summary still proves an upstream match; never attach stale aliases to it.
            ids.add(summary.id)
            partial = True
            continue
        if detail.withdrawn is None:
            ids.add(detail.id)
            ids.update(detail.aliases)
    return ids, partial


def _osv(keys: Sequence[_Key], fetch: Fetch) -> dict[_Key, tuple[set[str], bool]]:
    pending: dict[_Key, str | None] = dict.fromkeys(keys)
    seen: dict[_Key, set[str]] = defaultdict(set)
    complete: dict[_Key, tuple[set[str], bool]] = {}
    ids: dict[_Key, set[str]] = defaultdict(set)
    partial: set[_Key] = set()
    for _ in range(16):
        if not pending:
            break
        body = {"queries": [_query(k, token) for k, token in pending.items()]}
        try:
            raw = fetch(f"{_OSV}/querybatch", body=body)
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
            matches, incomplete = _page_ids(page, fetch)
            ids[key].update(matches)
            if incomplete:
                partial.add(key)
            token = page.next_page_token
            if not token:
                complete[key] = ids[key], key in partial
            elif token not in seen[key]:
                seen[key].add(token)
                pending[key] = token
    return complete


def _finding(s: Subject, basis: str, ids: set[str], partial: bool = False) -> Finding:
    if not ids:
        return Finding("security", "no_match", f"No matching advisory · {basis}")
    details = ["Review upstream matches; artifact applicability and local fixes are unverified."]
    if partial:
        details.append("Some advisory details or aliases could not be verified.")
    local = sorted(ids.intersection(s.cves))
    if local:
        details.append("Also mentioned in SPEC patches or changelog: " + ", ".join(local))
    return Finding("security", "advisory", basis, tuple(details), tuple(sorted(ids)))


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
    id: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$")
    vulnStatus: str
    configurations: list[_Node] = Field(default_factory=lambda: list[_Node]())


class _Entry(BaseModel):
    cve: _Cve


class _NvdPage(BaseModel):
    totalResults: int = Field(ge=0, le=10000)
    startIndex: int
    vulnerabilities: list[_Entry]


def _nvd_ids(prefix: str, version: str, fetch: Fetch) -> set[str]:
    ids: set[str] = set()
    start, total = 0, None
    for _ in range(50):
        params = urlencode(
            dict(
                cpeName=f"{prefix}{version}:*:*:*:*:*:*:*",
                isVulnerable="",
                noRejected="",
                startIndex=start,
                resultsPerPage=200,
            )
        )
        page = _NvdPage.model_validate_json(fetch(f"{_NVD}?{params}"), strict=True)
        if page.startIndex != start or total not in (None, page.totalResults):
            break
        total = page.totalResults
        for entry in page.vulnerabilities:
            if entry.cve.vulnStatus == "Rejected":
                continue
            if not any(config.mentions(prefix) for config in entry.cve.configurations):
                raise ValueError("NVD CPE mismatch")
            ids.add(entry.cve.id)
        start += len(page.vulnerabilities)
        if start == total:
            return ids
        if not page.vulnerabilities or start > total:
            break
    raise ValueError("Incomplete NVD page")


def _nvd(s: Subject, cfg: Mapping[str, Any], fetch: Fetch) -> Finding:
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
        return Finding("security", "unknown", "NVD needs an exact version and a reviewed CPE")
    prefix = f"cpe:2.3:{part}:{vendor}:{product}:"
    try:
        return _finding(s, f"NVD · {prefix}{version}", _nvd_ids(prefix, version, fetch))
    except ValueError, FetchError:
        return _ERROR


def check(subjects: Sequence[Subject], fetch: Fetch) -> dict[str, Finding]:
    results: dict[str, Finding] = {}
    grouped: dict[_Key, list[Subject]] = defaultdict(list)
    for subject in subjects:
        if "security" in subject.disabled:
            continue
        cfg = subject.monitors.get("security", {})
        if "vendor" in cfg or "product" in cfg:
            results[subject.name] = _nvd(subject, cfg, fetch)
        elif key := _subject_key(subject, cfg):
            grouped[key].append(subject)
        elif cfg or subject.ecosystem in ("crates.io", "PyPI", "Go", "npm"):
            results[subject.name] = Finding("security", "unknown", "No exact release or commit")
    for keys in batched(sorted(grouped), 128, strict=False):
        complete = _osv(keys, fetch)
        for key in keys:
            eco, project, version = key
            basis = (
                f"OSV · repository commit {version}"
                if eco == "commit"
                else f"OSV · {eco} {project}@{version}"
            )
            for s in grouped[key]:
                results[s.name] = _finding(s, basis, *complete[key]) if key in complete else _ERROR
    return results
