# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Go language floors and static CPAN runtime prerequisites, not RPM installability."""

import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from itertools import zip_longest
from typing import Any, Literal, cast
from urllib.parse import quote

from packaging.version import Version

from lookout.domains.upstream_version.models import (
    go_release_from_source,
    go_root_module,
    is_valid_go_module_path,
    parse_semver,
    semver_sort_key,
)

from .models import (
    BudgetReached,
    Fetch,
    FetchError,
    FetchNotFound,
    FetchPool,
    Finding,
    Subject,
    mapped_package,
    monitor_disabled,
)

_DOMAIN = "ecosystem_requires"
_INVALID = (ValueError, TypeError, KeyError, IndexError, RecursionError)
_GO_FLOOR = r"[1-9][0-9]{0,5}\.(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5}))?"
_GO_ARCHIVE = re.compile(
    r"https://github.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/archive/(?:refs/tags/)?"
    r"([A-Za-z0-9_./+-]+)/v([A-Za-z0-9.+-]+)\.(?:tar\.gz|zip)"
)


def _escaped(name: str) -> str:
    return quote(re.sub("[A-Z]", lambda m: "!" + m[0].lower(), name), safe="/!")


def go_proposal(s: Subject, source0: str | None) -> dict[str, str] | None:
    """A repository alone cannot establish a module path or major version."""
    base = s.rpm_version
    if not base or parse_semver(base) != (base, None) or s.version != f"v{base}":
        return None
    if not source0 or not s.project or not s.project.startswith("https://github.com/"):
        return None
    module = go_root_module(s.project.removeprefix("https://"), base)
    if module != s.go_module or not is_valid_go_module_path(module):
        return None
    # An asset attached to a GitHub release proves the tag, not a Go module archive.
    if not go_release_from_source(source0, base, ("Go", module)):
        return None
    return {
        "source": "go_proxy", "url": f"https://proxy.golang.org/{_escaped(module)}/@latest",
        "prefix": "v", "from_pattern": "[+]incompatible$", "to_pattern": "",
    }


def _tag(version: str) -> str:
    raw = version.removeprefix("v")
    if not parse_semver(raw) or ("+" in raw and not raw.endswith("+incompatible")):
        raise ValueError("No exact Go release")
    return "v" + raw


def _proxy(module: str) -> str:
    if not is_valid_go_module_path(module):
        raise ValueError("Invalid Go module")
    return f"https://proxy.golang.org/{_escaped(module)}/@v/"


def _manifest(module: str, tag: str, fetch: Fetch) -> bytes:
    # Proxy content is immutable by version. The list that selects it is not.
    return fetch(_proxy(module) + _escaped(tag) + ".mod", ttl=7 * 86400)


def _module_name(name: str) -> str:
    if len(name) >= 2 and name[0] in ('"', "`") and name[-1] == name[0]:
        return name[1:-1]
    return name


def _directives(body: bytes) -> dict[str, list[str]]:
    """Read only unescaped directives, never execute a build or resolve its dependency graph."""
    if len(body) > 512 * 1024:
        raise ValueError("Oversized go.mod")
    values: dict[str, list[str]] = {"module": [], "go": [], "retract": []}
    block = ""
    for raw in body.decode().splitlines():
        line = raw.partition("//")[0].strip()
        if not line:
            continue
        if line == ")" and block:
            block = ""
            continue
        key, _, value = (block, "", line) if block else line.replace("\t", " ").partition(" ")
        value = value.strip()
        if value == "(" and not block and key not in {"module", "go"}:
            block = key
        elif key in values:
            values[key].append(value)
        elif re.search(r"[()]|^retract", line):
            raise ValueError("Unsupported go.mod block")
    if block or len(values["module"]) != 1:
        raise ValueError("Ambiguous module identity")
    values["module"][0] = _module_name(values["module"][0])
    return values


def _module(body: bytes, expected: str) -> dict[str, list[str]]:
    values = _directives(body)
    if values["module"][0] != expected:
        raise ValueError("Ambiguous module identity")
    return values


def _retraction_bounds(line: str):
    if line.startswith("[") and line.endswith("]"):
        low, high = map(str.strip, line[1:-1].split(","))
    else:
        low = high = line
    if not low.startswith("v") or not high.startswith("v"):
        raise ValueError("Invalid Go retraction")
    left, right = semver_sort_key(low[1:]), semver_sort_key(high[1:])
    if left > right:
        raise ValueError("Reversed Go retraction")
    return left, right


def reusable_go_mod(url: str, document: bytes) -> bool:
    """Only extend the lease of a manifest for the exact requested module."""
    try:
        fields = _directives(document)
        if not url.startswith(_proxy(fields["module"][0])):
            return False
        for line in fields["retract"]:
            _retraction_bounds(line)
        floors = fields["go"]
        return not floors or (len(floors) == 1 and re.fullmatch(_GO_FLOOR, floors[0]) is not None)
    except ValueError:
        return False


def _withdrawal(module: str, version: str, fetch: Fetch) -> Finding:
    current, base = _tag(version), _proxy(module)
    tags = fetch(base + "list").decode().splitlines()
    if current not in tags and current + "+incompatible" not in tags:
        return Finding("yanked", "unknown", "No exact Go tag in the proxy index")

    # @latest may hide the release that retracts itself and earlier versions.
    def order(tag: str):
        if not tag.startswith("v"):
            raise ValueError("Invalid proxy tag")
        key = semver_sort_key(tag[1:])
        return key[1], key

    latest = max(tags, key=order)
    mod = _module(_manifest(module, _tag(latest), fetch), module)
    key = semver_sort_key(current[1:])
    withdrawn = any(lo <= key <= hi for lo, hi in map(_retraction_bounds, mod["retract"]))
    state = "yanked" if withdrawn else "available"
    return Finding("yanked", state, f"{module} {current}: {state}", (f"go.mod: {latest}",))


def _floor(doc: bytes, module: str) -> str:
    # A suggested toolchain is not a minimum. Only assert an explicit stable go directive.
    floors = _module(doc, module)["go"]
    if len(floors) != 1 or not re.fullmatch(_GO_FLOOR, floors[0]):
        raise ValueError("No explicit stable Go minimum")
    return floors[0]


def _path(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_./+-]{1,512}", value) or any(
        item in ("", ".", "..") for item in value.split("/")
    ):
        raise ValueError("Invalid Go archive path")
    return value


def _components(s: Subject, fetch: Fetch, cfg: Mapping[str, Any]) -> dict[str, str]:
    anchors: dict[str, str] = {}
    floors: dict[str, str] = {}
    for archive in s.sources:
        match = _GO_ARCHIVE.fullmatch(archive.split("#")[0])
        if not match:
            continue
        repo, path, release = _path(match[1]), _path(match[2]), _tag(match[3])
        module = f"github.com/{repo}/{path}"
        if f"github.com/{repo}" != s.project or module in anchors or len(anchors) >= 64:
            raise ValueError("Ambiguous component archive")
        base = f"https://raw.githubusercontent.com/{repo}/refs/tags/{path}/{release}/"
        anchors[module] = base
        floors[module] = _floor(fetch(base + path + "/go.mod"), module)
    includes: Sequence[Mapping[str, Any]] = cfg["include"]
    if not 0 < len(includes) <= 64:
        raise ValueError("Invalid Go include set")
    for item in includes:
        module, origin, path = item["module"], item["from_module"], _path(item["path"])
        if module in floors or not isinstance(module, str) or not is_valid_go_module_path(module):
            raise ValueError("Duplicate or invalid component")
        floors[module] = _floor(fetch(anchors[origin] + path + "/go.mod"), module)
    return floors


def _go(s: Subject, project: str, fetch: Fetch, value: str) -> Finding:
    components = s.monitors.get("upstream_requirements", {}).get("go")
    if components is not None:
        # A bundled sibling is pinned by its containing source archive, not the next tag.
        floors = _components(s, fetch, components)
        scope = "Current components"
    else:
        tag = _tag(s.candidate or s.version)
        try:
            document = _manifest(project, tag, fetch)
        except FetchNotFound as exc:
            # A normalized v2+ tag cannot distinguish /vN from +incompatible.
            # Do not synthesize another module path or assume a minimum.
            major = tag.partition(".")[0]
            if major in {"v0", "v1"} or project.endswith("/" + major) or (
                project.startswith("gopkg.in/") and project.endswith("." + major)
            ):
                raise
            return Finding(_DOMAIN, "unknown", f"{project} {tag}: no exact go.mod ({exc})")
        floors = {project: _floor(document, project)}
        scope = tag
    floor = max(floors.values(), key=Version)
    state = "unknown"
    if re.fullmatch(_GO_FLOOR, value):
        state = "compatible" if Version(value) >= Version(floor) else "blocked"
    return Finding(
        _DOMAIN,
        state,
        f"{scope}: Go >= {floor}, local {value or 'unknown'}",
        tuple(f"{k}: go {v}" for k, v in sorted(floors.items())),
    )


def _perl_version(value: str) -> tuple[int, ...]:
    # Perl decimal 1.02 means v1.20.0, not v1.2.0.
    if not re.fullmatch(r"v?[0-9]{1,9}(?:\.[0-9]{1,9}){0,8}", value):
        raise ValueError("Unsupported Perl version")
    parts = value.removeprefix("v").split(".")
    if len(parts) == 2 and not value.startswith("v"):
        digits = parts.pop()
        parts.extend(digits[i : i + 3].ljust(3, "0") for i in range(0, len(digits), 3))
    return tuple(map(int, parts)) + (0,) * (9 - len(parts))


def _object(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("Invalid MetaCPAN object")
    return cast(dict[str, Any], value)


def _release(project: str, version: str, fetch: Fetch) -> dict[str, Any]:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_+-]{0,199}", project):
        raise ValueError("Not a CPAN distribution")
    _perl_version(version)
    terms = {"distribution": project, "version": version, "authorized": True}
    query = {"bool": {"filter": [{"term": {k: v}} for k, v in terms.items()]}}
    data = _object(
        json.loads(
            fetch(
                "https://fastapi.metacpan.org/v1/release/_search", body={"size": 2, "query": query}
            ),
            parse_float=str,
        )
    )
    hits = data["hits"]["hits"]
    if data.get("timed_out") or _object(data.get("_shards", {})).get("failed") or len(hits) != 1:
        raise ValueError("No unambiguous MetaCPAN result")
    record = hits[0]["_source"]
    if (
        record["distribution"] != project
        or str(record["version"]) != version
        or record["authorized"] is not True
    ):
        raise ValueError("MetaCPAN returned a different release")
    return _object(record["metadata"])


def _runtime(meta: dict[str, Any]) -> dict[str, Any]:
    if (
        meta.get("dynamic_config") not in (False, 0, "0")
        or str(meta["meta-spec"]["version"]) != "2"
    ):
        raise ValueError("Dynamic or unsupported CPAN metadata")
    runtime = _object(_object(meta.get("prereqs", {})).get("runtime", {}))
    if runtime.get("conflicts") or runtime.keys() - {
        "requires",
        "recommends",
        "suggests",
        "conflicts",
    }:
        raise ValueError("Unsupported runtime relationships")
    required = _object(runtime.get("requires", {}))
    if len(required) > 256:
        raise ValueError("Excessive runtime prerequisites")
    return required


@dataclass
class _Packages:
    inventory: Mapping[str, Subject]
    distributions: Mapping[str, list[Subject]]
    fetch: Fetch
    used: dict[str, str] = field(default_factory=dict[str, str])
    bindings: dict[str, str | None] = field(default_factory=dict[str, str | None])

    def binding(self, s: Subject, key: str) -> str | None:
        self.bindings[key] = mapped_package(key, s.mappings)
        return self.bindings[key]

    def tool(self, s: Subject, tool: str) -> str | None:
        name = self.binding(s, tool)
        if name and (version := s.versions.get(name)):
            self.used[name] = version
            return version
        return None

    def installed(self, s: Subject, module: str) -> str | None:
        if module == "perl":
            return self.tool(s, "perl")
        key = "cpanmodule." + module.lower().replace("::", ".")
        if name := self.binding(s, key):
            owner = self.inventory.get(name)
        else:
            # A name match only selects where to look. The manifest must prove the module.
            candidates = self.distributions.get(module.replace("::", "-"), [])
            owner = candidates[0] if len(candidates) == 1 else None
        if owner is None or owner.ecosystem != "CPAN" or not owner.project:
            return None
        self.used[owner.name] = owner.rpm_version or owner.version
        try:
            provider = _release(owner.project, owner.version, self.fetch)
            info = _object(_object(provider.get("provides", {})).get(module, {}))
        except _INVALID:
            return None
        version = info.get("version")
        return (
            version
            if isinstance(version, str) and re.fullmatch(r"v?[0-9.]{1,100}", version)
            else None
        )

    def cpan(self, s: Subject, project: str) -> Finding:
        version = s.candidate or s.version
        required = _runtime(_release(project, version, self.fetch))
        details: list[str] = []
        checks: set[str] = set()
        for module, expr in sorted(required.items()):
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_:]{0,100}", module) or not (
                isinstance(expr, str | int) and len(str(expr)) < 128 and str(expr).isprintable()
            ):
                raise ValueError("Invalid runtime prerequisite")
            observed = self.installed(s, module)
            try:
                minimum = _perl_version(str(expr).removeprefix(">=").strip())
                status = "compatible" if _perl_version(observed or "") >= minimum else "blocked"
            except ValueError:
                status = "unknown"
            checks.add(status)
            details.append(f"{module} requires {expr}: {observed or 'unknown'} ({status})")
        state = (
            "blocked" if "blocked" in checks else "unknown" if "unknown" in checks else "compatible"
        )
        return Finding(
            _DOMAIN, state, f"{project} {version}: {len(required)} runtime minimums", tuple(details)
        )


def poll_order(subjects: Sequence[Subject], now: int, *, explicit: bool) -> list[Subject]:
    """Preserve impact order inside each ecosystem, not across unrelated providers."""
    go = [s for s in subjects if s.ecosystem == "Go"]
    cpan = [
        s for s in subjects
        if s.ecosystem == "CPAN" and requirements_scope(s, explicit=explicit) == "check"
    ]
    # A single package can exhaust a small budget. Alternate first pick on
    # successive ten-minute polls; an empty lane leaves the other all the work.
    lanes = (cpan, go) if (now // 600) % 2 else (go, cpan)
    return [s for pair in zip_longest(*lanes) for s in pair if s is not None]


def prepare(
    subjects: Sequence[Subject], pool: FetchPool, *, explicit: bool
) -> Callable[[Subject], Iterable[Finding]]:
    """Index providers once. A sampled consumer can depend on any package in this stream."""
    groups: dict[str, list[Subject]] = {}
    for item in subjects:
        if item.ecosystem == "CPAN" and item.project:
            groups.setdefault(item.project, []).append(item)
    inventory = {item.name: item for item in subjects}

    def assess(s: Subject) -> Iterable[Finding]:
        if s.ecosystem not in {"Go", "CPAN"}:
            return ()
        return _check(
            s, _Packages(inventory, groups, pool.for_signals((s.name, _DOMAIN))),
            pool.for_signals((s.name, "yanked")), explicit,
        )

    return assess


def check_many(
    subjects: Sequence[Subject], pool: FetchPool,
    *, selected: frozenset[str] = frozenset()
) -> dict[str, tuple[Finding, ...]]:
    assess = prepare(subjects, pool, explicit=bool(selected))
    return {
        s.name: tuple(assess(s)) for s in subjects
        if s.ecosystem in {"Go", "CPAN"} and (not selected or s.name in selected)
    }


def _requirements(s: Subject, project: str, packages: _Packages) -> Finding:
    try:
        if s.ecosystem == "Go":
            return _go(s, project, packages.fetch, packages.tool(s, "go") or "")
        return packages.cpan(s, project)
    except FetchError:
        return Finding(_DOMAIN, "error", "Release metadata unavailable")
    except _INVALID:
        return Finding(_DOMAIN, "unknown", "No verified static release declarations")


def _compare(s: Subject, project: str, packages: _Packages) -> Finding:
    current = _requirements(replace(s, candidate=None), project, packages)
    if not s.candidate or (
        s.ecosystem == "Go" and "go" in s.monitors.get("upstream_requirements", {})
    ):
        return replace(current, summary=f"Current only: {current.summary}")
    target = _requirements(s, project, packages)
    # A blocked target is not necessarily a regression; a failed current read is not a pass.
    return replace(
        target,
        summary=f"Candidate {s.candidate}: {target.state}; current {s.version}: {current.state}",
        details=(
            f"Current — {current.summary}",
            *current.details,
            f"Candidate — {target.summary}",
            *target.details,
        ),
    )


def requirements_scope(s: Subject, *, explicit: bool) -> Literal["check", "skip", "inactive"]:
    """An unscheduled current-only check cannot withdraw a sampled observation."""
    if (
        s.ecosystem not in {"Go", "CPAN"} or not s.version or not s.project
        or monitor_disabled(_DOMAIN, s.disabled)
    ):
        return "inactive"
    rule = s.monitors.get("upstream_requirements", {})
    current = rule.get("current") is True or (s.ecosystem == "Go" and "go" in rule)
    if explicit or s.candidate or current:
        return "check"
    return "skip"


def _check(
    s: Subject, packages: _Packages, fetch_withdrawal: Fetch, explicit: bool
) -> Iterator[Finding]:
    if not s.project:
        return
    withdrawal = s.ecosystem == "Go" and "yanked" not in s.disabled
    requirements = requirements_scope(s, explicit=explicit) == "check"
    if s.ecosystem == "Go" and s.go_module and s.go_module != s.project:
        for domain, enabled in (("yanked", withdrawal), (_DOMAIN, requirements)):
            if enabled:
                yield Finding(domain, "unknown", "SPEC and upstream Go module disagree")
        return
    # The proxy list and pinned go.mod files can expire independently.
    deferred = None
    if withdrawal:
        try:
            yield _withdrawal(s.project, s.version, fetch_withdrawal)
        except BudgetReached as exc:
            deferred = exc
        except FetchError:
            yield Finding("yanked", "error", "Go proxy unavailable")
        except _INVALID:
            yield Finding("yanked", "unknown", "Go withdrawal evidence unavailable")
    if requirements:
        assessment = _compare(s, s.project, packages)
        yield replace(
            assessment,
            providers=tuple(sorted(packages.used.items())),
            bindings=tuple(sorted(packages.bindings.items())) or None,
        )
    if deferred is not None:
        raise deferred
