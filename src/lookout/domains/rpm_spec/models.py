# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Pure immutable RPM SPEC observation models, CVE/bundling extractors, and JSON codecs."""

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Any, Final, Literal, NotRequired, TypedDict, cast, get_args
from urllib.parse import urlsplit

from lookout.domains.contract import json_adapter
from lookout.kernel.db import StorageError, parse_finite_json_float, reject_nonfinite_json

PACKAGE_NAME_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}$")
SPEC_DOMAIN_ID: Final[str] = "rpm_spec"

type SpecFactState = Literal["ok", "partial"]
type SpecTargetStatus = Literal["ok", "not_applicable", "error"]
type CheckSectionState = Literal["absent", "empty", "comments", "nonempty", "unresolved"]

LOCKFILE_NAMES: Final[frozenset[str]] = frozenset(
    {
        "Cargo.lock",
        "Gemfile.lock",
        "go.sum",
        "package-lock.json",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "yarn.lock",
    }
)

_CHECK_STATES: Final[frozenset[str]] = frozenset(get_args(CheckSectionState.__value__))
_CVE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9])(CVE-\d{4}-\d{4,})(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_USABLE_VERSION_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._+~^]+$")
_CHANGELOG_HEADER_RE: Final[re.Pattern[str]] = re.compile(
    r"^%changelog(?=[ \t\r\n]|$)[^\n]*\n?",
    re.MULTILINE,
)
_ARCHIVE_SUFFIX_RE: Final[re.Pattern[str]] = re.compile(
    r"\.(?:tar(?:\.[a-z0-9]+)?|tgz|txz|tbz2|zip)$"
)
_VENDOR_TOKEN_RE: Final[re.Pattern[str]] = re.compile(r"(?<![a-z0-9])vendor(?:ed)?(?![a-z0-9])")
_MAX_PATCH_HEADER_BYTES: Final[int] = 32 * 1024


def is_usable_rpm_version(value: str | None) -> bool:
    """Return whether value is an expanded RPM version free of unresolved macro tokens."""
    return bool(
        value
        and value not in ("unknown", "None")
        and "MACRO" not in value
        and _USABLE_VERSION_RE.fullmatch(value)
    )


def extract_cve_ids(text: str) -> tuple[str, ...]:
    """Extract sorted uppercase CVE-YYYY-NNNN+ identifiers bounded away from alphanumerics."""
    return tuple(sorted({match.group(1).upper() for match in _CVE_RE.finditer(text)}))


def extract_patch_header_cves(patch_bytes: bytes) -> tuple[str, ...]:
    """Extract CVE identifiers from a patch preamble before the first unified diff hunk."""
    prefix = patch_bytes[:_MAX_PATCH_HEADER_BYTES]
    hunk_pos = prefix.find(b"\n@@ ")
    header = prefix[:hunk_pos] if hunk_pos >= 0 else prefix
    return extract_cve_ids(header.decode("utf-8", errors="replace"))


def extract_spec_changelog_cves(spec_bytes: bytes) -> tuple[str, ...]:
    """Extract CVE identifiers from the %changelog section of raw SPEC bytes."""
    text = spec_bytes.decode("utf-8", errors="replace")
    match = _CHANGELOG_HEADER_RE.search(text)
    if match is None:
        return ()
    return extract_cve_ids(text[match.end() :])


def location_basename(raw_location: str) -> str:
    """Return the POSIX filename component of a SourceN or PatchN URL or path."""
    try:
        path = urlsplit(raw_location).path
    except ValueError:
        path = raw_location
    return PurePosixPath(path).name


def _is_vendor_archive_name(filename: str, *, pkg_folded: str) -> bool:
    lower = filename.casefold()
    archive_match = _ARCHIVE_SUFFIX_RE.search(lower)
    if archive_match is None:
        return False
    stem = lower[: archive_match.start()]
    if stem == "node_modules":
        return True
    if pkg_folded == "vendor":
        return False
    return _VENDOR_TOKEN_RE.search(stem) is not None


def detect_bundling_signals(
    package_name: str,
    tree_rel_paths: Iterable[str],
    source_locations: Iterable[str],
    provided_capabilities: Iterable[tuple[str, str | None]],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Classify committed lockfiles, opaque vendor artifacts, and RPM bundled() provides."""
    pkg_folded = package_name.casefold()
    lockfiles: set[str] = set()
    vendor_artifacts: set[str] = set()

    for rel_path in tree_rel_paths:
        rel = PurePosixPath(rel_path)
        basename = rel.name
        if not basename:
            continue
        if len(rel.parts) > 1 and rel.parts[0] == "vendor":
            vendor_artifacts.add("vendor/")
        if basename in LOCKFILE_NAMES:
            lockfiles.add(rel_path)
        if _is_vendor_archive_name(basename, pkg_folded=pkg_folded):
            vendor_artifacts.add(basename)

    for loc in source_locations:
        basename = location_basename(loc)
        if basename and _is_vendor_archive_name(basename, pkg_folded=pkg_folded):
            vendor_artifacts.add(basename)

    bundled_provides: set[str] = set()
    for cap_name, constraint in provided_capabilities:
        if cap_name.startswith("bundled(") and cap_name.endswith(")"):
            bundled_provides.add(f"{cap_name} {constraint}" if constraint else cap_name)

    return (
        tuple(sorted(lockfiles)),
        tuple(sorted(vendor_artifacts)),
        tuple(sorted(bundled_provides)),
    )


@dataclass(frozen=True, slots=True)
class SpecFileRef:
    """Expanded SourceN or PatchN entry emitted for an evaluated target."""

    number: int
    location: str


@dataclass(frozen=True, slots=True)
class SpecChangelogEntry:
    """Single Git commit history entry touching SPECS/<package>/."""

    commit: str
    date: str
    author: str
    subject: str
    signed_off_by: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class DisabledCheck:
    """One SPEC edit that restored commands on this target; None denotes %check -a."""

    line: int
    option: str | None = None

    def __post_init__(self) -> None:
        if self.line < 1 or (self.option is not None and not self.option):
            raise ValueError("invalid disabled_by evidence")


type RuntimeOwners = tuple[tuple[str, str | None, tuple[str, ...]], ...]


@dataclass(frozen=True, slots=True)
class TargetSpecSummary:
    """Per-target SPEC evaluation outcome persisted inside SpecFact.targets."""

    target_id: str
    architecture: str
    status: SpecTargetStatus
    version: str | None = None
    release: str | None = None
    buildsystem: str | None = None
    check_state: CheckSectionState | None = None
    check_excerpt: str | None = None
    patches: tuple[SpecFileRef, ...] = ()
    subpackages: tuple[str, ...] = ()
    provides_count: int = 0
    requires_build_count: int = 0
    requires_run_count: int = 0
    error: str | None = None
    disabled_by: DisabledCheck | None = None
    rpm_name: str | None = None
    runtime_owners: RuntimeOwners = ()

    def owners_for(self, capability_name: str, version_constraint: str | None) -> tuple[str, ...]:
        """Return the binary headers that declared this exact runtime requirement."""
        for name, constraint, owners in self.runtime_owners:
            if name == capability_name and constraint == version_constraint:
                return owners
        return ()

    def __post_init__(self) -> None:
        if self.disabled_by and (
            self.status != "ok" or self.check_state not in ("absent", "empty", "comments")
        ):
            raise ValueError("disabled_by requires a successfully evaluated inactive %check")
        if self.rpm_name is not None and (not self.rpm_name or self.status != "ok"):
            raise ValueError("RPM Name requires a successful target")
        if self.runtime_owners:
            binaries = {self.rpm_name, *self.subpackages}
            if not self.rpm_name or any(
                not cap or not owners or not binaries.issuperset(owners)
                for cap, _, owners in self.runtime_owners
            ):
                raise ValueError("invalid runtime requirement owner")


@dataclass(frozen=True, slots=True)
class SpecFact:
    """Structured rpm_spec observation evidence stored in observations.fact_json."""

    spec_path: str
    spec_sha256: str
    spec_commit: str
    name: str
    version: str | None
    release: str | None
    summary: str | None
    license: str | None
    url: str | None
    description: str | None
    buildsystem: str | None
    go_module: str | None
    sources: tuple[SpecFileRef, ...]
    subpackages: tuple[str, ...]
    patch_cves: tuple[str, ...]
    changelog_cves: tuple[str, ...]
    lockfiles: tuple[str, ...]
    vendor_artifacts: tuple[str, ...]
    bundled_provides: tuple[str, ...]
    targets: Mapping[str, TargetSpecSummary]
    changelog: tuple[SpecChangelogEntry, ...] | None = ()

    @property
    def rpm_name(self) -> str | None:
        """Only a consensus of successful headers can identify a source RPM."""
        names = {t.rpm_name for t in self.targets.values() if t.status == "ok"}
        return names.pop() if len(names) == 1 else None

    @property
    def cve_ids(self) -> tuple[str, ...]:
        """Return the sorted union of active Patch* CVEs and %changelog CVEs."""
        return tuple(sorted(set(self.patch_cves) | set(self.changelog_cves)))

    @property
    def has_bundled_vendor(self) -> bool:
        """Return whether lockfiles, vendor artifacts, or bundled() provides exist."""
        return bool(self.lockfiles or self.vendor_artifacts or self.bundled_provides)


@dataclass(frozen=True, slots=True)
class SourceIdentity:
    """Consensus release and every Source0 candidate, without target or history payloads."""

    name: str
    spec_commit: str
    version: str | None
    sources: tuple[SpecFileRef, ...]
    url: str | None = None
    go_module: str | None = None

    def __post_init__(self) -> None:
        if not self.name or not self.spec_commit:
            raise ValueError("empty SPEC identity")
        if any(ref.number < 0 or not ref.location for ref in self.sources):
            raise ValueError("invalid SPEC source")


class _TargetOutcome(TypedDict):
    architecture: str
    status: SpecTargetStatus
    error: NotRequired[str | None]
    rpm_name: NotRequired[str | None]
    version: NotRequired[str | None]


class SpecOutcomes(TypedDict):
    """The part of a SPEC snapshot needed to attribute target-scoped edges."""

    name: str
    spec_commit: str
    version: NotRequired[str | None]
    targets: dict[str, _TargetOutcome]


def decode_spec_outcomes(raw: str) -> SpecOutcomes:
    """Read target outcomes without constructing file lists or Git history."""
    return json_adapter(SpecOutcomes).validate_json(raw, strict=True)


def current_source_identity(
    raw: str | None, *, name: str, spec_commit: str | None, packaged_version: str | None
) -> SourceIdentity | None:
    """A retained SPEC fact is not evidence about a replacement package or release."""
    if raw is None:
        return None
    try:
        source: SourceIdentity = json_adapter(SourceIdentity).validate_json(raw, strict=True)
    except ValueError:
        pass
    else:
        expected = (name, spec_commit, packaged_version)
        return source if (source.name, source.spec_commit, source.version) == expected else None
    # Leave the validation exception behind: it may contain the original source payload.
    raise StorageError(f"invalid SPEC source identity for {name!r}")


def encode_spec_fact(fact: SpecFact) -> str:
    """Serialize in declaration order, keeping explicit nulls except absent edit evidence."""
    omit = {
        tid: {"target_id"} if item.disabled_by else {"target_id", "disabled_by"}
        for tid, item in fact.targets.items()
    }
    return (
        json_adapter(SpecFact)
        .dump_json(
            replace(fact, targets=dict(fact.targets)), exclude={"targets": omit}, warnings="error"
        )
        .decode()
    )


def _req_str(obj: Mapping[str, Any], key: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val:
        raise ValueError(f"SpecFact.{key} must be a non-empty string")
    return val


def _opt_str(obj: Mapping[str, Any], key: str) -> str | None:
    val = obj.get(key)
    if val is not None and not isinstance(val, str):
        raise ValueError(f"SpecFact.{key} must be a string or null")
    return val


def _req_nonneg_int(obj: Mapping[str, Any], key: str) -> int:
    val = obj.get(key)
    if not isinstance(val, int) or isinstance(val, bool) or val < 0:
        raise ValueError(f"SpecFact.{key} must be a non-negative integer")
    return val


def _str_tuple(obj: Mapping[str, Any], key: str) -> tuple[str, ...]:
    raw = obj.get(key)
    if not isinstance(raw, list):
        raise ValueError(f"SpecFact.{key} must be a list of strings")
    items = cast(list[object], raw)
    out: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise ValueError(f"SpecFact.{key} items must be strings")
        out.append(item)
    return tuple(out)


def _decode_file_refs(obj: Mapping[str, Any], key: str) -> tuple[SpecFileRef, ...]:
    raw = obj.get(key)
    if not isinstance(raw, list):
        raise ValueError(f"SpecFact.{key} must be a list")
    out: list[SpecFileRef] = []
    for item in cast(list[object], raw):
        if not isinstance(item, dict):
            raise ValueError(f"SpecFact.{key} entries must be objects")
        d = cast(dict[str, Any], item)
        out.append(
            SpecFileRef(number=_req_nonneg_int(d, "number"), location=_req_str(d, "location"))
        )
    return tuple(out)


def _decode_disabled_by(raw: object) -> DisabledCheck | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("disabled_by must be an object")
    data = cast(dict[str, Any], raw)
    return DisabledCheck(_req_nonneg_int(data, "line"), _opt_str(data, "option"))


def _decode_target_summary(tid: str, raw: object) -> TargetSpecSummary:
    if not tid:
        raise ValueError("SpecFact.targets keys must be non-empty target_ids")
    if not isinstance(raw, dict):
        raise ValueError("SpecFact.targets values must be objects")
    d = cast(dict[str, Any], raw)
    if "target_id" in d and _req_str(d, "target_id") != tid:
        raise ValueError(f"target_id {d['target_id']!r} conflicts with targets mapping key {tid!r}")
    status = _req_str(d, "status")
    if status not in ("ok", "not_applicable", "error"):
        raise ValueError(f"invalid target status {status!r}")
    check_raw = _opt_str(d, "check_state")
    if check_raw is not None and check_raw not in _CHECK_STATES:
        raise ValueError(f"invalid check_state {check_raw!r}")
    return TargetSpecSummary(
        target_id=tid,
        architecture=_req_str(d, "architecture"),
        status=status,
        version=_opt_str(d, "version"),
        release=_opt_str(d, "release"),
        buildsystem=_opt_str(d, "buildsystem"),
        check_state=cast(CheckSectionState | None, check_raw),
        check_excerpt=_opt_str(d, "check_excerpt"),
        disabled_by=_decode_disabled_by(d.get("disabled_by")),
        patches=_decode_file_refs(d, "patches"),
        subpackages=_str_tuple(d, "subpackages"),
        provides_count=_req_nonneg_int(d, "provides_count"),
        requires_build_count=_req_nonneg_int(d, "requires_build_count"),
        requires_run_count=_req_nonneg_int(d, "requires_run_count"),
        error=_opt_str(d, "error"),
        rpm_name=_opt_str(d, "rpm_name"),
        runtime_owners=json_adapter(RuntimeOwners).validate_python(d.get("runtime_owners", [])),
    )


def _decode_changelog(obj: Mapping[str, Any]) -> tuple[SpecChangelogEntry, ...] | None:
    if "changelog" not in obj:
        return ()
    raw = obj["changelog"]
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise ValueError("SpecFact.changelog must be a list or null")
    out: list[SpecChangelogEntry] = []
    for item in cast(list[object], raw):
        if not isinstance(item, dict):
            raise ValueError("SpecFact.changelog entries must be objects")
        d = cast(dict[str, Any], item)
        raw_author = d.get("author")
        raw_subject = d.get("subject")
        out.append(
            SpecChangelogEntry(
                commit=_req_str(d, "commit"),
                date=_req_str(d, "date"),
                author=raw_author if isinstance(raw_author, str) else "",
                subject=raw_subject if isinstance(raw_subject, str) else "",
                signed_off_by=_str_tuple(d, "signed_off_by"),
            )
        )
    return tuple(out)


def decode_spec_fact(raw: str) -> SpecFact:
    """Decode and validate SpecFact from observations.fact_json."""
    parsed = json.loads(
        raw,
        parse_float=parse_finite_json_float,
        parse_constant=reject_nonfinite_json,
    )
    if not isinstance(parsed, dict):
        raise ValueError("SpecFact JSON must decode to an object")
    d = cast(dict[str, Any], parsed)
    raw_targets = d.get("targets")
    if not isinstance(raw_targets, dict):
        raise ValueError("SpecFact.targets must be an object")
    targets = {
        str(tid): _decode_target_summary(str(tid), val)
        for tid, val in cast(dict[str, object], raw_targets).items()
    }
    return SpecFact(
        spec_path=_req_str(d, "spec_path"),
        spec_sha256=_req_str(d, "spec_sha256"),
        spec_commit=_req_str(d, "spec_commit"),
        name=_req_str(d, "name"),
        version=_opt_str(d, "version"),
        release=_opt_str(d, "release"),
        summary=_opt_str(d, "summary"),
        license=_opt_str(d, "license"),
        url=_opt_str(d, "url"),
        description=_opt_str(d, "description"),
        buildsystem=_opt_str(d, "buildsystem"),
        go_module=_opt_str(d, "go_module"),
        sources=_decode_file_refs(d, "sources"),
        subpackages=_str_tuple(d, "subpackages"),
        patch_cves=_str_tuple(d, "patch_cves"),
        changelog_cves=_str_tuple(d, "changelog_cves"),
        lockfiles=_str_tuple(d, "lockfiles"),
        vendor_artifacts=_str_tuple(d, "vendor_artifacts"),
        bundled_provides=_str_tuple(d, "bundled_provides"),
        targets=MappingProxyType(targets),
        changelog=_decode_changelog(d),
    )
