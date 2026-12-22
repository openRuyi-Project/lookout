# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Immutable upstream version models, Source0 provenance, RPM/ecosystem comparison, and codecs."""

import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Literal, cast, get_args
from urllib.parse import SplitResult, unquote, urlsplit, urlunsplit

from lookout.config import PackagePolicy, VersionTrack
from lookout.config.versions import CRATE_NAME, RELEASE_TRIPLE, crate_series
from lookout.domains.contract import decode_record, json_adapter
from lookout.domains.rpm_spec.models import SourceIdentity, SpecFact, is_usable_rpm_version

VERSION_DOMAIN_ID: Final[str] = "upstream_version"
MAX_VERSION_LEN: Final[int] = 200

type _SpecSource = SourceIdentity | SpecFact
type VersionFactState = Literal[
    "current",
    "outdated",
    "ahead",
    "changed",
    "not_applicable",
    "untracked",
    "unknown",
]

_VALID_FACT_STATES = frozenset(get_args(VersionFactState.__value__))
_COMMIT_HASH_RE: Final[re.Pattern[str]] = re.compile(r"^(?:[a-f0-9]{40}|[a-f0-9]{64})$")
_GO_ROOT_MODULE_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9.-]*\.[a-z0-9-]+$")
_GO_RESERVED_PREFIX_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])$"
)
_GO_PATH_MODULE_RE: Final[re.Pattern[str]] = re.compile(
    r"^[a-zA-Z0-9.-]+\.[a-zA-Z0-9.-]+/[A-Za-z0-9_./+~-]+$"
)
_GO_BAD_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(r"!(?![a-z])")
_GO_UPPER_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(r"!([a-z])")
_GO_TAG_ARCHIVE_RE: Final[re.Pattern[str]] = re.compile(
    r"^/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/archive/(?:refs/tags/)?v([0-9A-Za-z.+-]+)\.(?:tar\.gz|zip)$"
)
_GO_PREVIEW_PATCH_RE: Final[re.Pattern[str]] = re.compile(r"^([A-Za-z]+)-([0-9]+)$")
_PYPI_POST_RE: Final[re.Pattern[str]] = re.compile(r"\.post(?=[0-9]+$)")
_REPO_SEGMENT_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_.-]+$")
_SNAPSHOT_SUFFIX_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^|[+~^.-])git(?:([0-9]+)\.)?([a-f0-9]{7,64})$"
)
_BAD_BRANCH_CHAR_RE: Final[re.Pattern[str]] = re.compile(r"[\s~^:?*\[\\]")

_SEMVER_RE: Final[re.Pattern[str]] = re.compile(
    rf"^(?P<base>{RELEASE_TRIPLE.pattern})"
    r"(?:-(?P<preview>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
_SHA_GROUP = r"(?P<commit>[a-f0-9]{40}|[a-f0-9]{64})"
_EXT_GROUP = r"\.(?:tar\.(?:gz|xz|bz2)|zip)"
_FILE_GROUP = r"/[A-Za-z0-9_.+-]+" + _EXT_GROUP
_CODELOAD_COMMIT_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?P<repo>/[^/]+/[^/]+)/(?:tar\.gz|zip)/" + _SHA_GROUP + r"$"
)
_GITLAB_COMMIT_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?P<repo>/.+?)/-/archive/" + _SHA_GROUP + _FILE_GROUP + r"$"
)
_CGIT_COMMIT_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?P<repo>/.+?)/snapshot/[A-Za-z0-9_.+-]+-" + _SHA_GROUP + _EXT_GROUP + r"$"
)
_FORGE_COMMIT_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?P<repo>/.+?)/archive/" + _SHA_GROUP + r"(?:" + _EXT_GROUP + r"|" + _FILE_GROUP + r")$"
)


@dataclass(frozen=True, slots=True)
class TrackProbeEvidence:
    """Stream-independent upstream track probe outcome stored in upstream_evidence."""

    track_id: str
    source: str
    track_fingerprint: str
    version: str
    revision: str | None = None
    revision_committed_at: str | None = None

    def __post_init__(self) -> None:
        if not self.track_id or not self.source or not self.track_fingerprint:
            raise ValueError("TrackProbeEvidence requires non-empty track identity fields")
        if not is_valid_version_token(self.version):
            raise ValueError("TrackProbeEvidence.version must be a bounded single-line string")
        if self.revision is not None and not is_commit_hash(self.revision):
            raise ValueError("TrackProbeEvidence.revision must be a 40- or 64-hex commit digest")

    def matches(self, track: VersionTrack) -> bool:
        return (
            self.track_id == track.track_id
            and self.source == track.source
            and self.track_fingerprint == track.fingerprint
        )


@dataclass(frozen=True, slots=True)
class SourceReleaseEvidence:
    """Registry release identity extracted from a verified SPEC Source0 archive URL."""

    ecosystem: str
    name: str
    version: str
    url: str

    def __post_init__(self) -> None:
        if not all((self.ecosystem, self.name, self.version, self.url)):
            raise ValueError("incomplete source release")


@dataclass(frozen=True, slots=True)
class SourceRevisionEvidence:
    """Commit snapshot identity corroborated between SPEC Source0 and packaged version."""

    repository: str
    branch: str
    current_commit: str
    latest_commit: str | None
    packaged_date: str | None
    latest_committed_at: str | None
    forge: str

    def __post_init__(self) -> None:
        if not all((self.repository, self.branch, self.forge)) or not is_commit_hash(
            self.current_commit
        ):
            raise ValueError("incomplete source revision")
        if self.latest_commit is not None and not is_commit_hash(self.latest_commit):
            raise ValueError("invalid upstream commit")


@dataclass(frozen=True, slots=True)
class WatchedTrackFact:
    """Observed upstream state for one explicit auxiliary watch track."""

    track_id: str
    source: str
    track_fingerprint: str
    version: str | None
    revision: str | None = None
    revision_committed_at: str | None = None
    observed_at: int | None = None
    stale_at: int | None = None
    error: str | None = None

    def __post_init__(self) -> None:
        if not self.track_id or not self.source or not self.track_fingerprint:
            raise ValueError("incomplete watch identity")


@dataclass(frozen=True, slots=True)
class UpstreamVersionFact:
    """Per-(stream, package) upstream version comparison and watched-track evidence."""

    name: str
    fact_state: VersionFactState
    packaged_version: str | None
    spec_commit: str | None
    comparison_track: str | None
    comparison_source: str | None
    comparison_track_fingerprint: str | None
    track_label: str | None
    latest_version: str | None
    upstream_id: str | None
    reason: str | None = None
    source_release: SourceReleaseEvidence | None = None
    revision: SourceRevisionEvidence | None = None
    watches: tuple[WatchedTrackFact, ...] = ()

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("UpstreamVersionFact.name must be non-empty")
        if self.fact_state not in _VALID_FACT_STATES:
            raise ValueError(f"unsupported UpstreamVersionFact.fact_state {self.fact_state!r}")
        object.__setattr__(self, "watches", tuple(self.watches))

    def matches_comparison(self, policy: PackagePolicy, track: VersionTrack | None) -> bool:
        """A reused track ID need not refer to the same upstream."""
        return (
            self.comparison_track == policy.comparison_track
            and (track is None or track.track_id == self.comparison_track)
            and self.comparison_track_fingerprint == (track.fingerprint if track else None)
        )

    def matches_tracking(
        self, policy: PackagePolicy, track: VersionTrack | None, watches: tuple[VersionTrack, ...]
    ) -> bool:
        """A changed watch or label requires a refresh, not a different upgrade candidate."""
        return (
            self.matches_comparison(policy, track)
            and self.track_label == policy.track_label
            and tuple((w.track_id, w.track_fingerprint) for w in self.watches)
            == tuple((w.track_id, w.fingerprint) for w in watches)
        )

    def release_candidate(
        self,
        policy: PackagePolicy,
        track: VersionTrack | None,
        *,
        spec_commit: str | None,
        packaged_version: str | None,
    ) -> tuple[str, str] | None:
        """Bind a fresh comparison to its packaging input and project, not labels or watches."""
        if (
            track
            and self.fact_state == "outdated"
            and self.latest_version
            and track.accepts_version(self.latest_version)
            and self.upstream_id
            and spec_commit
            and packaged_version
            and self.spec_commit == spec_commit
            and self.packaged_version == packaged_version
            and self.matches_comparison(policy, track)
            and self.upstream_id == track_upstream_id(track)
        ):
            return self.upstream_id, self.latest_version
        return None


@dataclass(frozen=True, slots=True)
class VersionStatusMeta:
    """Display label and CSS badge kind for an upstream_version fact_state."""

    text: str
    kind: str


_VERSION_STATUS_META: Final[Mapping[str, VersionStatusMeta]] = {
    "current": VersionStatusMeta("Current", "ok"),
    "outdated": VersionStatusMeta("Outdated", "warn"),
    "changed": VersionStatusMeta("Commit changed", "warn"),
    "ahead": VersionStatusMeta("Ahead", "neutral"),
    "not_applicable": VersionStatusMeta("Not applicable", "neutral"),
    "untracked": VersionStatusMeta("Untracked", "neutral"),
    "unknown": VersionStatusMeta("Unknown", "neutral"),
}


def describe_version_state(state: str) -> VersionStatusMeta:
    """Map a stored version_state token to a human-readable badge descriptor."""
    return _VERSION_STATUS_META.get(state, _VERSION_STATUS_META["unknown"])


def is_valid_version_token(value: object) -> bool:
    """Return whether value is a non-empty, single-line upstream version string <= 200 chars."""
    return (
        isinstance(value, str)
        and 1 <= len(value) <= MAX_VERSION_LEN
        and not value.isspace()
        and value.isprintable()
    )


def is_commit_hash(value: object) -> bool:
    """Return whether value is a lowercase 40-char SHA-1 or 64-char SHA-256 commit digest."""
    return isinstance(value, str) and bool(_COMMIT_HASH_RE.fullmatch(value))


def normalize_revision_time(value: object) -> str | None:
    """Normalize a timezone-aware ISO-8601 timestamp to UTC, rejecting naive strings."""
    if not isinstance(value, str) or not value:
        return None
    try:
        stamp = datetime.fromisoformat(value)
        return stamp.astimezone(UTC).isoformat() if stamp.tzinfo is not None else None
    except OverflowError, ValueError:
        return None


def crate_versions(
    records: Iterable[object], project: str | None, *, api: bool = False
) -> dict[str, dict[str, object]]:
    """Retain exact artifact keys for withdrawals; both endpoints describe the same crate."""
    name_key, version_key = ("crate", "num") if api else ("name", "vers")
    versions: dict[str, dict[str, object]] = {}
    for value in records:
        if not isinstance(value, dict):
            raise ValueError("Invalid crate record")
        row = cast(dict[str, object], value)
        name, version = row.get(name_key), row.get(version_key)
        if not isinstance(name, str) or not CRATE_NAME.fullmatch(name):
            raise ValueError("Invalid crate name")
        if project is not None and name != project:
            raise ValueError("Cargo project mismatch")
        project = name
        if not isinstance(version, str) or not parse_semver(version) or version in versions:
            raise ValueError("Invalid or duplicate crate release")
        versions[version] = row
    if not versions:
        raise ValueError("Empty crate response")
    return versions


def cargo_index(document: bytes | str, project: str | None) -> dict[str, dict[str, object]]:
    return crate_versions(map(json.loads, document.splitlines()), project)


def active_crate_versions(versions: Mapping[str, Mapping[str, object]]) -> tuple[str, ...]:
    """Keep exact non-withdrawn artifacts until the consumer has selected a release."""
    if any(type(row.get("yanked")) is not bool for row in versions.values()):
        raise ValueError("Unknown withdrawal status")
    return tuple(v for v, row in versions.items() if not row["yanked"])


def ambiguous_crate_bases(active: Iterable[str]) -> set[str]:
    """Historical indexes can contain multiple live builds at the same precedence."""
    counts = Counter(v.partition("+")[0] for v in active)
    return {base for base, count in counts.items() if count > 1}


def active_crate_releases(
    document: bytes | str, project: str | None = None
) -> tuple[str, tuple[str, ...]]:
    versions = cargo_index(document, project)
    name = str(next(iter(versions.values()))["name"])
    return name, active_crate_versions(versions)


def crate_series_heads(releases: tuple[str, ...]) -> dict[str, str]:
    """Resolve stable Cargo lines identically for a borrowed index and a fresh probe."""
    heads: dict[str, str] = {}
    for release in releases:
        # The index decoder already proved SemVer. A hyphen inside +build is not a preview.
        base = release.partition("+")[0]
        if "-" in base:
            continue
        line = crate_series(base)
        if line not in heads or semver_sort_key(base) > semver_sort_key(heads[line]):
            heads[line] = base
    # Reject a tied winner, not the history. Dropping ties before max would
    # silently promote an older release to "latest".
    ambiguous = ambiguous_crate_bases(releases)
    return {line: head for line, head in heads.items() if head not in ambiguous}


def parse_semver(value: str | None) -> tuple[str, str | None] | None:
    """Parse strict SemVer 2.0.0 returning (numeric_base, prerelease_or_None)."""
    if not isinstance(value, str) or len(value) > MAX_VERSION_LEN:
        return None
    match = _SEMVER_RE.fullmatch(value)
    if match is None:
        return None
    preview = match["preview"]
    if preview and any(
        part.isdigit() and len(part) > 1 and part.startswith("0") for part in preview.split(".")
    ):
        return None
    return match["base"], preview


def semver_sort_key(
    value: str,
) -> tuple[tuple[int, int, int], bool, tuple[tuple[int, int | str], ...]]:
    """Build a SemVer 2.0.0 comparison key where formal releases sort after prereleases."""
    parsed = parse_semver(value)
    if parsed is None:
        raise ValueError(f"invalid semantic version {value!r}")
    base, preview = parsed
    major, minor, patch = (int(part) for part in base.split("."))
    pre_key = tuple(
        (0, int(part)) if part.isdigit() else (1, part)
        for part in (preview or "").split(".")
        if part
    )
    return (major, minor, patch), not bool(pre_key), pre_key


_RPM_SEGMENT = re.compile(r"[A-Za-z]+|[0-9]+|[~^]")


def rpm_version_key(version: str) -> tuple[tuple[int, int, str], ...]:
    """Build a total-order key for RPM VERSION or RELEASE (`~` < end < `^` < alpha < num)."""
    key: list[tuple[int, int, str]] = []
    for part in _RPM_SEGMENT.findall(version):
        if part.isdigit():
            part = part.lstrip("0")
            key.append((4, len(part), part))
        elif part.isalpha():
            key.append((3, 0, part))
        else:
            key.append((0 if part == "~" else 2, 0, ""))
    key.append((1, 0, ""))
    return tuple(key)


def rpm_vercmp(left: str, right: str) -> int:
    """Compare RPM VERSION without epoch or release, also in non-RPM readers."""
    if left == right:
        return 0
    a, b = rpm_version_key(left), rpm_version_key(right)
    return (a > b) - (a < b)


def resolve_plugin_request_url(entry: Mapping[str, Any]) -> str:
    """Resolve mutually exclusive registry identity or explicit URL for custom nvchecker plugins."""
    source = entry.get("source")
    field = {"crates_index": "cratesio", "anitya_stable": "anitya_id"}.get(
        source if isinstance(source, str) else ""
    )
    if field and field in entry:
        if "url" in entry:
            raise ValueError(f"{source}: choose {field} or url, not both")
        value = entry[field]
        if source == "crates_index":
            if not isinstance(value, str) or not CRATE_NAME.fullmatch(value):
                raise ValueError("crates_index: invalid cratesio name")
            lower = value.lower()
            if len(lower) == 1:
                prefix = "1"
            elif len(lower) == 2:
                prefix = "2"
            elif len(lower) == 3:
                prefix = f"3/{lower[0]}"
            else:
                prefix = f"{lower[:2]}/{lower[2:4]}"
            return f"https://index.crates.io/{prefix}/{lower}"
        if type(value) is not int or not (1 <= value <= 999_999_999_999):
            raise ValueError("anitya_stable: anitya_id must be a positive project ID")
        return f"https://release-monitoring.org/api/v2/versions/?project_id={value}"

    url = entry.get("url")
    if not isinstance(url, str) or not url:
        raise ValueError("source requires a URL or registry identity")
    return url


def is_valid_go_module_path(module: str) -> bool:
    """Validate a Go module path according to Go proxy module naming rules."""
    if not (1 <= len(module) <= 512):
        return False
    if "/" not in module:
        prefix = module.partition(".")[0]
        return bool(
            _GO_ROOT_MODULE_RE.fullmatch(module) and not _GO_RESERVED_PREFIX_RE.fullmatch(prefix)
        )
    return bool(
        _GO_PATH_MODULE_RE.fullmatch(module)
        and not any(part in ("", ".", "..") for part in module.split("/"))
    )


def _split_https_url(raw_url: str, *, allow_fragment: bool) -> SplitResult | None:
    if len(raw_url) > 8192:
        return None
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or parsed.query
        or (not allow_fragment and parsed.fragment)
    ):
        return None
    return parsed


def _crates_index_identity(path: str) -> tuple[str, str] | None:
    name = path.rsplit("/", 1)[-1]
    if not CRATE_NAME.fullmatch(name):
        return None
    canonical = resolve_plugin_request_url({"source": "crates_index", "cratesio": name})
    return ("crates.io", name) if path == urlsplit(canonical).path else None


def _go_proxy_identity(path: str) -> tuple[str, str] | None:
    if not path.endswith("/@latest"):
        return None
    escaped = unquote(path[1 : -len("/@latest")])
    if _GO_BAD_ESCAPE_RE.search(escaped):
        return None
    module = _GO_UPPER_ESCAPE_RE.sub(lambda m: m.group(1).upper(), escaped)
    return ("Go", module) if is_valid_go_module_path(module) else None


def _pep440_order(lhs: str, rhs: str) -> int | None:
    from packaging.version import InvalidVersion, Version

    try:
        left = Version(lhs)
        right = Version(rhs)
    except InvalidVersion:
        return None
    return (left > right) - (left < right)


def _direct_registry_identity(source: str, options: Mapping[str, Any]) -> tuple[str, str] | None:
    if source == "cpan" and isinstance(cpan := options.get("cpan"), str) and cpan:
        return ("CPANModule" if "::" in cpan else "CPAN", cpan)
    if source == "pypi" and isinstance(pypi := options.get("pypi"), str) and pypi:
        from packaging.utils import canonicalize_name

        return ("PyPI", canonicalize_name(pypi))
    # Only the sparse URL is lowercased. The archive and index records retain the name.
    if (
        source in ("cratesio", "crates_index") and "url" not in options
        and isinstance(crate := options.get("cratesio"), str) and CRATE_NAME.fullmatch(crate)
    ):
        return ("crates.io", crate)
    return None


def track_registry_identity(source: str, options: Mapping[str, Any]) -> tuple[str, str] | None:
    """Derive protocol-verified (ecosystem, package_name) from a configured VersionTrack."""
    direct = _direct_registry_identity(source, options)
    if direct is not None:
        return direct
    try:
        req_url = resolve_plugin_request_url({"source": source, **options})
    except ValueError:
        return None
    parsed = _split_https_url(req_url, allow_fragment=False)
    if parsed is None:
        return None
    if source in ("regex", "crates_index") and parsed.hostname == "index.crates.io":
        return _crates_index_identity(parsed.path)
    if source in ("jq", "go_proxy") and parsed.hostname in (
        "proxy.golang.org",
        "proxy.golang.com.cn",
    ):
        return _go_proxy_identity(parsed.path)
    return None


def _non_registry_id(track: VersionTrack) -> str | None:
    if track.source in ("git", "github", "gitlab", "gitea"):
        # This ID is searchable. A transport URL may contain credentials or tokens.
        repository = _configured_track_repo_url(track)
        parsed = _split_https_url(repository, allow_fragment=False)
        if (
            parsed is None
            or not parsed.hostname
            or not _archive_repository(parsed.hostname, parsed.path)
        ):
            return None
        return repository if track.source == "git" else repository.removeprefix("https://")
    if track.source == "anitya_stable" and type(aid := track.options.get("anitya_id")) is int:
        return f"anitya:{aid}"
    return None


def _track_identifiers(track: VersionTrack) -> tuple[tuple[str, str] | None, str | None]:
    ident = track_registry_identity(track.source, track.options)
    return ident, f"{ident[0]}:{ident[1]}" if ident else _non_registry_id(track)


def track_upstream_id(track: VersionTrack) -> str | None:
    """Derive a searchable upstream identifier string for FTS5 trigram indexing."""
    return _track_identifiers(track)[1]


def tracks_commits(source: str, options: Mapping[str, Any]) -> bool:
    """Return whether a track observes branch commit digests rather than release versions."""
    if source == "git":
        return options.get("use_commit") is True
    return (
        source in ("github", "gitlab", "gitea")
        and bool(options.get("branch"))
        and not any(
            options.get(flag)
            for flag in ("use_latest_tag", "use_latest_release", "use_max_tag", "use_max_release")
        )
    )


def observed_track_commit(track: VersionTrack, evidence: TrackProbeEvidence) -> str | None:
    """Extract the verified target commit digest from a commit-tracking TrackProbeEvidence."""
    if not tracks_commits(track.source, track.options):
        return None
    candidate = evidence.version if track.source == "git" else evidence.revision
    return candidate if is_commit_hash(candidate) else None


def _source_zero(spec: _SpecSource) -> tuple[str | None, str | None]:
    # Absence permits a declared track. Conflicting target expansions do not.
    urls = [ref.location for ref in spec.sources if ref.number == 0]
    if len(urls) > 1:
        return None, "Ambiguous Source0 across targets"
    if not urls or not is_usable_rpm_version(spec.version):
        return None, None
    return urls[0], None


def extract_primary_source_url(spec: _SpecSource) -> str | None:
    """Return the unambiguous Source0 URL when SpecFact has a consensus packaged version."""
    return _source_zero(spec)[0]


def _pypi_sdist_release(path: str, clean_url: str) -> SourceReleaseEvidence | None:
    if (
        not path.startswith("/packages/")
        or "%" in path
        or any(part in ("", ".", "..") for part in path.split("/")[1:])
    ):
        return None
    from packaging.utils import (
        InvalidName,
        InvalidSdistFilename,
        canonicalize_name,
        parse_sdist_filename,
    )

    try:
        raw_name, pep_ver = parse_sdist_filename(path.rsplit("/", 1)[-1])
        norm_name = canonicalize_name(raw_name, validate=True)
    except InvalidSdistFilename, InvalidName:
        return None
    if pep_ver.local is not None or len(norm_name) > 512 or len(str(pep_ver)) > MAX_VERSION_LEN:
        return None
    return SourceReleaseEvidence("PyPI", norm_name, str(pep_ver), clean_url)


def _crates_archive_release(host: str, path: str, clean_url: str) -> SourceReleaseEvidence | None:
    prefix = "/crates/" if host == "static.crates.io" else "/api/v1/crates/"
    if not path.startswith(prefix):
        return None
    name, sep, archive = path[len(prefix) :].partition("/")
    if not sep or not CRATE_NAME.fullmatch(name):
        return None
    if archive.endswith("/download"):
        ver = archive.removesuffix("/download")
    elif archive.startswith(f"{name}-") and archive.endswith(".crate"):
        ver = archive[len(name) + 1 : -len(".crate")]
    else:
        return None
    return SourceReleaseEvidence("crates.io", name, ver, clean_url) if parse_semver(ver) else None


def release_from_registry_url(raw_url: str) -> SourceReleaseEvidence | None:
    parsed = _split_https_url(raw_url, allow_fragment=True)
    if parsed is None:
        return None
    clean_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
    if parsed.hostname == "files.pythonhosted.org":
        return _pypi_sdist_release(parsed.path, clean_url)
    if parsed.hostname in ("static.crates.io", "crates.io"):
        return _crates_archive_release(parsed.hostname, parsed.path, clean_url)
    return None


def release_matches_rpm_version(release: SourceReleaseEvidence, rpm_version: str) -> bool:
    if release.ecosystem == "PyPI":
        if _pep440_order(rpm_version, release.version) == 0:
            return True
        return rpm_version == _PYPI_POST_RE.sub("~post", release.version)
    parsed = parse_semver(release.version)
    return bool(
        parsed is not None
        and rpm_version in (release.version, parsed[0], release.version.replace("-", "~", 1))
    )


def go_root_module(repository: str, base: str) -> str:
    """Only root-module releases: a submodule needs its own tag prefix."""
    major = base.partition(".")[0]
    return repository if major in {"0", "1"} else f"{repository}/v{major}"


def go_release_from_source(
    raw_url: str,
    rpm_version: str,
    expected_identity: tuple[str, str] | None,
) -> SourceReleaseEvidence | None:
    if expected_identity is None or expected_identity[0] != "Go":
        return None
    parsed = _split_https_url(raw_url, allow_fragment=True)
    if parsed is None or parsed.hostname != "github.com" or "%" in parsed.path:
        return None
    match = _GO_TAG_ARCHIVE_RE.fullmatch(parsed.path)
    if match is None:
        return None
    version = match.group(2)
    sem = parse_semver(version)
    if sem is None:
        return None
    base, preview = sem
    repo_module = f"github.com/{match.group(1)}"
    mod_name = expected_identity[1]
    if mod_name not in (repo_module, go_root_module(repo_module, base)):
        return None
    patch_pre = _GO_PREVIEW_PATCH_RE.fullmatch(preview or "")
    valid_spellings = (version, version.replace("-", "~", 1))
    if rpm_version not in valid_spellings and not (
        patch_pre and rpm_version == f"{base}+{patch_pre.group(1)}{patch_pre.group(2)}"
    ):
        return None
    clean_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))
    return SourceReleaseEvidence("Go", mod_name, version, clean_url)


def resolve_source_release(
    spec: _SpecSource,
    expected_identity: tuple[str, str] | None,
) -> tuple[SourceReleaseEvidence | None, str | None]:
    """Distinguish absent registry evidence from a contradictory Source0."""
    raw_url, conflict = _source_zero(spec)
    if conflict or spec.version is None:
        return None, conflict
    release = release_from_registry_url(raw_url) if raw_url else None
    if release is None:
        if (
            expected_identity and expected_identity[0] == "Go"
            and spec.go_module and spec.go_module != expected_identity[1]
        ):
            return None, "SPEC Go module differs from configured upstream track"
        if raw_url is None:
            return None, None
        return go_release_from_source(raw_url, spec.version, expected_identity), None
    # A known conflict is not a missing archive. Never fall back to plain RPM comparison.
    if expected_identity and expected_identity != (release.ecosystem, release.name):
        verified = release if release_matches_rpm_version(release, spec.version) else None
        return verified, "Source0 release identity differs from configured upstream track"
    if not release_matches_rpm_version(release, spec.version):
        return None, "Source0 release differs from packaged version"
    return release, None


def extract_source_release(
    spec: _SpecSource,
    expected_identity: tuple[str, str] | None,
) -> SourceReleaseEvidence | None:
    """Return only corroborated registry provenance."""
    return resolve_source_release(spec, expected_identity)[0]


def _archive_repository(host: str, repo_path: str) -> str | None:
    parts = repo_path.split("/")[1:]
    if (
        not parts
        or any(not _REPO_SEGMENT_RE.fullmatch(part) or part in (".", "..") for part in parts)
        or (host == "github.com" and len(parts) != 2)
    ):
        return None
    return f"https://{host}{repo_path.removesuffix('.git')}"


def _match_commit_archive_path(host: str, path: str) -> tuple[str, str, str, str] | None:
    if host == "codeload.github.com":
        host, forge, pattern = "github.com", "forge", _CODELOAD_COMMIT_RE
    elif "/-/archive/" in path:
        forge, pattern = "gitlab", _GITLAB_COMMIT_RE
    elif "/snapshot/" in path:
        forge, pattern = "cgit", _CGIT_COMMIT_RE
    else:
        forge, pattern = "forge", _FORGE_COMMIT_RE
    match = pattern.fullmatch(path)
    return (host, forge, match["repo"], match["commit"]) if match else None


def _corroborate_snapshot_version(rpm_version: str, commit: str) -> tuple[bool, str | None]:
    snap_match = _SNAPSHOT_SUFFIX_RE.search(rpm_version)
    if snap_match is None or not commit.startswith(snap_match.group(2)):
        return False, None
    raw_date = snap_match.group(1) or rpm_version.split("+git", 1)[0]
    if len(raw_date) == 8 and raw_date.isdigit():
        try:
            return True, datetime.strptime(raw_date, "%Y%m%d").date().isoformat()
        except ValueError:
            return True, None
    return True, None


def _configured_track_repo_url(track: VersionTrack) -> str:
    if track.source == "git":
        raw_cfg = track.options.get("git")
        configured = raw_cfg if isinstance(raw_cfg, str) else ""
    else:
        raw_host = track.options.get("host")
        cfg_host = raw_host if isinstance(raw_host, str) and raw_host else f"{track.source}.com"
        raw_repo = track.options.get(track.source)
        cfg_repo = raw_repo if isinstance(raw_repo, str) else ""
        configured = f"https://{cfg_host}/{cfg_repo}"
    return configured.strip()


def _track_commit_branch(track: VersionTrack) -> str | None:
    if not tracks_commits(track.source, track.options) or track.options.get("path"):
        return None
    branch = track.options.get("branch")
    if not isinstance(branch, str) or not branch or _BAD_BRANCH_CHAR_RE.search(branch):
        return None
    return branch


def _same_track_repository(track: VersionTrack, repository: str) -> bool:
    configured = _configured_track_repo_url(track).rstrip("/").removesuffix(".git")
    if repository.startswith("https://github.com/"):
        return configured.casefold() == repository.casefold()
    return configured == repository


def archive_commit(raw_url: str) -> tuple[str, str, str] | None:
    """Identify an individual archive, not necessarily the packaged version."""
    parsed = _split_https_url(raw_url, allow_fragment=True)
    if parsed is None or not parsed.hostname or "." not in parsed.hostname or "%" in parsed.path:
        return None

    matched = _match_commit_archive_path(parsed.hostname, parsed.path)
    if matched is None:
        return None
    eff_host, forge, repo_part, commit = matched
    repository = _archive_repository(eff_host, repo_part)
    return (repository, commit, forge) if repository else None


def source_snapshot(spec: _SpecSource) -> tuple[str, str, str | None, str] | None:
    """A packaged snapshot exists independently of any branch we choose to watch."""
    raw_url = extract_primary_source_url(spec)
    if not raw_url or not spec.version or not (anchor := archive_commit(raw_url)):
        return None
    repository, commit, forge = anchor
    corroborated, packaged_date = _corroborate_snapshot_version(spec.version, commit)
    if not corroborated:
        return None
    return repository, commit, packaged_date, forge


# Only send public forge coordinates to OSV, never arbitrary SPEC hosts or URL arguments.
_PUBLIC_GITLAB = frozenset({"gitlab.com", "gitlab.freedesktop.org", "gitlab.matrix.org"})
_TAG_PATH = re.compile(
    r"(?P<repo>/[^/]+/[^/]+)/(?:archive/(?:refs/tags/)?|releases/download/(?=[^/]+/))"
    r"(?P<tag>[a-zA-Z0-9_.+-]{1,200})(?:/[A-Za-z0-9_.+-]+)?" + _EXT_GROUP
)
_GITLAB_TAG_PATH = re.compile(
    r"(?P<repo>/.+?)/-/archive/(?P<tag>[a-zA-Z0-9_.+-]{1,200})" + _FILE_GROUP
)


def source_tag(spec: _SpecSource) -> tuple[str, str] | None:
    """Preserve the actual upstream tag; the RPM version only corroborates it."""
    url = extract_primary_source_url(spec)
    parsed = _split_https_url(url, allow_fragment=True) if url else None
    if not parsed or not spec.version or "%" in parsed.path:
        return None
    host = parsed.hostname or ""
    if host != "github.com" and host not in _PUBLIC_GITLAB:
        return None
    pattern = _TAG_PATH if host == "github.com" else _GITLAB_TAG_PATH
    match = pattern.fullmatch(parsed.path)
    if not match or not (repo := _archive_repository(host, match["repo"])):
        return None
    tag = match["tag"]
    prefix = tag.removesuffix(spec.version)
    if (
        prefix == tag or is_commit_hash(tag) or not spec.version[0].isdigit()
        or not re.fullmatch(r"(?:[A-Za-z][A-Za-z_-]*-)?v?", prefix)
    ):
        return None
    return repo, tag


def extract_pinned_commit(
    spec: _SpecSource,
    track: VersionTrack,
) -> tuple[str, str, str, str | None, str] | None:
    """Comparisons additionally require the configured repository and branch to agree."""
    branch = _track_commit_branch(track)
    if not branch or not (snapshot := source_snapshot(spec)):
        return None
    repository, commit, packaged_date, forge = snapshot
    if not _same_track_repository(track, repository):
        return None
    eff_forge = "gitea" if track.source == "gitea" else forge
    return repository, branch, commit, packaged_date, eff_forge


def _order_to_state(cmp: int) -> VersionFactState:
    return "outdated" if cmp < 0 else "ahead" if cmp > 0 else "current"


def _compare_crates_versions(cur_ver: str, target_version: str) -> VersionFactState:
    cur_sem = parse_semver(cur_ver)
    tgt_sem = parse_semver(target_version)
    if cur_sem is None or tgt_sem is None or tgt_sem[1] is not None:
        return "unknown"
    cmp = rpm_vercmp(cur_sem[0], tgt_sem[0])
    if cmp == 0 and cur_sem[1] is not None:
        return "outdated"
    return _order_to_state(cmp)


def _compare_release_versions(
    packaged_version: str,
    target_version: str,
    source_release: SourceReleaseEvidence | None,
) -> VersionFactState:
    if source_release is not None and source_release.ecosystem == "crates.io":
        return _compare_crates_versions(source_release.version, target_version)

    if source_release is not None and source_release.ecosystem == "Go":
        try:
            obs_key = semver_sort_key(source_release.version)
            tgt_key = semver_sort_key(target_version.removeprefix("v"))
        except ValueError:
            return "unknown"
        return _order_to_state((obs_key > tgt_key) - (obs_key < tgt_key))

    if source_release is not None and source_release.ecosystem == "PyPI":
        pep_cmp = _pep440_order(source_release.version, target_version)
        return "unknown" if pep_cmp is None else _order_to_state(pep_cmp)

    if not (is_usable_rpm_version(packaged_version) and is_usable_rpm_version(target_version)):
        return "unknown"
    return _order_to_state(rpm_vercmp(packaged_version, target_version))


@dataclass(frozen=True, slots=True)
class _Comparison:
    state: VersionFactState
    reason: str | None = None
    release: SourceReleaseEvidence | None = None
    revision: SourceRevisionEvidence | None = None


def _compare_commit(
    spec: _SpecSource, track: VersionTrack, evidence: TrackProbeEvidence
) -> _Comparison:
    pinned = extract_pinned_commit(spec, track)
    target = observed_track_commit(track, evidence)
    revision = None
    if pinned is not None:
        repo, branch, current, date, forge = pinned
        revision = SourceRevisionEvidence(
            repo, branch, current, target, date, evidence.revision_committed_at, forge
        )
    if revision is None or target is None:
        return _Comparison(
            "unknown",
            "Source0 commit and tracked branch cannot be reliably compared",
            revision=revision,
        )
    state = "current" if revision.current_commit == target else "changed"
    return _Comparison(state, revision=revision)


def _compare(
    spec: _SpecSource | None,
    track: VersionTrack,
    evidence: TrackProbeEvidence | None,
    *,
    commit_mode: bool,
    identity: tuple[str, str] | None,
) -> _Comparison:
    if spec is None or spec.version is None or not is_usable_rpm_version(spec.version):
        return _Comparison("unknown", "source version unknown or unavailable")
    if commit_mode:
        if evidence is None:
            return _Comparison("unknown", "upstream commit observation missing or expired")
        return _compare_commit(spec, track, evidence)
    release, conflict = resolve_source_release(spec, identity)
    if conflict:
        return _Comparison("unknown", conflict, release)
    if evidence is None:
        return _Comparison("unknown", "upstream version observation missing or expired", release)
    state = _compare_release_versions(spec.version, evidence.version, release)
    reason = "versions not reliably comparable" if state == "unknown" else None
    return _Comparison(state, reason, release)


def evaluate_package_version(
    pkg_name: str,
    policy: PackagePolicy,
    track: VersionTrack | None,
    spec: _SpecSource | None,
    track_evidence: TrackProbeEvidence | None,
    *,
    spec_usable: bool,
    watches: tuple[WatchedTrackFact, ...] = (),
) -> UpstreamVersionFact:
    """Keep auxiliary watches independent from the primary comparison decision."""
    active = spec if spec_usable else None
    upstream_id = latest = None
    if policy.comparison_track is None:
        track = None
        decision = _Comparison("not_applicable")
    elif track is None:
        decision = _Comparison("untracked")
    else:
        identity, upstream_id = _track_identifiers(track)
        commit_mode = tracks_commits(track.source, track.options)
        if track_evidence and (
            policy.comparison_track != track.track_id
            or not track_evidence.matches(track)
            or not track.accepts_version(track_evidence.version)
        ):
            track_evidence = None
        if not commit_mode and track_evidence is not None:
            latest = track_evidence.version
        decision = _compare(
            active, track, track_evidence, commit_mode=commit_mode, identity=identity
        )
    return UpstreamVersionFact(
        name=pkg_name,
        fact_state=decision.state,
        packaged_version=active.version if active else None,
        spec_commit=active.spec_commit if active else None,
        comparison_track=policy.comparison_track,
        comparison_source=track.source if track else None,
        comparison_track_fingerprint=track.fingerprint if track else None,
        track_label=policy.track_label,
        latest_version=latest,
        upstream_id=upstream_id,
        reason=decision.reason,
        source_release=decision.release,
        revision=decision.revision,
        watches=watches,
    )


def encode_track_probe_evidence(evidence: TrackProbeEvidence) -> str:
    return json_adapter(TrackProbeEvidence).dump_json(evidence).decode()


def decode_track_probe_evidence(
    raw: str,
    *,
    expected_track_id: str | None = None,
) -> TrackProbeEvidence:
    evidence = decode_record(TrackProbeEvidence, raw)
    if expected_track_id is not None and evidence.track_id != expected_track_id:
        raise ValueError("stored evidence does not match the requested track")
    return evidence


def encode_upstream_version_fact(fact: UpstreamVersionFact) -> str:
    return json_adapter(UpstreamVersionFact).dump_json(fact).decode()


def decode_upstream_version_fact(
    raw: str,
    *,
    expected_name: str | None = None,
) -> UpstreamVersionFact:
    fact = decode_record(UpstreamVersionFact, raw)
    if expected_name is not None and fact.name != expected_name:
        raise ValueError("stored fact does not match the requested package")
    return fact
