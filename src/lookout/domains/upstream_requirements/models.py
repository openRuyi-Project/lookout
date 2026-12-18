# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Pure PyPI upstream dependency models, target-scoped PEP 508 evaluation, and JSON codecs."""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from functools import cache
from typing import TYPE_CHECKING, Any, Final, Literal, cast, get_args

from lookout.config import BuildTarget, DependencyConfig

if TYPE_CHECKING:
    from packaging.version import Version
    from pydantic import TypeAdapter

UPSTREAM_REQUIREMENTS_DOMAIN_ID: Final[str] = "upstream_requirements"
MAX_DECLARATION_LEN: Final[int] = 1024
MAX_DEPENDENCIES: Final[int] = 256
MAX_SPECIFIERS: Final[int] = 64

type UpstreamRequirementsState = Literal[
    "compatible",
    "blocked",
    "existing_gap",
    "clears_gap",
    "unknown",
    "not_applicable",
    "untracked",
]
type ReleaseEvidenceStatus = Literal["ok", "unsupported"]
type ScopeEvalStatus = Literal["ok", "unsupported", "error", "not_applicable"]
type ClauseVerdict = Literal["satisfied", "unmet", "unknown"]
type MappingStatus = Literal["mapped", "not_mapped", "ambiguous", "not_packaged"]

_VALID_STATES: Final[frozenset[str]] = frozenset(get_args(UpstreamRequirementsState.__value__))


@dataclass(frozen=True, slots=True)
class UpstreamRequirementsStatusMeta:
    """Display label and CSS badge kind for an upstream_requirements_state token."""

    text: str
    kind: str


_STATUS_META: Final[Mapping[str, UpstreamRequirementsStatusMeta]] = {
    "compatible": UpstreamRequirementsStatusMeta("No new blockers", "ok"),
    "clears_gap": UpstreamRequirementsStatusMeta("Clears gap", "ok"),
    "existing_gap": UpstreamRequirementsStatusMeta("Existing gap", "warn"),
    "blocked": UpstreamRequirementsStatusMeta("New dependency gap", "error"),
    "unknown": UpstreamRequirementsStatusMeta("Unknown", "warn"),
    "not_applicable": UpstreamRequirementsStatusMeta("Not applicable", "neutral"),
    "untracked": UpstreamRequirementsStatusMeta("Untracked", "neutral"),
}


def describe_upstream_requirements_state(state: str) -> UpstreamRequirementsStatusMeta:
    """Map a stored upstream_requirements_state token to a human-readable badge descriptor."""
    return _STATUS_META.get(state, _STATUS_META["unknown"])


def public_pypi_version(version: str) -> Version | None:
    """Return the exact public release identity, not a downstream rebuild's base version."""
    from packaging.version import InvalidVersion, Version

    try:
        parsed = Version(version)
    except InvalidVersion:
        return None
    # PyPI forbids local labels. Stripping one could attribute unrelated dependency metadata.
    return parsed if parsed.local is None else None


def pypi_subject_key(canonical_name: str, version: str) -> str:
    """Build the stream-independent upstream_evidence subject_key for one PyPI release."""
    return f"pypi:{canonical_name}@{version}"


@dataclass(frozen=True, slots=True)
class UpstreamRequirementClause:
    """One stream-independent dependency declaration from an exact upstream release."""

    dependency: str
    display_name: str
    specifier: str
    marker: str | None = None
    extras: tuple[str, ...] = ()
    source_url: str | None = None

    def __post_init__(self) -> None:
        if not self.dependency or not self.display_name:
            raise ValueError("UpstreamRequirementClause requires dependency and display_name")
        object.__setattr__(self, "extras", tuple(self.extras))


@dataclass(frozen=True, slots=True)
class UpstreamReleaseRequirements:
    """Cached raw release metadata stored in upstream_evidence across all streams."""

    ecosystem: Literal["PyPI"]
    name: str
    version: str
    status: ReleaseEvidenceStatus
    clauses: tuple[UpstreamRequirementClause, ...] = ()
    note: str | None = None
    source_url: str | None = None
    registry_json: str | None = None

    def __post_init__(self) -> None:
        if not self.name or not self.version:
            raise ValueError("UpstreamReleaseRequirements requires name and version")
        object.__setattr__(self, "clauses", tuple(self.clauses))


@dataclass(frozen=True, slots=True)
class RequirementAssessment:
    """Local stream/target evaluation of one upstream dependency clause."""

    dependency: str
    display_name: str
    specifier: str
    marker: str | None
    extras: tuple[str, ...]
    verdict: ClauseVerdict
    target_ids: tuple[str, ...]
    mapping_status: MappingStatus | None = None
    mapped_package: str | None = None
    observed_version: str | None = None
    reason: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "extras", tuple(self.extras))
        object.__setattr__(self, "target_ids", tuple(self.target_ids))


@dataclass(frozen=True, slots=True)
class ReleaseScopeAssessment:
    """Evaluation summary for either the current packaged release or the upgrade candidate."""

    version: str | None
    status: ScopeEvalStatus
    assessments: tuple[RequirementAssessment, ...] = ()
    note: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "assessments", tuple(self.assessments))

    @property
    def satisfied_count(self) -> int:
        return sum(row.verdict == "satisfied" for row in self.assessments)

    def pairs(self, verdict: ClauseVerdict) -> set[tuple[str, str]]:
        """A shared architecture does not make two target IDs interchangeable."""
        return {
            (row.dependency, tid)
            for row in self.assessments if row.verdict == verdict
            for tid in row.target_ids
        }


@dataclass(frozen=True, slots=True)
class UpstreamRequirementsFact:
    """Per-(stream, package) upstream dependency comparison fact stored in observations."""

    name: str
    fact_state: UpstreamRequirementsState
    spec_commit: str | None
    ecosystem: str
    upstream_name: str
    current: ReleaseScopeAssessment
    upgrade: ReleaseScopeAssessment
    mapping_fingerprint: str
    reason: str | None = None

    def __post_init__(self) -> None:
        if not self.name or not self.ecosystem or not self.upstream_name:
            raise ValueError("UpstreamRequirementsFact requires package and upstream identity")
        if self.fact_state not in _VALID_STATES:
            raise ValueError(f"unsupported UpstreamRequirementsFact.fact_state {self.fact_state!r}")


def _unsupported_release(
    canonical_name: str, version: str, note: str, source_url: str | None
) -> UpstreamReleaseRequirements:
    return UpstreamReleaseRequirements(
        ecosystem="PyPI",
        name=canonical_name,
        version=version,
        status="unsupported",
        note=note,
        source_url=source_url,
    )


def _parse_requires_python(raw: object, source_url: str | None) -> UpstreamRequirementClause | str:
    from packaging.specifiers import InvalidSpecifier, SpecifierSet

    if not isinstance(raw, str) or len(raw) > MAX_DECLARATION_LEN:
        return "PyPI requires_python declaration is invalid or exceeds budget"
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if len(cleaned.split(",")) > MAX_SPECIFIERS:
        return "PyPI requires_python exceeds specifier budget"
    try:
        spec = SpecifierSet(cleaned)
    except InvalidSpecifier:
        return "PyPI requires_python declaration is invalid"
    return UpstreamRequirementClause("python", "Python", str(spec), source_url=source_url)


def _parse_requires_dist_entry(
    raw: object, source_url: str | None
) -> UpstreamRequirementClause | str:
    from packaging.requirements import InvalidRequirement, Requirement
    from packaging.utils import canonicalize_name

    if not isinstance(raw, str) or not raw.strip() or len(raw) > MAX_DECLARATION_LEN:
        return "PyPI requires_dist entry is invalid or exceeds budget"
    try:
        parsed = Requirement(raw)
    except InvalidRequirement, RecursionError:
        return "PyPI requires_dist entry is invalid"
    if parsed.url is not None:
        return "PyPI direct URL requirement is not a comparable version constraint"
    canonical = canonicalize_name(parsed.name)
    marker_text = str(parsed.marker) if parsed.marker is not None else None
    if (
        len(parsed.name) > 100
        or len(canonical) > 95
        or len(parsed.specifier) > MAX_SPECIFIERS
        or (marker_text is not None and len(marker_text) > MAX_DECLARATION_LEN)
        or len(parsed.extras) > 64
        or any(len(extra) > 100 for extra in parsed.extras)
    ):
        return "PyPI requires_dist entry exceeds comparison budget"
    return UpstreamRequirementClause(
        dependency=f"pypi.{canonical}",
        display_name=parsed.name,
        specifier=str(parsed.specifier),
        marker=marker_text,
        extras=tuple(sorted(parsed.extras)),
        source_url=source_url,
    )


def _merge_dist_clause(
    clauses: dict[tuple[str, str | None, tuple[str, ...]], UpstreamRequirementClause],
    item: UpstreamRequirementClause,
) -> str | None:
    from packaging.specifiers import SpecifierSet

    key = (item.dependency, item.marker, item.extras)
    existing = clauses.get(key)
    if existing is None:
        clauses[key] = item
        return None
    combined = SpecifierSet(existing.specifier) & SpecifierSet(item.specifier)
    text = str(combined)
    if len(combined) > MAX_SPECIFIERS or len(text) > MAX_DECLARATION_LEN:
        return "Combined PyPI requires_dist clause exceeds comparison budget"
    clauses[key] = replace(existing, specifier=text)
    return None


def parse_pypi_release_metadata(
    canonical_name: str,
    version: str,
    info: Mapping[str, Any],
    *,
    source_url: str | None = None,
) -> UpstreamReleaseRequirements:
    """Parse PyPI JSON API `info` metadata into stream-independent release declarations."""
    raw_python = info.get("requires_python")
    raw_dist = info.get("requires_dist")
    if raw_python is None and raw_dist is None:
        return _unsupported_release(
            canonical_name,
            version,
            "PyPI release metadata omits requires_python and requires_dist",
            source_url,
        )

    parsed_clauses: list[UpstreamRequirementClause] = []
    if raw_python is not None:
        py_res = _parse_requires_python(raw_python, source_url)
        if isinstance(py_res, str):
            if py_res:
                return _unsupported_release(canonical_name, version, py_res, source_url)
        else:
            parsed_clauses.append(py_res)

    if raw_dist is not None:
        if not isinstance(raw_dist, list):
            return _unsupported_release(
                canonical_name,
                version,
                "PyPI requires_dist list is invalid or exceeds budget",
                source_url,
            )
        dist_entries = cast(list[object], raw_dist)
        if len(dist_entries) > MAX_DEPENDENCIES:
            return _unsupported_release(
                canonical_name,
                version,
                "PyPI requires_dist list is invalid or exceeds budget",
                source_url,
            )
        merged: dict[tuple[str, str | None, tuple[str, ...]], UpstreamRequirementClause] = {}
        for entry in dist_entries:
            dist_res = _parse_requires_dist_entry(entry, source_url)
            if isinstance(dist_res, str):
                return _unsupported_release(canonical_name, version, dist_res, source_url)
            err = _merge_dist_clause(merged, dist_res)
            if err is not None:
                return _unsupported_release(canonical_name, version, err, source_url)
        parsed_clauses.extend(merged.values())

    return UpstreamReleaseRequirements(
        ecosystem="PyPI",
        name=canonical_name,
        version=version,
        status="ok",
        clauses=tuple(parsed_clauses),
        source_url=source_url,
    )


def evaluate_pep508_marker(
    marker_expr: str | None,
    environment: Mapping[str, str],
) -> bool | None:
    """Evaluate a PEP 508 marker strictly against target environment without host fallback."""
    if marker_expr is None:
        return True
    from packaging.markers import (
        InvalidMarker,
        Marker,
        UndefinedComparison,
        UndefinedEnvironmentName,
    )

    try:
        return Marker(marker_expr).evaluate_prepared(dict(environment))
    except InvalidMarker, UndefinedEnvironmentName, UndefinedComparison:
        return None


def build_target_pep508_env(
    base_env: Mapping[str, str],
    architecture: str,
    python_version: str | None,
) -> dict[str, str]:
    """Assemble target-scoped PEP 508 marker environment without reading host runtime state."""
    env = dict(base_env)
    env["extra"] = ""
    env["platform_machine"] = architecture
    if python_version:
        from packaging.version import InvalidVersion, Version

        try:
            ver = Version(python_version)
            if len(ver.release) >= 2:
                env["python_version"] = f"{ver.release[0]}.{ver.release[1]}"
                env["python_full_version"] = str(ver)
        except InvalidVersion:
            pass
    return env


def _resolve_package_mapping(
    dependency: str,
    dependencies: DependencyConfig,
    stream_packages: Mapping[str, str | None],
    pypi_owners: Mapping[str, tuple[str, ...]],
) -> tuple[MappingStatus, str | None]:
    configured = dependencies.packages.get(dependency)
    if configured is not None:
        return ("mapped", configured) if configured in stream_packages else (
            "not_packaged",
            configured,
        )
    if dependency.startswith("pypi."):
        owners = pypi_owners.get(dependency.removeprefix("pypi."), ())
        if len(owners) == 1:
            return "mapped", owners[0]
        if len(owners) > 1:
            return "ambiguous", None
    return "not_mapped", None


def _version_satisfies_pep440(specifier: str, observed_version: str | None) -> bool | None:
    if not observed_version:
        return None
    from packaging.specifiers import InvalidSpecifier, SpecifierSet
    from packaging.version import InvalidVersion, Version

    try:
        ver = Version(observed_version)
        spec = SpecifierSet(specifier)
    except InvalidVersion, InvalidSpecifier:
        return None
    return ver in spec


def _partition_clause_targets(
    marker_expr: str | None,
    env_groups: Sequence[tuple[tuple[str, ...], dict[str, str]]],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    applicable: list[str] = []
    undetermined: list[str] = []
    for target_ids, env in env_groups:
        res = evaluate_pep508_marker(marker_expr, env)
        if res is True:
            applicable.extend(target_ids)
        elif res is None:
            undetermined.extend(target_ids)
    return tuple(applicable), tuple(undetermined)


def _evaluate_release_scope(
    version: str | None,
    release: UpstreamReleaseRequirements | None,
    fetch_error: str | None,
    env_groups: Sequence[tuple[tuple[str, ...], dict[str, str]]],
    dependencies: DependencyConfig,
    stream_packages: Mapping[str, str | None],
    pypi_owners: Mapping[str, tuple[str, ...]],
) -> ReleaseScopeAssessment:
    if version is None:
        return ReleaseScopeAssessment(None, "not_applicable")
    if fetch_error is not None:
        return ReleaseScopeAssessment(version, "error", note=fetch_error)
    if release is None:
        if public_pypi_version(version) is None:
            return ReleaseScopeAssessment(version, "unsupported", note="Not a public PyPI version")
        return ReleaseScopeAssessment(version, "error", note="upstream release metadata missing")
    if release.status != "ok":
        return ReleaseScopeAssessment(version, "unsupported", note=release.note)

    rows: list[RequirementAssessment] = []
    for clause in release.clauses:
        applicable, undetermined = _partition_clause_targets(clause.marker, env_groups)
        if undetermined:
            rows.append(_assessment(
                clause, undetermined, reason="Marker environment incomplete for target"
            ))
        if applicable:
            rows.append(_assess_clause(
                clause, applicable, dependencies, stream_packages, pypi_owners
            ))
    return ReleaseScopeAssessment(version, "ok", tuple(rows))


def _assessment(
    clause: UpstreamRequirementClause,
    targets: tuple[str, ...],
    *,
    verdict: ClauseVerdict = "unknown",
    mapping: MappingStatus | None = None,
    package: str | None = None,
    version: str | None = None,
    reason: str | None = None,
) -> RequirementAssessment:
    return RequirementAssessment(
        clause.dependency, clause.display_name, clause.specifier, clause.marker, clause.extras,
        verdict, targets, mapping, package, version, reason,
    )


def _assess_clause(
    clause: UpstreamRequirementClause,
    targets: tuple[str, ...],
    dependencies: DependencyConfig,
    stream_packages: Mapping[str, str | None],
    pypi_owners: Mapping[str, tuple[str, ...]],
) -> RequirementAssessment:
    if clause.extras:
        return _assessment(clause, targets, reason="Extras cannot be verified from source version")
    mapping, package = _resolve_package_mapping(
        clause.dependency, dependencies, stream_packages, pypi_owners
    )
    if mapping != "mapped" or package is None:
        return _assessment(
            clause, targets, mapping=mapping, package=package,
            reason=f"Dependency {mapping.replace('_', ' ')}",
        )
    version = stream_packages[package]
    ok = _version_satisfies_pep440(clause.specifier, version)
    return _assessment(
        clause, targets, mapping=mapping, package=package, version=version,
        verdict="unknown" if ok is None else ("satisfied" if ok else "unmet"),
        reason="Dependency version unavailable" if ok is None else None,
    )


def _classify_upgrade_impact(
    current: ReleaseScopeAssessment,
    upgrade: ReleaseScopeAssessment,
) -> tuple[UpstreamRequirementsState, str | None]:
    if upgrade.status == "not_applicable":
        return "not_applicable", None
    if upgrade.status != "ok":
        return "unknown", upgrade.note or "Candidate release requirements unavailable"

    # A candidate gap is not necessarily introduced by this upgrade.
    gaps = upgrade.pairs("unmet")
    prior = current.pairs("unmet")
    if new := gaps - prior:
        if current.status != "ok" or new <= current.pairs("unknown"):
            return "unknown", "Candidate requirements unmet. Prior coverage is incomplete."
        return "blocked", "Upgrade introduces unmet upstream requirements"
    if upgrade.pairs("unknown"):
        return "unknown", "Some candidate requirements could not be verified"
    if gaps:
        return "existing_gap", "An existing dependency gap persists in this release"
    if prior:
        return "clears_gap", "Candidate resolves the previously observed gaps"
    return "compatible", None


def evaluate_upstream_requirements(
    pkg_name: str,
    spec_commit: str | None,
    *,
    ecosystem: str,
    upstream_name: str,
    current_version: str | None,
    target_version: str | None,
    current_release: UpstreamReleaseRequirements | None,
    target_release: UpstreamReleaseRequirements | None,
    stream_targets: Mapping[str, BuildTarget],
    dependencies: DependencyConfig,
    stream_packages: Mapping[str, str | None],
    pypi_owners: Mapping[str, tuple[str, ...]],
    current_error: str | None = None,
    target_error: str | None = None,
) -> UpstreamRequirementsFact:
    """Evaluate current and candidate upstream requirements across deduplicated target envs."""
    py_pkg = dependencies.packages.get("python")
    py_ver = stream_packages.get(py_pkg) if py_pkg else None
    by_arch: dict[str, list[str]] = defaultdict(list)
    for tid, target in stream_targets.items():
        by_arch[target.architecture].append(tid)
    env_groups = tuple(
        (
            tuple(tids),
            build_target_pep508_env(dependencies.pep508_environment, arch, py_ver),
        )
        for arch, tids in by_arch.items()
    )

    current_scope = _evaluate_release_scope(
        current_version,
        current_release,
        current_error,
        env_groups,
        dependencies,
        stream_packages,
        pypi_owners,
    )
    upgrade_scope = _evaluate_release_scope(
        target_version,
        target_release,
        target_error,
        env_groups,
        dependencies,
        stream_packages,
        pypi_owners,
    )
    fact_state, reason = _classify_upgrade_impact(current_scope, upgrade_scope)
    return UpstreamRequirementsFact(
        name=pkg_name,
        fact_state=fact_state,
        spec_commit=spec_commit,
        ecosystem=ecosystem,
        upstream_name=upstream_name,
        current=current_scope,
        upgrade=upgrade_scope,
        mapping_fingerprint=dependencies.fingerprint,
        reason=reason,
    )


@cache
def _release_codec() -> TypeAdapter[UpstreamReleaseRequirements]:
    from pydantic import TypeAdapter

    return TypeAdapter(UpstreamReleaseRequirements)


@cache
def _fact_codec() -> TypeAdapter[UpstreamRequirementsFact]:
    from pydantic import TypeAdapter

    return TypeAdapter(UpstreamRequirementsFact)


def encode_release_requirements(release: UpstreamReleaseRequirements) -> str:
    """Serialize UpstreamReleaseRequirements for upstream_evidence."""
    return _release_codec().dump_json(release).decode()


def decode_release_requirements(
    raw: str,
    *,
    expected_name: str | None = None,
    expected_version: str | None = None,
) -> UpstreamReleaseRequirements:
    """Validate and decode cached UpstreamReleaseRequirements JSON."""
    try:
        rel = _release_codec().validate_json(raw, strict=True, extra="forbid")
    except ValueError:
        pass
    else:
        if expected_name is not None and rel.name != expected_name:
            raise ValueError("stored release metadata does not match requested package")
        if expected_version is not None and rel.version != expected_version:
            raise ValueError("stored release metadata does not match requested version")
        return rel
    raise ValueError("invalid UpstreamReleaseRequirements JSON")


def encode_upstream_requirements_fact(fact: UpstreamRequirementsFact) -> str:
    """Serialize UpstreamRequirementsFact for observation_facts."""
    return _fact_codec().dump_json(fact).decode()


def decode_upstream_requirements_fact(
    raw: str,
    *,
    expected_name: str | None = None,
) -> UpstreamRequirementsFact:
    """Validate and decode stored UpstreamRequirementsFact JSON."""
    try:
        fact = _fact_codec().validate_json(raw, strict=True, extra="forbid")
    except ValueError:
        pass
    else:
        if expected_name is not None and fact.name != expected_name:
            raise ValueError("stored UpstreamRequirementsFact does not match requested package")
        return fact
    raise ValueError("invalid UpstreamRequirementsFact JSON")
