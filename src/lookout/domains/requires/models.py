# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Pure direct RPM dependency models, librpm-compatible EVR range overlap, and JSON codecs."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Final, Literal, get_args

from lookout.config import BuildTarget
from lookout.domains.contract import decode_record, json_adapter
from lookout.domains.rpm_spec.models import SpecTargetStatus, is_usable_rpm_version
from lookout.domains.upstream_version.models import rpm_version_key

REQUIRES_DOMAIN_ID: Final[str] = "requires"
BUILDROOT_BOUND: Final[str] = ">= %{lookout_buildroot_evr}"
MAX_RECORDED_ISSUES_PER_TARGET: Final[int] = 64
MAX_CANDIDATE_PROVIDERS: Final[int] = 8

type RequiresRelation = Literal["requires_build", "requires_run"]
type RequiresFactState = Literal[
    "satisfied",
    "conflict",
    "unmet",
    "unknown",
    "not_applicable",
    "untracked",
]
type TargetRequiresState = Literal[
    "satisfied",
    "conflict",
    "unmet",
    "unknown",
    "not_applicable",
]

type _RpmKey = tuple[tuple[int, int, str], ...]
type _EvrPoint = tuple[int, int, _RpmKey, int, _RpmKey]
type _EvrBound = tuple[_EvrPoint, bool]
type EvrInterval = tuple[_EvrBound, _EvrBound]

_VALID_RELATIONS: Final[frozenset[str]] = frozenset(get_args(RequiresRelation.__value__))
_VALID_FACT_STATES: Final[frozenset[str]] = frozenset(get_args(RequiresFactState.__value__))
_VALID_TARGET_STATES: Final[frozenset[str]] = frozenset(get_args(TargetRequiresState.__value__))
_VALID_OPERATORS: Final[frozenset[str]] = frozenset({"<", ">", "=", "<=", ">="})

_NEG_INF: Final[_EvrBound] = ((-1, 0, (), 0, ()), True)
_POS_INF: Final[_EvrBound] = ((1, 0, (), 0, ()), True)
_UNCONSTRAINED_INTERVAL: Final[EvrInterval] = (_NEG_INF, _POS_INF)


@dataclass(frozen=True, slots=True)
class RequiresStatusMeta:
    """Display label and CSS badge kind for a requires fact_state."""

    text: str
    kind: str


_REQUIRES_STATUS_META: Final[Mapping[str, RequiresStatusMeta]] = {
    "satisfied": RequiresStatusMeta("Satisfied", "ok"),
    "conflict": RequiresStatusMeta("SPEC version conflict", "warn"),
    "unmet": RequiresStatusMeta("SPEC gap", "neutral"),
    "unknown": RequiresStatusMeta("Unknown", "warn"),
    "not_applicable": RequiresStatusMeta("Not applicable", "neutral"),
    "untracked": RequiresStatusMeta("Untracked", "neutral"),
}


def describe_requires_state(state: str) -> RequiresStatusMeta:
    """Map a stored requires_state token to a human-readable badge descriptor."""
    return _REQUIRES_STATUS_META.get(state, _REQUIRES_STATUS_META["unknown"])


@dataclass(frozen=True, slots=True)
class DeclaredRequirement:
    """One parser-visible direct BuildRequires or Requires entry on a target."""

    relation: RequiresRelation
    capability_name: str
    version_constraint: str | None = None

    def __post_init__(self) -> None:
        if self.relation not in _VALID_RELATIONS:
            raise ValueError(f"unsupported requirement relation {self.relation!r}")
        if not self.capability_name:
            raise ValueError("DeclaredRequirement.capability_name must be non-empty")


@dataclass(frozen=True, slots=True)
class ProvidedCapability:
    """One capability from a single evidence source on a specific target."""

    provider_name: str
    version_constraint: str | None = None
    confirmed: bool = True

    def __post_init__(self) -> None:
        if not self.provider_name:
            raise ValueError("ProvidedCapability.provider_name must be non-empty")


@dataclass(frozen=True, slots=True)
class UnmetRequirement:
    """Direct dependency lacking any constraint-compatible SPEC provider on the target."""

    relation: RequiresRelation
    capability_name: str
    version_constraint: str | None = None
    candidate_providers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.relation not in _VALID_RELATIONS or not self.capability_name:
            raise ValueError("invalid UnmetRequirement identity")
        object.__setattr__(self, "candidate_providers", tuple(self.candidate_providers))


@dataclass(frozen=True, slots=True)
class UnknownRequirement:
    """Direct dependency that SPEC header evidence cannot prove or falsify."""

    relation: RequiresRelation
    capability_name: str
    version_constraint: str | None
    reason: str

    def __post_init__(self) -> None:
        if self.relation not in _VALID_RELATIONS or not self.capability_name or not self.reason:
            raise ValueError("invalid UnknownRequirement fields")


@dataclass(frozen=True, slots=True)
class TargetRequiresSummary:
    """Per-target direct-dependency evaluation grounded in SPEC capabilities."""

    target_id: str
    architecture: str
    status: TargetRequiresState
    requires_build_count: int = 0
    requires_run_count: int = 0
    satisfied_count: int = 0
    unmet_count: int = 0
    unknown_count: int = 0
    unmet: tuple[UnmetRequirement, ...] = ()
    unknown: tuple[UnknownRequirement, ...] = ()
    reason: str | None = None

    def __post_init__(self) -> None:
        if not self.target_id or not self.architecture:
            raise ValueError("TargetRequiresSummary requires target_id and architecture")
        if self.status not in _VALID_TARGET_STATES:
            raise ValueError(f"unsupported TargetRequiresSummary.status {self.status!r}")
        for count in (
            self.requires_build_count,
            self.requires_run_count,
            self.satisfied_count,
            self.unmet_count,
            self.unknown_count,
        ):
            if count < 0:
                raise ValueError("TargetRequiresSummary counts must be non-negative")
        object.__setattr__(self, "unmet", tuple(self.unmet))
        object.__setattr__(self, "unknown", tuple(self.unknown))


@dataclass(frozen=True, slots=True)
class RequiresFact:
    """Per-(stream, package) direct RPM SPEC dependency assessment across targets."""

    name: str
    fact_state: RequiresFactState
    spec_commit: str | None
    targets: dict[str, TargetRequiresSummary]
    reason: str | None = None

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("RequiresFact.name must be non-empty")
        if self.fact_state not in _VALID_FACT_STATES:
            raise ValueError(f"unsupported RequiresFact.fact_state {self.fact_state!r}")
        for tid, summary in self.targets.items():
            if summary.target_id != tid:
                raise ValueError(
                    f"RequiresFact target key {tid!r} mismatches {summary.target_id!r}"
                )

    def applies_to(
        self, state: str, commit: str | None, targets: Mapping[str, BuildTarget]
    ) -> bool:
        return (
            self.fact_state == state
            and self.spec_commit == commit
            and self.targets.keys() == targets.keys()
            and all(t.architecture == targets[k].architecture for k, t in self.targets.items())
        )


def parse_rpm_evr(raw_evr: str) -> tuple[int, str, str | None] | None:
    """Parse `[epoch:]version[-release]` rejecting unexpanded macros and malformed tokens."""
    epoch_text, _, rest = raw_evr.rpartition(":")
    if epoch_text and not (epoch_text.isascii() and epoch_text.isdecimal()):
        return None
    try:
        epoch = int(epoch_text or "0")
    except ValueError:
        # A digit string beyond the interpreter's integer limit is not usable evidence.
        return None

    version, dash, release = rest.partition("-")
    if not is_usable_rpm_version(version) or (dash and not is_usable_rpm_version(release)):
        return None
    return epoch, version, release or None


@lru_cache(maxsize=4096)
def parse_constraint_interval(constraint: str | None) -> EvrInterval | None:
    """Compile `<op> <evr>` (or None) into a librpm-equivalent EVR interval, or None if unusable."""
    if constraint is None:
        return _UNCONSTRAINED_INTERVAL
    op, sep, raw_evr = constraint.partition(" ")
    if op not in _VALID_OPERATORS or not sep:
        return None
    parsed = parse_rpm_evr(raw_evr)
    if parsed is None:
        return None
    epoch, ver, rel = parsed
    ver_key = rpm_version_key(ver)
    if rel is None:
        # With SENSE_EQUAL, librpm matches any release of the same epoch and version.
        lo_pt: _EvrPoint = (0, epoch, ver_key, 0, ())
        hi_pt: _EvrPoint = (0, epoch, ver_key, 2, ())
    else:
        rel_key = rpm_version_key(rel)
        lo_pt = hi_pt = (0, epoch, ver_key, 1, rel_key)

    if op == "=":
        return (lo_pt, True), (hi_pt, True)
    if op == "<":
        return _NEG_INF, (lo_pt, False)
    if op == "<=":
        return _NEG_INF, (hi_pt, True)
    if op == ">":
        return (hi_pt, False), _POS_INF
    return (lo_pt, True), _POS_INF


def evr_intervals_overlap(left: EvrInterval, right: EvrInterval) -> bool:
    """Return whether two compiled RPM EVR intervals overlap under librpm rpmdsCompare rules."""
    (l1, l1_inc), (u1, u1_inc) = left
    (l2, l2_inc), (u2, u2_inc) = right
    return (l1 < u2 or (l1 == u2 and l1_inc and u2_inc)) and (
        l2 < u1 or (l2 == u1 and l2_inc and u1_inc)
    )


def rpm_constraints_satisfy(
    provided_constraint: str | None,
    required_constraint: str | None,
) -> bool | None:
    """Return True/False for usable RPM constraints, or None if either constraint is unusable."""
    prov_iv = parse_constraint_interval(provided_constraint)
    req_iv = parse_constraint_interval(required_constraint)
    if prov_iv is None or req_iv is None:
        return None
    return evr_intervals_overlap(prov_iv, req_iv)


def _unsupported_capability_reason(cap_name: str) -> str | None:
    if cap_name.startswith("("):
        return "boolean or rich RPM dependency requires solver evaluation"
    if "%" in cap_name or any(ch.isspace() for ch in cap_name):
        return "unexpanded macro or compound token in capability name"
    return None


def format_candidate(prov: ProvidedCapability) -> str:
    if prov.version_constraint:
        return f"{prov.provider_name} ({prov.version_constraint})"
    return prov.provider_name


def evaluate_single_requirement(
    req: DeclaredRequirement,
    providers: Sequence[ProvidedCapability],
) -> None | UnmetRequirement | UnknownRequirement:
    """Return None when satisfied, or an UnmetRequirement / UnknownRequirement verdict."""
    def unknown(reason: str) -> UnknownRequirement:
        return UnknownRequirement(req.relation, req.capability_name, req.version_constraint, reason)

    if reason := _unsupported_capability_reason(req.capability_name):
        return unknown(reason)
    if req.version_constraint == BUILDROOT_BOUND:
        return unknown("minimum version depends on the RPM installed in the buildroot")
    required = parse_constraint_interval(req.version_constraint)
    if required is None:
        return unknown("unusable or unexpanded RPM version constraint")

    unconfirmed = unusable = False
    candidates: dict[str, None] = {}
    for provider in providers:
        # Retained declarations are neither proof of a match nor proof of a conflict.
        if not provider.confirmed:
            unconfirmed = True
            continue
        provided = parse_constraint_interval(provider.version_constraint)
        if provided is None:
            unusable = True
        elif evr_intervals_overlap(provided, required):
            return None
        elif len(candidates) < MAX_CANDIDATE_PROVIDERS:
            candidates[format_candidate(provider)] = None

    if unconfirmed:
        return unknown("provider SPEC evidence is not confirmed for this target")
    if unusable:
        return unknown("provider capability carries an unexpanded or unusable version")
    if req.capability_name.startswith("/"):
        return unknown("file path dependency cannot be verified from SPEC headers alone")
    return UnmetRequirement(
        req.relation, req.capability_name, req.version_constraint, tuple(candidates)
    )


def evaluate_target_requires(
    target: BuildTarget,
    spec_status: SpecTargetStatus,
    requirements: Sequence[DeclaredRequirement],
    providers_by_capability: Mapping[str, Sequence[ProvidedCapability]],
    *,
    spec_error: str | None = None,
) -> TargetRequiresSummary:
    """Evaluate all direct dependencies declared for one concrete target_id."""
    if spec_status == "error":
        return TargetRequiresSummary(
            target.target_id,
            target.architecture,
            "unknown",
            reason=spec_error or "target SPEC evaluation failed",
        )

    if spec_status == "not_applicable" or not requirements:
        return TargetRequiresSummary(target.target_id, target.architecture, "not_applicable")

    build_cnt = 0
    run_cnt = 0
    sat_cnt = 0
    unmet_cnt = 0
    unk_cnt = 0
    conflicts: list[UnmetRequirement] = []
    missing: list[UnmetRequirement] = []
    unk_items: list[UnknownRequirement] = []

    for req in requirements:
        if req.relation == "requires_build":
            build_cnt += 1
        else:
            run_cnt += 1
        outcome = evaluate_single_requirement(
            req, providers_by_capability.get(req.capability_name, ())
        )
        if outcome is None:
            sat_cnt += 1
        elif isinstance(outcome, UnmetRequirement):
            unmet_cnt += 1
            # An absent declaration may be generated at build time. Don't let a long
            # list of these hide a known constraint conflict behind the detail cap.
            gaps = conflicts if outcome.candidate_providers else missing
            if len(gaps) < MAX_RECORDED_ISSUES_PER_TARGET:
                gaps.append(outcome)
        else:
            unk_cnt += 1
            if len(unk_items) < MAX_RECORDED_ISSUES_PER_TARGET:
                unk_items.append(outcome)

    if conflicts:
        status: TargetRequiresState = "conflict"
    elif missing:
        status = "unmet"
    elif unk_cnt:
        status = "unknown"
    else:
        status = "satisfied"
    return TargetRequiresSummary(
        target_id=target.target_id,
        architecture=target.architecture,
        status=status,
        requires_build_count=build_cnt,
        requires_run_count=run_cnt,
        satisfied_count=sat_cnt,
        unmet_count=unmet_cnt,
        unknown_count=unk_cnt,
        unmet=tuple((conflicts + missing)[:MAX_RECORDED_ISSUES_PER_TARGET]),
        unknown=tuple(unk_items),
    )


def evaluate_package_requires(
    pkg_name: str,
    spec_commit: str | None,
    stream_targets: Mapping[str, BuildTarget],
    target_spec_statuses: Mapping[str, tuple[SpecTargetStatus, str | None]],
    requirements_by_target: Mapping[str, Sequence[DeclaredRequirement]],
    providers_by_target_cap: Mapping[str, Mapping[str, Sequence[ProvidedCapability]]],
    *,
    package_reason: str | None = None,
) -> RequiresFact:
    """Aggregate per-target direct dependency verdicts into one package RequiresFact."""
    summaries: dict[str, TargetRequiresSummary] = {}

    for tid, target in stream_targets.items():
        spec_status, spec_err = target_spec_statuses.get(
            tid, ("error", "target missing from SPEC evaluation")
        )
        summaries[tid] = evaluate_target_requires(
            target,
            spec_status,
            requirements_by_target.get(tid, ()),
            providers_by_target_cap.get(tid, {}),
            spec_error=spec_err,
        )

    states = {s.status for s in summaries.values()}
    if "conflict" in states:
        fact_state: RequiresFactState = "conflict"
    elif "unmet" in states:
        fact_state = "unmet"
    elif "unknown" in states:
        fact_state = "unknown"
    elif "satisfied" in states:
        fact_state = "satisfied"
    else:
        fact_state = "not_applicable"

    return RequiresFact(
        name=pkg_name,
        fact_state=fact_state,
        spec_commit=spec_commit,
        targets=summaries,
        reason=package_reason,
    )


def encode_requires_fact(fact: RequiresFact) -> str:
    """Serialize RequiresFact to compact deterministic JSON."""
    return json_adapter(RequiresFact).dump_json(fact).decode()


def decode_requires_fact(
    raw: str,
    *,
    expected_name: str | None = None,
) -> RequiresFact:
    """Validate and decode stored RequiresFact JSON, enforcing package identity."""
    fact = decode_record(RequiresFact, raw)
    if expected_name is not None and fact.name != expected_name:
        raise ValueError("stored RequiresFact does not match the requested package")
    return fact
