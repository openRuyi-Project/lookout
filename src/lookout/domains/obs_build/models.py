# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Pure immutable OBS build observation models, status rankings, and JSON codecs."""

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, Final, Literal, cast
from urllib.parse import quote

from lookout.config.streams import BuildTarget
from lookout.domains.rpm_spec.models import is_usable_rpm_version
from lookout.kernel.db import parse_finite_json_float, reject_nonfinite_json

OBS_DOMAIN_ID: Final[str] = "obs_build"
MAX_UTC_EPOCH_SEC: Final[int] = 253_402_300_799

type ObsStatusKind = Literal["ok", "error", "working", "muted"]


@dataclass(frozen=True, slots=True)
class ObsStatusMeta:
    """Display semantics and severity rank for a single OBS build status code."""

    text: str
    kind: ObsStatusKind
    rank: int
    is_issue: bool = False


# Display order follows OBS project monitors; lower rank indicates higher severity so
# min() selects the worst flavor or target without penalizing disabled/excluded targets.
OBS_STATUS_TABLE: Final[Mapping[str, ObsStatusMeta]] = MappingProxyType(
    {
        "succeeded": ObsStatusMeta("Succeeded", "ok", 80),
        "failed": ObsStatusMeta("Failed", "error", 0, is_issue=True),
        "unresolvable": ObsStatusMeta("Unresolvable", "error", 1, is_issue=True),
        "broken": ObsStatusMeta("Broken", "error", 2, is_issue=True),
        "blocked": ObsStatusMeta("Blocked", "working", 20, is_issue=True),
        "dispatching": ObsStatusMeta("Dispatching", "working", 47),
        "scheduled": ObsStatusMeta("Scheduled", "working", 40),
        "building": ObsStatusMeta("Building", "working", 30),
        "finished": ObsStatusMeta("Finishing", "working", 46),
        "signing": ObsStatusMeta("Signing", "working", 45),
        "disabled": ObsStatusMeta("Disabled", "muted", 90),
        "excluded": ObsStatusMeta("Excluded", "muted", 91),
        "locked": ObsStatusMeta("Locked", "muted", 10),
        "deleting": ObsStatusMeta("Deleting", "muted", 10),
        "unknown": ObsStatusMeta("No result", "muted", 10),
    }
)

_INACTIVE_BUILD_STATUSES: Final[frozenset[str]] = frozenset({"disabled", "excluded"})
_NON_FAILING_SOURCE_MATCH_STATUSES: Final[frozenset[str]] = frozenset(
    {"succeeded", "unknown", "disabled", "excluded"}
)


def describe_obs_status(code: str) -> ObsStatusMeta:
    """Return canonical status metadata, defaulting unknown OBS codes to muted rank 10."""
    return OBS_STATUS_TABLE.get(code, ObsStatusMeta(code, "muted", 10))


def obs_status_label(code: str) -> str:
    """Return human-readable label for an OBS build status code."""
    return describe_obs_status(code).text


def order_obs_statuses(codes: Iterable[str]) -> tuple[str, ...]:
    """Order distinct status codes by OBS monitor display sequence, then alphabetically."""
    present = set(codes)
    known = [code for code in OBS_STATUS_TABLE if code in present]
    extra = sorted(present - OBS_STATUS_TABLE.keys())
    return tuple(known + extra)


def aggregate_obs_build_state(codes: Iterable[str]) -> str:
    """Select the single worst status code across flavors or targets deterministically."""
    items = list(codes)
    if not items:
        return "unknown"
    return min(items, key=lambda code: (describe_obs_status(code).rank, code))


def format_obs_log_url(
    obs_web_url: str | None,
    obs_project: str,
    package_or_flavor: str,
    repository: str,
    architecture: str,
) -> str | None:
    """Construct the OBS live build log URL with strict per-segment URL encoding."""
    if not obs_web_url:
        return None
    base = obs_web_url.strip().rstrip("/")
    if not base:
        return None
    segments = (
        quote(part, safe="") for part in (obs_project, package_or_flavor, repository, architecture)
    )
    return f"{base}/package/live_build_log/{'/'.join(segments)}"


def extract_obs_build_reason(raw_status: str, details: str | None) -> str | None:
    """Extract non-redundant OBS status details for issues and scheduled jobs."""
    meta = describe_obs_status(raw_status)
    if not meta.is_issue and raw_status != "scheduled":
        return None
    if not details:
        return None
    collapsed = " ".join(details.split())
    if not collapsed:
        return None
    labels = {raw_status.casefold(), meta.text.casefold()}
    folded = collapsed.casefold()
    for prefix in labels:
        if folded.startswith(f"{prefix}:"):
            collapsed = collapsed[len(prefix) + 1 :].strip()
            break
    if not collapsed or collapsed.rstrip(".:").casefold() in labels:
        return None
    return collapsed


def _validate_positive_epoch(value: int, field_name: str) -> int:
    if isinstance(value, bool) or value <= 0 or value > MAX_UTC_EPOCH_SEC:
        raise ValueError(f"{field_name} must be a valid positive UTC epoch timestamp")
    return value


def _validate_opt_epoch(value: int | None, field_name: str) -> int | None:
    if value is None:
        return None
    return _validate_positive_epoch(value, field_name)


@dataclass(frozen=True, slots=True)
class ObsBuildIdentity:
    """OBS source revision, build counter, and raw versrel identifying one completed build."""

    rev: str
    bcnt: str
    versrel: str

    def __post_init__(self) -> None:
        if not self.rev or not self.bcnt or not self.versrel:
            raise ValueError("ObsBuildIdentity fields must be non-empty strings")


@dataclass(frozen=True, slots=True)
class ObsBinaryProvenance:
    """Verified OBS RPM header provenance tying an expanded VERSION to one historical build."""

    filename: str
    release: str
    architecture: str
    repository: str
    target_architecture: str
    srcmd5: str
    mtime: int | None = None

    def __post_init__(self) -> None:
        for name, val in (
            ("filename", self.filename),
            ("release", self.release),
            ("architecture", self.architecture),
            ("repository", self.repository),
            ("target_architecture", self.target_architecture),
            ("srcmd5", self.srcmd5),
        ):
            if not val:
                raise ValueError(f"ObsBinaryProvenance.{name} must be non-empty")
        _validate_opt_epoch(self.mtime, "ObsBinaryProvenance.mtime")


@dataclass(frozen=True, slots=True)
class ObsLastSuccess:
    """Last confirmed OBS succeeded job for one flavor on one target."""

    completed_at: int
    version: str | None = None
    srcmd5: str | None = None
    version_basis: str | None = None
    build_identity: ObsBuildIdentity | None = None
    binary_provenance: ObsBinaryProvenance | None = None
    version_error: str | None = None
    version_attempted_at: int | None = None

    def __post_init__(self) -> None:
        _validate_positive_epoch(self.completed_at, "ObsLastSuccess.completed_at")
        if self.version is not None and not is_usable_rpm_version(self.version):
            raise ValueError(f"ObsLastSuccess.version {self.version!r} is not a usable RPM version")
        _validate_opt_epoch(self.version_attempted_at, "ObsLastSuccess.version_attempted_at")

    @property
    def iso_time(self) -> str:
        """Return the completion timestamp formatted as UTC ISO-8601 seconds."""
        return datetime.fromtimestamp(self.completed_at, UTC).isoformat(timespec="seconds")

    @property
    def identity_key(self) -> tuple[str | None, int, str | None, str | None, str | None]:
        """Return the build identity tuple distinguishing rebuilds of identical sources."""
        ident = self.build_identity
        return (
            self.srcmd5,
            self.completed_at,
            None if ident is None else ident.rev,
            None if ident is None else ident.bcnt,
            None if ident is None else ident.versrel,
        )

    @property
    def has_resolvable_identity(self) -> bool:
        """Return whether binaryversions/fileinfo header resolution can verify this build."""
        return all(part is not None and part != "" for part in self.identity_key)


@dataclass(frozen=True, slots=True)
class ObsFlavorBuild:
    """Per-flavor OBS build observation within one configured build target."""

    package: str
    raw_status: str
    details: str | None = None
    srcmd5: str | None = None
    last_success: ObsLastSuccess | None = None
    history_unresolved: bool = False
    log_url: str | None = None

    def __post_init__(self) -> None:
        if not self.package or not self.raw_status:
            raise ValueError("ObsFlavorBuild requires non-empty package and raw_status")

    @property
    def status_meta(self) -> ObsStatusMeta:
        return describe_obs_status(self.raw_status)

    @property
    def is_issue(self) -> bool:
        return self.status_meta.is_issue

    @property
    def reason(self) -> str | None:
        return extract_obs_build_reason(self.raw_status, self.details)

    def matches_source_at(
        self,
        *,
        status_ok: bool,
        source_index_ok: bool,
        history_ok: bool,
    ) -> bool | None:
        """Return whether the current OBS source hash has a confirmed succeeded build."""
        if not self.srcmd5 or not status_ok or not source_index_ok:
            return None
        if self.last_success is not None and self.last_success.srcmd5 == self.srcmd5:
            return True
        if (
            self.raw_status in _NON_FAILING_SOURCE_MATCH_STATUSES
            or not history_ok
            or self.history_unresolved
        ):
            return None
        return False


def _combine_matches(values: Iterable[tuple[str, bool | None]]) -> bool | None:
    relevant = [matched for status, matched in values if status not in _INACTIVE_BUILD_STATUSES]
    if not relevant:
        return None
    if any(matched is False for matched in relevant):
        return False
    if all(matched is True for matched in relevant):
        return True
    return None


@dataclass(frozen=True, slots=True)
class ObsTargetBuild:
    """Aggregated OBS build state and underlying multibuild flavors for one stream target."""

    target_id: str
    label: str
    repository: str
    architecture: str
    flavors: tuple[ObsFlavorBuild, ...]
    history_confirmed: bool = False
    history_error: str | None = None
    status_error: str | None = None

    def __post_init__(self) -> None:
        for name, val in (
            ("target_id", self.target_id),
            ("label", self.label),
            ("repository", self.repository),
            ("architecture", self.architecture),
        ):
            if not val:
                raise ValueError(f"ObsTargetBuild.{name} must be non-empty")
        normalized_flavors = tuple(self.flavors)
        if not normalized_flavors:
            raise ValueError("ObsTargetBuild.flavors cannot be empty")
        object.__setattr__(self, "flavors", normalized_flavors)

    @property
    def chosen_flavor(self) -> ObsFlavorBuild:
        """Return the highest-severity flavor in inventory declaration order."""
        return min(self.flavors, key=lambda item: item.status_meta.rank)

    @property
    def raw_status(self) -> str:
        return self.chosen_flavor.raw_status

    @property
    def log_url(self) -> str | None:
        return self.chosen_flavor.log_url

    @property
    def is_issue(self) -> bool:
        return any(item.is_issue for item in self.flavors)

    @property
    def last_success(self) -> ObsLastSuccess | None:
        """Return unanimous flavor last_success when all flavors agree on (version, srcmd5)."""
        successes = [item.last_success for item in self.flavors]
        if any(item is None for item in successes):
            return None
        confirmed = [item for item in successes if item is not None]
        if len({(item.version, item.srcmd5) for item in confirmed}) != 1:
            return None
        return max(confirmed, key=lambda item: item.completed_at)

    @property
    def is_history_ok(self) -> bool:
        """Return whether target job history is confirmed without an active refresh error."""
        return self.history_confirmed and self.history_error is None

    def matches_source_at(
        self,
        *,
        source_index_ok: bool,
        history_fresh: bool = True,
    ) -> bool | None:
        """Return target-level source build match across active flavors."""
        status_ok = self.status_error is None
        history_ok = self.is_history_ok and history_fresh
        return _combine_matches(
            (
                item.raw_status,
                item.matches_source_at(
                    status_ok=status_ok,
                    source_index_ok=source_index_ok,
                    history_ok=history_ok,
                ),
            )
            for item in self.flavors
        )


def _normalize_optional_api_url(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip().rstrip("/")
    if not cleaned:
        raise ValueError("ObsBuildFact.obs_api_url must be non-empty when set")
    return cleaned


@dataclass(frozen=True, slots=True)
class ObsBuildFact:
    """Structured obs_build observation evidence stored in observations.fact_json."""

    name: str
    obs_project: str
    in_obs_inventory: bool
    targets: Mapping[str, ObsTargetBuild]
    source_index_confirmed: bool = False
    source_index_error: str | None = None
    obs_api_url: str | None = None

    def __post_init__(self) -> None:
        if not self.name or not self.obs_project:
            raise ValueError("ObsBuildFact requires non-empty name and obs_project")
        object.__setattr__(self, "obs_api_url", _normalize_optional_api_url(self.obs_api_url))
        if not self.targets:
            raise ValueError("ObsBuildFact.targets cannot be empty")
        frozen: dict[str, ObsTargetBuild] = {}
        for tid, target in self.targets.items():
            if tid != target.target_id:
                raise ValueError(
                    f"ObsBuildFact target key {tid!r} conflicts with target_id {target.target_id!r}"
                )
            frozen[tid] = target
        object.__setattr__(self, "targets", MappingProxyType(frozen))

    def same_service(self, *, obs_api_url: str, obs_project: str) -> bool:
        """Return whether this fact originated from the same OBS API service and project."""
        normalized_api = obs_api_url.strip().rstrip("/")
        return (
            self.obs_api_url is not None
            and bool(normalized_api)
            and self.obs_api_url == normalized_api
            and self.obs_project == obs_project
        )

    def reusable_target(
        self,
        *,
        obs_api_url: str,
        obs_project: str,
        target: BuildTarget,
    ) -> ObsTargetBuild | None:
        """Return prior target evidence only when service, repository, and architecture match."""
        if not self.same_service(obs_api_url=obs_api_url, obs_project=obs_project):
            return None
        prior = self.targets.get(target.target_id)
        if prior is None:
            return None
        if (prior.repository, prior.architecture) != (target.repository, target.architecture):
            return None
        return prior

    @property
    def fact_state(self) -> str:
        """Return the package-level build_state aggregated across configured stream targets."""
        return aggregate_obs_build_state(t.raw_status for t in self.targets.values())

    @property
    def target_builds(self) -> Mapping[str, str]:
        """Return target_id -> raw_status mapping ready for PackageBuildWrite."""
        return MappingProxyType({tid: t.raw_status for tid, t in self.targets.items()})

    @property
    def last_successful_version(self) -> str | None:
        """Return unanimous expanded version across all non-disabled/excluded target flavors."""
        active_flavors = [
            flavor
            for target in self.targets.values()
            for flavor in target.flavors
            if flavor.raw_status not in _INACTIVE_BUILD_STATUSES
        ]
        if not active_flavors:
            return None
        versions: set[str] = set()
        for flavor in active_flavors:
            if flavor.last_success is None or flavor.last_success.version is None:
                return None
            versions.add(flavor.last_success.version)
        return next(iter(versions)) if len(versions) == 1 else None

    def source_success_at(
        self,
        *,
        source_fresh: bool = True,
        history_fresh: bool = True,
    ) -> bool | None:
        """Return package-level confirmation that current OBS sources succeeded across targets."""
        src_ok = self.source_index_confirmed and self.source_index_error is None and source_fresh
        pairs: list[tuple[str, bool | None]] = []
        for target in self.targets.values():
            status_ok = target.status_error is None
            hist_ok = target.is_history_ok and history_fresh
            for flavor in target.flavors:
                pairs.append(
                    (
                        flavor.raw_status,
                        flavor.matches_source_at(
                            status_ok=status_ok,
                            source_index_ok=src_ok,
                            history_ok=hist_ok,
                        ),
                    )
                )
        return _combine_matches(pairs)

    @property
    def source_success(self) -> bool | None:
        """Return static source build match using stored collection health outcomes."""
        return self.source_success_at()

    @property
    def degraded_error(self) -> str | None:
        """Return concise degraded sub-stage error when partial OBS evidence was committed."""
        reasons: list[str] = []
        if self.source_index_error:
            reasons.append(self.source_index_error)
        for target in self.targets.values():
            if target.status_error:
                reasons.append(f"{target.target_id} status: {target.status_error}")
            if target.history_error:
                reasons.append(f"{target.target_id} history: {target.history_error}")
        if not reasons:
            return None
        return ", ".join(dict.fromkeys(reasons))


def _identity_to_dict(ident: ObsBuildIdentity) -> dict[str, object]:
    return {"rev": ident.rev, "bcnt": ident.bcnt, "versrel": ident.versrel}


def _provenance_to_dict(prov: ObsBinaryProvenance) -> dict[str, object]:
    return {
        "filename": prov.filename,
        "release": prov.release,
        "architecture": prov.architecture,
        "repository": prov.repository,
        "target_architecture": prov.target_architecture,
        "srcmd5": prov.srcmd5,
        "mtime": prov.mtime,
    }


def _last_success_to_dict(item: ObsLastSuccess) -> dict[str, object]:
    return {
        "completed_at": item.completed_at,
        "version": item.version,
        "srcmd5": item.srcmd5,
        "version_basis": item.version_basis,
        "build_identity": (
            None if item.build_identity is None else _identity_to_dict(item.build_identity)
        ),
        "binary_provenance": (
            None if item.binary_provenance is None else _provenance_to_dict(item.binary_provenance)
        ),
        "version_error": item.version_error,
        "version_attempted_at": item.version_attempted_at,
    }


def _flavor_to_dict(item: ObsFlavorBuild) -> dict[str, object]:
    return {
        "package": item.package,
        "raw_status": item.raw_status,
        "details": item.details,
        "srcmd5": item.srcmd5,
        "last_success": (
            None if item.last_success is None else _last_success_to_dict(item.last_success)
        ),
        "history_unresolved": item.history_unresolved,
        "log_url": item.log_url,
    }


def _target_to_dict(item: ObsTargetBuild) -> dict[str, object]:
    return {
        "label": item.label,
        "repository": item.repository,
        "architecture": item.architecture,
        "flavors": [_flavor_to_dict(flavor) for flavor in item.flavors],
        "history_confirmed": item.history_confirmed,
        "history_error": item.history_error,
        "status_error": item.status_error,
    }


def encode_obs_build_fact(fact: ObsBuildFact) -> str:
    """Serialize ObsBuildFact to compact canonical JSON preserving target declaration order."""
    payload = {
        "name": fact.name,
        "obs_api_url": fact.obs_api_url,
        "obs_project": fact.obs_project,
        "in_obs_inventory": fact.in_obs_inventory,
        "source_index_confirmed": fact.source_index_confirmed,
        "source_index_error": fact.source_index_error,
        "targets": {tid: _target_to_dict(target) for tid, target in fact.targets.items()},
    }
    return json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def _req_str(obj: Mapping[str, Any], key: str, ctx: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val:
        raise ValueError(f"{ctx}.{key} must be a non-empty string")
    return val


def _opt_str(obj: Mapping[str, Any], key: str, ctx: str) -> str | None:
    val = obj.get(key)
    if val is not None and not isinstance(val, str):
        raise ValueError(f"{ctx}.{key} must be a string or null")
    return val


def _req_bool(obj: Mapping[str, Any], key: str, ctx: str) -> bool:
    val = obj.get(key)
    if not isinstance(val, bool):
        raise ValueError(f"{ctx}.{key} must be a boolean")
    return val


def _opt_pos_int(obj: Mapping[str, Any], key: str, ctx: str) -> int | None:
    val = obj.get(key)
    if val is None:
        return None
    if not isinstance(val, int) or isinstance(val, bool):
        raise ValueError(f"{ctx}.{key} must be an integer or null")
    return _validate_positive_epoch(val, f"{ctx}.{key}")


def _decode_build_identity(raw: object) -> ObsBuildIdentity | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("ObsLastSuccess.build_identity must be an object or null")
    d = cast(dict[str, Any], raw)
    return ObsBuildIdentity(
        rev=_req_str(d, "rev", "ObsBuildIdentity"),
        bcnt=_req_str(d, "bcnt", "ObsBuildIdentity"),
        versrel=_req_str(d, "versrel", "ObsBuildIdentity"),
    )


def _decode_binary_provenance(raw: object) -> ObsBinaryProvenance | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("ObsLastSuccess.binary_provenance must be an object or null")
    d = cast(dict[str, Any], raw)
    return ObsBinaryProvenance(
        filename=_req_str(d, "filename", "ObsBinaryProvenance"),
        release=_req_str(d, "release", "ObsBinaryProvenance"),
        architecture=_req_str(d, "architecture", "ObsBinaryProvenance"),
        repository=_req_str(d, "repository", "ObsBinaryProvenance"),
        target_architecture=_req_str(d, "target_architecture", "ObsBinaryProvenance"),
        srcmd5=_req_str(d, "srcmd5", "ObsBinaryProvenance"),
        mtime=_opt_pos_int(d, "mtime", "ObsBinaryProvenance"),
    )


def _decode_last_success(raw: object) -> ObsLastSuccess | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("ObsFlavorBuild.last_success must be an object or null")
    d = cast(dict[str, Any], raw)
    completed_at = _opt_pos_int(d, "completed_at", "ObsLastSuccess")
    if completed_at is None:
        raise ValueError("ObsLastSuccess.completed_at is required")
    return ObsLastSuccess(
        completed_at=completed_at,
        version=_opt_str(d, "version", "ObsLastSuccess"),
        srcmd5=_opt_str(d, "srcmd5", "ObsLastSuccess"),
        version_basis=_opt_str(d, "version_basis", "ObsLastSuccess"),
        build_identity=_decode_build_identity(d.get("build_identity")),
        binary_provenance=_decode_binary_provenance(d.get("binary_provenance")),
        version_error=_opt_str(d, "version_error", "ObsLastSuccess"),
        version_attempted_at=_opt_pos_int(d, "version_attempted_at", "ObsLastSuccess"),
    )


def _decode_flavor_build(raw: object) -> ObsFlavorBuild:
    if not isinstance(raw, dict):
        raise ValueError("ObsTargetBuild.flavors entries must be objects")
    d = cast(dict[str, Any], raw)
    return ObsFlavorBuild(
        package=_req_str(d, "package", "ObsFlavorBuild"),
        raw_status=_req_str(d, "raw_status", "ObsFlavorBuild"),
        details=_opt_str(d, "details", "ObsFlavorBuild"),
        srcmd5=_opt_str(d, "srcmd5", "ObsFlavorBuild"),
        last_success=_decode_last_success(d.get("last_success")),
        history_unresolved=_req_bool(d, "history_unresolved", "ObsFlavorBuild"),
        log_url=_opt_str(d, "log_url", "ObsFlavorBuild"),
    )


def _decode_target_build(tid: str, raw: object) -> ObsTargetBuild:
    if not tid:
        raise ValueError("ObsBuildFact.targets keys must be non-empty target_ids")
    if not isinstance(raw, dict):
        raise ValueError("ObsBuildFact.targets values must be objects")
    d = cast(dict[str, Any], raw)
    if "target_id" in d and _req_str(d, "target_id", "ObsTargetBuild") != tid:
        raise ValueError(f"target_id {d['target_id']!r} conflicts with targets mapping key {tid!r}")
    raw_flavors = d.get("flavors")
    if not isinstance(raw_flavors, list) or not raw_flavors:
        raise ValueError("ObsTargetBuild.flavors must be a non-empty list")
    flavors = tuple(_decode_flavor_build(item) for item in cast(list[object], raw_flavors))
    return ObsTargetBuild(
        target_id=tid,
        label=_req_str(d, "label", "ObsTargetBuild"),
        repository=_req_str(d, "repository", "ObsTargetBuild"),
        architecture=_req_str(d, "architecture", "ObsTargetBuild"),
        flavors=flavors,
        history_confirmed=_req_bool(d, "history_confirmed", "ObsTargetBuild"),
        history_error=_opt_str(d, "history_error", "ObsTargetBuild"),
        status_error=_opt_str(d, "status_error", "ObsTargetBuild"),
    )


def decode_obs_build_fact(raw: str) -> ObsBuildFact:
    """Decode and validate ObsBuildFact from observations.fact_json."""
    parsed = json.loads(
        raw,
        parse_float=parse_finite_json_float,
        parse_constant=reject_nonfinite_json,
    )
    if not isinstance(parsed, dict):
        raise ValueError("ObsBuildFact JSON must decode to an object")
    d = cast(dict[str, Any], parsed)
    raw_targets = d.get("targets")
    if not isinstance(raw_targets, dict) or not raw_targets:
        raise ValueError("ObsBuildFact.targets must be a non-empty object")
    targets = {
        str(tid): _decode_target_build(str(tid), val)
        for tid, val in cast(dict[str, object], raw_targets).items()
    }
    return ObsBuildFact(
        name=_req_str(d, "name", "ObsBuildFact"),
        obs_project=_req_str(d, "obs_project", "ObsBuildFact"),
        in_obs_inventory=_req_bool(d, "in_obs_inventory", "ObsBuildFact"),
        targets=targets,
        source_index_confirmed=_req_bool(d, "source_index_confirmed", "ObsBuildFact"),
        source_index_error=_opt_str(d, "source_index_error", "ObsBuildFact"),
        obs_api_url=_opt_str(d, "obs_api_url", "ObsBuildFact"),
    )
