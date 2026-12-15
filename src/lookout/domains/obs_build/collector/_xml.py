# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Safe Expat-backed OBS XML parsers with DTD/entity bans and build provenance checks."""

import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Final
from urllib.parse import unquote, urlsplit
from xml.parsers import expat

from lookout.config.streams import BuildTarget
from lookout.domains.obs_build.models import (
    MAX_UTC_EPOCH_SEC,
    ObsBinaryProvenance,
    ObsBuildIdentity,
    ObsLastSuccess,
)
from lookout.domains.rpm_spec.models import is_usable_rpm_version

MAX_OBS_XML_BYTES: Final[int] = 16 * 1024 * 1024
MAX_OBS_XML_DEPTH: Final[int] = 32
MAX_OBS_DETAILS_CHARS: Final[int] = 4000

_DIGITS_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9]+$")


class ObsParseError(ValueError):
    """Raised when an OBS XML document violates structural, security, or provenance rules."""


@dataclass(frozen=True, slots=True)
class ObsSourceEntry:
    """OBS sourceinfolist revision metadata for one OBS package entry."""

    rev: str | None
    srcmd5: str | None


@dataclass(frozen=True, slots=True)
class ObsRawStatus:
    """Single <status> record inside an OBS <resultlist> target block."""

    code: str
    details: str | None = None


@dataclass(frozen=True, slots=True)
class ObsBuildResultList:
    """Parsed /build/<project>/_result statuses with per-target conflict isolation."""

    targets: Mapping[str, Mapping[str, ObsRawStatus]]
    target_errors: Mapping[str, str] = MappingProxyType({})

    def __post_init__(self) -> None:
        overlap = set(self.targets).intersection(self.target_errors)
        if overlap:
            raise ValueError(f"ObsBuildResultList targets and target_errors overlap: {overlap!r}")
        frozen_targets = {tid: MappingProxyType(dict(pkgs)) for tid, pkgs in self.targets.items()}
        object.__setattr__(self, "targets", MappingProxyType(frozen_targets))
        object.__setattr__(self, "target_errors", MappingProxyType(dict(self.target_errors)))


@dataclass(frozen=True, slots=True)
class ObsJobHistoryOutcome:
    """Parsed per-flavor outcome from an OBS _jobhistory?code=lastfailures response."""

    last_success: ObsLastSuccess | None
    history_unresolved: bool = False


def _has_control_or_surrogate(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 32 or code == 127 or 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _is_valid_obs_name(value: str | None) -> bool:
    if not value or value != value.strip() or value in (".", ".."):
        return False
    if "/" in value or "\\" in value or "=" in value:
        return False
    return not _has_control_or_surrogate(value) and not any(ch.isspace() for ch in value)


def _is_valid_status_code(value: str | None) -> bool:
    if not value or len(value) > 64 or value != value.strip():
        return False
    if "=" in value or _has_control_or_surrogate(value):
        return False
    return not any(ch.isspace() for ch in value)


def parse_obs_xml(
    data: bytes,
    expected_root: str,
    *,
    max_bytes: int = MAX_OBS_XML_BYTES,
) -> ET.Element:
    """Parse OBS XML bytes while forbidding DTDs, entity declarations, and deep nesting."""
    if max_bytes <= 0 or len(data) > max_bytes:
        raise ObsParseError("OBS XML response exceeds size limit")
    if not data:
        raise ObsParseError("OBS XML response is empty")

    builder = ET.TreeBuilder()
    parser = expat.ParserCreate()
    parser.buffer_text = True
    depth = 0

    def _forbid_declaration(*_args: object) -> None:
        raise ObsParseError("OBS XML DTD and entity declarations are forbidden")

    def _forbid_external_entity(*_args: object) -> int:
        return 0

    def _start_element(name: str, attrs: dict[str, str]) -> None:
        nonlocal depth
        depth += 1
        if depth > MAX_OBS_XML_DEPTH:
            raise ObsParseError("OBS XML nesting depth limit exceeded")
        builder.start(name, attrs)

    def _end_element(name: str) -> None:
        nonlocal depth
        builder.end(name)
        depth -= 1

    parser.StartDoctypeDeclHandler = _forbid_declaration
    parser.EntityDeclHandler = _forbid_declaration
    parser.UnparsedEntityDeclHandler = _forbid_declaration
    parser.NotationDeclHandler = _forbid_declaration
    parser.ExternalEntityRefHandler = _forbid_external_entity
    parser.StartElementHandler = _start_element
    parser.EndElementHandler = _end_element
    parser.CharacterDataHandler = builder.data

    try:
        parser.Parse(data, True)
        root = builder.close()
    except ObsParseError:
        raise
    except (expat.ExpatError, ET.ParseError, UnicodeError) as err:
        raise ObsParseError("malformed OBS XML payload") from err

    if root.tag != expected_root:
        raise ObsParseError(f"unexpected OBS XML root {root.tag!r}, expected {expected_root!r}")
    return root


def validate_obs_project_targets(
    data: bytes,
    expected_project: str,
    targets: Iterable[BuildTarget],
) -> None:
    """Verify /source/<project>/_meta matches expected_project and declares every target."""
    root = parse_obs_xml(data, "project")
    if root.get("name") != expected_project:
        raise ObsParseError("OBS project mismatch in _meta response")
    available = {
        (repo_el.get("name"), (arch_el.text or "").strip())
        for repo_el in root.findall("repository")
        for arch_el in repo_el.findall("arch")
    }
    for target in targets:
        if (target.repository, target.architecture) not in available:
            raise ObsParseError(
                f"configured target {target.target_id!r} "
                f"({target.repository}/{target.architecture}) absent in OBS metadata"
            )


def parse_obs_inventory(data: bytes) -> dict[str, tuple[str, ...]]:
    """Parse /source/<project> directory entries into owner -> ordered multibuild flavors."""
    root = parse_obs_xml(data, "directory")
    owner_by_entry: dict[str, str] = {}
    for entry in root:
        name = entry.get("name")
        origin = entry.get("originpackage")
        owner = origin if origin else name
        if (
            entry.tag != "entry"
            or not _is_valid_obs_name(name)
            or not _is_valid_obs_name(owner)
            or name in owner_by_entry
        ):
            raise ObsParseError("invalid or duplicate OBS inventory entry")
        assert name is not None and owner is not None
        owner_by_entry[name] = owner

    if any(owner not in owner_by_entry for owner in owner_by_entry.values()):
        raise ObsParseError("multibuild flavor owner absent from OBS inventory")

    grouped: dict[str, list[str]] = {}
    for name, owner in owner_by_entry.items():
        grouped.setdefault(owner, []).append(name)
    return {owner: tuple(flavors) for owner, flavors in grouped.items()}


def parse_obs_source_index(data: bytes) -> dict[str, ObsSourceEntry]:
    """Parse /source/<project>?view=info&parse=1 into unique package revision records."""
    root = parse_obs_xml(data, "sourceinfolist")
    result: dict[str, ObsSourceEntry] = {}
    for entry in root:
        name = entry.get("package")
        if entry.tag != "sourceinfo" or not _is_valid_obs_name(name) or name in result:
            raise ObsParseError("invalid or duplicate OBS source index entry")
        assert name is not None
        rev = (entry.get("rev") or "").strip() or None
        srcmd5 = (entry.get("srcmd5") or "").strip() or None
        result[name] = ObsSourceEntry(rev=rev, srcmd5=srcmd5)
    return result


def _parse_target_result_statuses(
    res_el: ET.Element,
) -> tuple[dict[str, ObsRawStatus] | None, str | None]:
    packages: dict[str, ObsRawStatus] = {}
    for st_el in res_el.findall("status"):
        pkg_name = st_el.get("package")
        code = st_el.get("code")
        if (
            not _is_valid_obs_name(pkg_name)
            or not _is_valid_status_code(code)
            or pkg_name in packages
        ):
            return None, "invalid or duplicate OBS build status entry"
        assert pkg_name is not None and code is not None
        raw_details = (st_el.findtext("details") or "")[:MAX_OBS_DETAILS_CHARS]
        details = raw_details if raw_details.strip() else None
        packages[pkg_name] = ObsRawStatus(code=code, details=details)
    return packages, None


def parse_obs_build_results(
    data: bytes,
    expected_project: str,
    targets: Mapping[str, BuildTarget],
) -> ObsBuildResultList:
    """Parse /build/<project>/_result while isolating single-target record conflicts."""
    root = parse_obs_xml(data, "resultlist")
    wanted = {(t.repository, t.architecture): tid for tid, t in targets.items()}
    results: dict[str, Mapping[str, ObsRawStatus]] = {}
    target_errors: dict[str, str] = {}

    for res_el in root.findall("result"):
        repo = res_el.get("repository")
        arch = res_el.get("arch")
        if res_el.get("project") != expected_project or not repo or not arch:
            continue
        target_id = wanted.get((repo, arch))
        if target_id is None:
            continue
        if target_id in results or target_id in target_errors:
            results.pop(target_id, None)
            target_errors[target_id] = "duplicate OBS result block for target"
            continue
        packages, err = _parse_target_result_statuses(res_el)
        if err is not None:
            target_errors[target_id] = err
        elif packages is not None:
            results[target_id] = packages
    return ObsBuildResultList(targets=results, target_errors=target_errors)


def _parse_jobhist_epoch(raw_endtime: str | None) -> int:
    if not raw_endtime or not _DIGITS_RE.fullmatch(raw_endtime):
        raise ObsParseError("invalid OBS build completion time")
    epoch = int(raw_endtime)
    if epoch <= 0 or epoch > MAX_UTC_EPOCH_SEC:
        raise ObsParseError("OBS build completion time out of UTC range")
    return epoch


def _parse_succeeded_jobhist(entry: ET.Element) -> ObsLastSuccess:
    epoch = _parse_jobhist_epoch(entry.get("endtime"))
    versrel = (entry.get("versrel") or "").strip()
    raw_ver, sep, raw_rel = versrel.rpartition("-")
    usable_ver = raw_ver if (sep and raw_rel and is_usable_rpm_version(raw_ver)) else None
    srcmd5 = (entry.get("srcmd5") or "").strip() or None
    rev = (entry.get("rev") or "").strip()
    bcnt = (entry.get("bcnt") or "").strip()
    ident = (
        ObsBuildIdentity(rev=rev, bcnt=bcnt, versrel=versrel)
        if (rev and bcnt and versrel)
        else None
    )
    return ObsLastSuccess(
        completed_at=epoch,
        version=usable_ver,
        srcmd5=srcmd5,
        version_basis="OBS jobhist/versrel" if usable_ver is not None else None,
        build_identity=ident,
    )


def parse_obs_last_successes(data: bytes) -> dict[str, ObsJobHistoryOutcome]:
    """Parse _jobhistory?code=lastfailures into latest confirmed successes and reuse markers."""
    root = parse_obs_xml(data, "jobhistlist")
    latest_by_pkg: dict[str, ObsLastSuccess] = {}
    reused_pkgs: set[str] = set()

    for entry in root:
        pkg_name = entry.get("package")
        if entry.tag != "jobhist" or not _is_valid_obs_name(pkg_name):
            raise ObsParseError("invalid OBS job history entry")
        assert pkg_name is not None
        code = entry.get("code")
        if code == "unchanged":
            reused_pkgs.add(pkg_name)
            continue
        if code != "succeeded":
            continue
        candidate = _parse_succeeded_jobhist(entry)
        prior = latest_by_pkg.get(pkg_name)
        if prior is None or candidate.completed_at > prior.completed_at:
            latest_by_pkg[pkg_name] = candidate

    outcomes = {
        name: ObsJobHistoryOutcome(last_success=item, history_unresolved=False)
        for name, item in latest_by_pkg.items()
    }
    for name in reused_pkgs:
        if name not in outcomes:
            outcomes[name] = ObsJobHistoryOutcome(last_success=None, history_unresolved=True)
    return outcomes


def select_obs_success_binary(data: bytes, target_architecture: str) -> str:
    """Select one unambiguous source RPM or sole target binary RPM from binaryversionlist."""
    root = parse_obs_xml(data, "binaryversionlist")
    names: list[str] = []
    seen: set[str] = set()
    for entry in root:
        name = entry.get("name")
        if entry.tag != "binary" or not _is_valid_obs_name(name) or name in seen:
            raise ObsParseError("invalid or duplicate OBS binaryversionlist entry")
        assert name is not None
        seen.add(name)
        names.append(name)

    sources = [name for name in names if name.endswith((".src.rpm", ".nosrc.rpm"))]
    arch_suffix = f".{target_architecture}.rpm"
    candidates = sources or [
        name
        for name in names
        if name.endswith(arch_suffix) and "-debuginfo-" not in name and "-debugsource-" not in name
    ]
    if len(candidates) != 1:
        raise ObsParseError("successful build RPM is ambiguous or missing")
    return candidates[0]


def _parse_optional_artifact_mtime(raw_mtime: str | None) -> int | None:
    if not raw_mtime:
        return None
    cleaned = raw_mtime.strip()
    if not _DIGITS_RE.fullmatch(cleaned):
        return None
    val = int(cleaned)
    if val <= 0 or val > MAX_UTC_EPOCH_SEC:
        return None
    return val


def _verify_fileinfo_disturl(
    raw_disturl: str,
    expected_project: str,
    target: BuildTarget,
    flavor_package: str,
    srcmd5: str | None,
) -> None:
    if not srcmd5:
        raise ObsParseError("historical build srcmd5 unavailable")
    try:
        parsed = urlsplit(raw_disturl)
    except ValueError as err:
        raise ObsParseError("malformed OBS fileinfo disturl") from err
    expected_path = f"/{expected_project}/{target.repository}/{srcmd5}-{flavor_package}"
    if parsed.scheme != "obs" or unquote(parsed.path) != expected_path:
        raise ObsParseError("OBS binary historical source identity mismatch")


def parse_obs_binary_success_version(
    data: bytes,
    expected_filename: str,
    expected_project: str,
    target: BuildTarget,
    flavor_package: str,
    success: ObsLastSuccess,
) -> ObsLastSuccess:
    """Verify fileinfo XML belongs to success's exact build counter/srcmd5 and fill version."""
    root = parse_obs_xml(data, "fileinfo")
    if root.get("filename") != expected_filename:
        raise ObsParseError("OBS binary filename mismatch")

    version = (root.findtext("version") or "").strip()
    release = (root.findtext("release") or "").strip()
    arch = (root.findtext("arch") or "").strip()
    if not is_usable_rpm_version(version) or arch not in (
        "src",
        "nosrc",
        "noarch",
        target.architecture,
    ):
        raise ObsParseError("OBS binary VERSION or architecture unavailable")

    ident = success.build_identity
    if ident is None or not _DIGITS_RE.fullmatch(ident.bcnt):
        raise ObsParseError("historical OBS build identity unavailable")
    raw_release = ident.versrel.rpartition("-")[2]
    if not is_usable_rpm_version(raw_release):
        raise ObsParseError("historical OBS raw release unavailable")

    expected_release = f"{raw_release}.{ident.bcnt}"
    if not release or not (
        release == expected_release or release.startswith(f"{expected_release}.")
    ):
        raise ObsParseError("OBS binary build counter or release mismatch")

    _verify_fileinfo_disturl(
        root.findtext("disturl") or "",
        expected_project,
        target,
        flavor_package,
        success.srcmd5,
    )
    assert success.srcmd5 is not None
    provenance = ObsBinaryProvenance(
        filename=expected_filename,
        release=release,
        architecture=arch,
        repository=target.repository,
        target_architecture=target.architecture,
        srcmd5=success.srcmd5,
        mtime=_parse_optional_artifact_mtime(root.findtext("mtime")),
    )
    return replace(
        success,
        version=version,
        version_basis="OBS RPM fileinfo/version",
        binary_provenance=provenance,
        version_error=None,
    )
