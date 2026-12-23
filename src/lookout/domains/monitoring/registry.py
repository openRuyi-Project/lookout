# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Current withdrawals and upgrade checks do not share a version-selection policy."""

import importlib
import json
import re
from typing import cast
from urllib.parse import quote, urlsplit

from packaging.licenses import InvalidLicenseExpression, canonicalize_license_expression
from packaging.utils import InvalidName, canonicalize_name, parse_sdist_filename
from packaging.version import Version

from lookout.config.versions import CRATE_NAME, crate_series
from lookout.domains.upstream_requirements.models import public_pypi_version
from lookout.domains.upstream_version.models import (
    active_crate_versions,
    ambiguous_crate_bases,
    cargo_index,
    crate_versions,
    parse_semver,
    resolve_plugin_request_url,
    semver_sort_key,
)

from .models import Fetch, FetchError, Finding, Subject, mapped_package

type _Row = dict[str, object]
_BAD_RESPONSE = FetchError, ValueError, RecursionError
_licenses = importlib.import_module("license_expression")
_licensing = _licenses.Licensing()


def _row(value: object) -> _Row:
    if not isinstance(value, dict):
        raise ValueError("invalid registry object")
    return cast(_Row, value)


def _rows(value: object) -> list[_Row]:
    if not isinstance(value, list):
        raise ValueError("invalid registry collection")
    return [_row(r) for r in cast(list[object], value)]


def _failed(reason: str, **checks: object) -> list[Finding]:
    return [Finding(domain, "error", reason) for domain, active in checks.items() if active]


def _withdrawal(value: object, scope: str, details: tuple[str, ...] = ()) -> Finding:
    if not isinstance(value, bool):
        return Finding("yanked", "unknown", f"No withdrawal evidence for {scope}")
    state = "yanked" if value else "available"
    return Finding("yanked", state, f"{scope}: {state}", details)


def _spdx(raw: object) -> str:
    if not isinstance(raw, str) or len(raw) > 1024 or raw.count("(") > 16 or len(raw.split()) > 64:
        raise InvalidLicenseExpression("Missing or excessive license metadata")
    return canonicalize_license_expression(raw)


def _license(current: object, candidate: object) -> Finding:
    try:
        before, after = _spdx(current), _spdx(candidate)
        same = _licensing.is_equivalent(before, after, simple=True)
    except InvalidLicenseExpression, _licenses.ExpressionError:
        return Finding("license", "unknown", "No comparable SPDX declarations")
    return Finding(
        "license",
        "same" if same else "changed",
        "Equivalent SPDX declarations" if same else "SPDX declaration changed",
        (f"Current: {before}", f"Candidate: {after}"),
    )


def _pypi_url(project: str, version: str) -> str:
    return f"https://pypi.org/pypi/{project}/{quote(version, safe='')}/json"


def _index_url(project: str) -> str:
    return resolve_plugin_request_url({"source": "crates_index", "cratesio": project})


def _crate_url(project: str) -> str:
    return f"https://crates.io/api/v1/crates/{project}"


def _project(s: Subject) -> str | None:
    if not s.project:
        return None
    if s.ecosystem == "PyPI" and public_pypi_version(s.version):
        try:
            return canonicalize_name(s.project, validate=True)
        except InvalidName:
            return None
    if s.ecosystem == "crates.io" and CRATE_NAME.fullmatch(s.project) and parse_semver(s.version):
        return s.project
    return None


def refresh_urls(s: Subject, *, license_only: bool) -> tuple[str, ...]:
    """In fetch order: a PyPI candidate is reachable only after the current release."""
    if license_only and (not s.candidate or "license" in s.disabled):
        return ()
    if not (project := _project(s)):
        return ()
    if s.ecosystem == "crates.io":
        return (_crate_url(project) if license_only else _index_url(project),)
    current = _pypi_url(project, s.version)
    if license_only and s.candidate:
        return current, _pypi_url(project, s.candidate)
    return (current,)


def _pypi(fetch: Fetch, project: str, version: str) -> tuple[_Row, _Row]:
    payload = _row(json.loads(fetch(_pypi_url(project, version))))
    info = _row(payload.get("info"))
    name, published = info.get("name"), info.get("version")
    if not (
        isinstance(name, str)
        and canonicalize_name(name, validate=True) == project
        and isinstance(published, str)
        and Version(published) == Version(version)
    ):
        raise ValueError("PyPI release mismatch")
    return info, payload


def _pypi_filename(s: Subject, project: str) -> str | None:
    try:
        url = urlsplit(s.source_url or "")
        if url.scheme != "https" or url.hostname != "files.pythonhosted.org":
            return None
        filename = url.path.rsplit("/", 1)[-1]
        name, version = parse_sdist_filename(filename)
        return filename if name == project and version == Version(s.version) else None
    except ValueError:
        return None


def _file_status(filename: str, payload: _Row) -> Finding:
    # A release may have an active wheel and a withdrawn sdist, or vice versa.
    try:
        matches = [r for r in _rows(payload.get("urls", [])) if r.get("filename") == filename]
    except ValueError:
        return Finding("yanked", "error", "Invalid PyPI files")
    return _withdrawal(matches[0].get("yanked") if len(matches) == 1 else None, filename)


def _pypi_active(info: _Row, payload: _Row) -> bool:
    if isinstance(yanked := info.get("yanked"), bool):
        return not yanked
    try:
        files = _rows(payload.get("urls", []))
    except ValueError:
        return False
    return any(r.get("yanked") is False for r in files)


def _pypi_license(current: _Row, name: str, candidate: str, fetch: Fetch) -> Finding:
    try:
        target, payload = _pypi(fetch, name, candidate)
    except _BAD_RESPONSE:
        return Finding("license", "error", "PyPI candidate unavailable or invalid")
    if not _pypi_active(target, payload):
        return Finding("license", "unknown", "Candidate release is withdrawn or unverified")
    return _license(
        current.get("license_expression") or current.get("license"),
        target.get("license_expression") or target.get("license"),
    )


def _pypi_checks(s: Subject, name: str, fetch: Fetch) -> list[Finding]:
    results: list[Finding] = []
    filename = None
    if "yanked" not in s.disabled:
        filename = _pypi_filename(s, name)
        if not filename:
            results.append(Finding("yanked", "unknown", "No identified PyPI Source0 file"))
    candidate = s.candidate if "license" not in s.disabled else None
    if candidate and public_pypi_version(candidate) is None:
        candidate = None
    if not filename and not candidate:
        return results
    try:
        current, payload = _pypi(fetch, name, s.version)
    except _BAD_RESPONSE:
        return results + _failed(
            "PyPI release unavailable or invalid", yanked=filename, license=candidate
        )
    if filename:
        results.append(_file_status(filename, payload))
    if candidate:
        results.append(_pypi_license(current, name, candidate, fetch))
    return results


def _candidate(rows: dict[str, _Row], target: str) -> _Row:
    # Only the comparison may have stripped +build. Never guess between artifacts.
    if "+" in target:
        return rows.get(target, {})
    # Missing withdrawal evidence must not break a tie in another build's favour.
    matches = [
        row for v, row in rows.items()
        if v.partition("+")[0] == target and row.get("yanked") is not True
    ]
    return matches[0] if len(matches) == 1 else {}


def _msrv(s: Subject, release: _Row) -> Finding:
    if release.get("yanked") is not False:
        return Finding("toolchain", "unknown", "Candidate release is withdrawn or unverified")
    required = release.get("rust_version")
    compiler = mapped_package("rust", s.mappings)
    bindings = (("rust", compiler),)
    local = s.versions.get(compiler) if compiler else None
    numeric = r"[0-9]{1,4}\.[0-9]{1,4}(?:\.[0-9]{1,4})?"
    if not (
        isinstance(required, str)
        and re.fullmatch(numeric, required)
        and compiler
        and local
        and re.fullmatch(numeric, local)
    ):
        return Finding(
            "toolchain", "unknown", "Missing Rust minimum or mapped toolchain", bindings=bindings
        )
    return Finding(
        "toolchain",
        "blocked" if Version(local) < Version(required) else "compatible",
        f"Candidate {release['vers']} needs Rust {required}; observed {local}",
        providers=((compiler, local),),
        bindings=bindings,
    )


def _release_review(
    versions: dict[str, _Row], current: str, comparison_state: str | None
) -> tuple[str, ...]:
    # A 0.0.x line is exact. "Current" on it says nothing about other releases.
    if comparison_state != "untracked" and not (
        comparison_state == "current" and current.startswith("0.0.")
    ):
        return ()
    base, stable, _ = semver_sort_key(current)
    try:
        active = active_crate_versions(versions)
    except ValueError:
        return ()
    latest, release = base, None
    for version in active:
        number, final, _ = semver_sort_key(version)
        if final and (number > latest if stable else number == base):
            latest, release = number, version
    if release is None or release.partition("+")[0] in ambiguous_crate_bases(active):
        return ()
    if not stable:
        return (f"Release review: {release} is the stable release for this preview.",)
    if crate_series(current.partition("+")[0]) != crate_series(release.partition("+")[0]):
        return (f"Release review: {release} is on a new Cargo line; consider a separate package.",)
    return (f"Release review: {release} is a newer stable release; check packaging policy.",)


def _cargo(
    s: Subject, project: str, fetch: Fetch, comparison_state: str | None
) -> list[Finding]:
    yanked = "yanked" not in s.disabled
    candidate = s.candidate if parse_semver(s.candidate) else None
    msrv = candidate if "toolchain" not in s.disabled else None
    results: list[Finding] = []
    if yanked or msrv:
        url = _index_url(project)
        try:
            versions = cargo_index(fetch(url), project)
        except _BAD_RESPONSE:
            results.extend(
                _failed("Cargo index unavailable or invalid", yanked=yanked, toolchain=msrv)
            )
        else:
            if yanked:
                results.append(
                    _withdrawal(
                        versions.get(s.version, {}).get("yanked"), f"{project} {s.version}",
                        _release_review(versions, s.version, comparison_state),
                    )
                )
            if msrv:
                results.append(_msrv(s, _candidate(versions, msrv)))
    if candidate and "license" not in s.disabled:
        try:
            results.append(_crate_license(fetch, project, s.version, candidate))
        except _BAD_RESPONSE:
            results.append(Finding("license", "error", "Crate metadata unavailable or invalid"))
    return results


def _crate_license(fetch: Fetch, project: str, version: str, candidate: str) -> Finding:
    # Cargo's index does not carry SPDX declarations. Query once per project, not per line.
    data = _row(json.loads(fetch(_crate_url(project), ttl=7 * 86400)))
    records = crate_versions(_rows(data.get("versions")), project, api=True)
    target = _candidate(records, candidate)
    if target.get("yanked") is not False:
        return Finding("license", "unknown", "Candidate release is withdrawn or unverified")

    def declaration(row: _Row) -> str | None:
        raw = row.get("license")
        return raw.replace("/", " OR ") if isinstance(raw, str) else None

    return _license(declaration(records.get(version, {})), declaration(target))


def check(
    subject: Subject, fetch: Fetch, *, comparison_state: str | None = None
) -> tuple[Finding, ...]:
    """Assess current files without requiring a candidate or a comparison track."""
    if not (project := _project(subject)):
        return ()
    if subject.ecosystem == "PyPI":
        return tuple(_pypi_checks(subject, project, fetch))
    return tuple(_cargo(subject, project, fetch, comparison_state))
