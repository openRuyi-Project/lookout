# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Bounded HTTPS client for PyPI exact-release JSON metadata."""

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.client import HTTPException
from typing import TYPE_CHECKING, Final, Protocol, cast
from urllib.parse import quote

from lookout.domains.upstream_requirements.models import (
    UpstreamReleaseRequirements,
    parse_pypi_release_metadata,
)

if TYPE_CHECKING:
    from packaging.version import Version

PYPI_JSON_BASE_URL: Final[str] = "https://pypi.org/pypi"
MAX_PYPI_RESPONSE_BYTES: Final[int] = 2 * 1024 * 1024
DEFAULT_TIMEOUT_SEC: Final[float] = 15.0


class PyPiTransportError(RuntimeError):
    """Raised when PyPI metadata cannot be retrieved over HTTPS."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class PyPiTransport(Protocol):
    """Injectable transport boundary for PyPI JSON API fetches."""

    def get_json_bytes(self, url: str) -> bytes: ...


@dataclass(frozen=True, slots=True)
class ReleaseFetchOutcome:
    """Single exact-release fetch result carrying either parsed metadata or a diagnostic."""

    release: UpstreamReleaseRequirements | None = None
    error: str | None = None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # Canonical exact-release endpoints require no redirect, even to another HTTPS host.
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


class UrllibPyPiClient:
    """Stdlib HTTPS client with strict response-size and scheme bounds."""

    def __init__(self, *, timeout_sec: float = DEFAULT_TIMEOUT_SEC) -> None:
        self._timeout_sec = timeout_sec
        self._opener = urllib.request.build_opener(_NoRedirect)

    def get_json_bytes(self, url: str) -> bytes:
        if not url.startswith(f"{PYPI_JSON_BASE_URL}/"):
            raise PyPiTransportError("Expected an HTTPS PyPI release URL")
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": "openRuyi-Lookout/0.1 (+https://lookout.openruyi.cn)",
            },
        )
        try:
            with self._opener.open(req, timeout=self._timeout_sec) as resp:
                data = resp.read(MAX_PYPI_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as err:
            err.close()
            raise PyPiTransportError(f"PyPI HTTP {err.code}", status_code=err.code) from None
        except (OSError, HTTPException, ValueError):
            raise PyPiTransportError("PyPI request failed") from None
        if len(data) > MAX_PYPI_RESPONSE_BYTES:
            raise PyPiTransportError("PyPI response exceeded maximum allowed size")
        return data


def pypi_release_url(canonical_name: str, version: str) -> str:
    """Return the exact-version PyPI JSON API URL."""
    return (
        f"{PYPI_JSON_BASE_URL}/{quote(canonical_name, safe='')}/{quote(version, safe='')}/json"
    )


def fetch_pypi_release_requirements(
    client: PyPiTransport,
    canonical_name: str,
    version: str,
) -> ReleaseFetchOutcome:
    """Fetch and parse one exact PyPI release without throwing transport errors."""
    from packaging.utils import is_normalized_name
    from packaging.version import InvalidVersion, Version

    if not is_normalized_name(canonical_name):
        return ReleaseFetchOutcome(error="Invalid PyPI project name")
    try:
        expected = Version(version)
    except InvalidVersion:
        return ReleaseFetchOutcome(error="Invalid PyPI release version")

    url = pypi_release_url(canonical_name, version)
    try:
        raw = client.get_json_bytes(url)
        payload = json.loads(raw.decode("utf-8"))
    except PyPiTransportError as err:
        return ReleaseFetchOutcome(error=str(err))
    except (ValueError, RecursionError):
        return ReleaseFetchOutcome(error="PyPI returned malformed JSON")

    info = cast(dict[str, object], payload).get("info") if isinstance(payload, dict) else None
    if not isinstance(info, dict):
        return ReleaseFetchOutcome(error="PyPI JSON payload missing info object")
    metadata = cast(dict[str, object], info)
    # The cache is shared across streams. Never label a response with the request alone.
    if not _matches_release(metadata, canonical_name, expected):
        return ReleaseFetchOutcome(error="PyPI release identity missing or mismatched")
    release = parse_pypi_release_metadata(canonical_name, version, metadata, source_url=url)
    return ReleaseFetchOutcome(release=release)


def _matches_release(info: dict[str, object], name: str, version: Version) -> bool:
    from packaging.utils import InvalidName, canonicalize_name
    from packaging.version import InvalidVersion, Version

    project, release = info.get("name"), info.get("version")
    if not isinstance(project, str) or not isinstance(release, str):
        return False
    try:
        return canonicalize_name(project, validate=True) == name and Version(release) == version
    except InvalidName, InvalidVersion:
        return False
