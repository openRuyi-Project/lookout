# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Bounded HTTPS client for PyPI exact-release JSON metadata."""

import json
import re
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Final, cast
from urllib.parse import quote

from lookout.domains.upstream_requirements.models import (
    UpstreamReleaseRequirements,
    parse_pypi_release_metadata,
    public_pypi_version,
)

if TYPE_CHECKING:
    import httpx2
    from packaging.version import Version

PYPI_JSON_BASE_URL: Final[str] = "https://pypi.org/pypi"
MAX_PYPI_RESPONSE_BYTES: Final[int] = 2 * 1024 * 1024
DEFAULT_TIMEOUT_SEC: Final[float] = 15.0


@dataclass(frozen=True, slots=True)
class ReleaseFetchOutcome:
    """Single exact-release fetch result carrying either parsed metadata or a diagnostic."""

    release: UpstreamReleaseRequirements | None = None
    error: str | None = None
    etag: str | None = None


def open_pypi_client() -> httpx2.Client:
    """One sequential connection pool per nonempty batch."""
    import httpx2

    return httpx2.Client(
        timeout=DEFAULT_TIMEOUT_SEC,
        trust_env=False,
        limits=httpx2.Limits(max_connections=1, max_keepalive_connections=1),
        headers={"User-Agent": "openRuyi-Lookout/0.1 (+https://lookout.openruyi.cn)"},
    )


class _ResponseError(Exception):
    """Safe to publish without request or response contents."""


def _download(client: httpx2.Client, url: str, etag: str | None) -> tuple[bytes | None, str | None]:
    headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
    if etag:
        headers["If-None-Match"] = etag
    with client.stream("GET", url, headers=headers, follow_redirects=False) as response:
        if response.status_code == 304 and etag:
            return None, etag
        if response.status_code != 200:
            raise _ResponseError(f"PyPI HTTP {response.status_code}")
        # Bound the actual bytes consumed, including responses without Content-Length.
        if response.headers.get("content-encoding", "identity").lower() != "identity":
            raise _ResponseError("Unexpected PyPI content encoding")
        data = bytearray()
        for chunk in response.iter_raw():
            if len(data) + len(chunk) > MAX_PYPI_RESPONSE_BYTES:
                raise _ResponseError("PyPI response exceeded maximum allowed size")
            data.extend(chunk)
        tag = response.headers.get("etag", "")
        return bytes(data), tag if re.fullmatch(r'(?:W/)?"[!#-~]*"', tag) else None


def pypi_release_url(canonical_name: str, version: str) -> str:
    """Return the exact-version PyPI JSON API URL."""
    return f"{PYPI_JSON_BASE_URL}/{quote(canonical_name, safe='')}/{quote(version, safe='')}/json"


def fetch_pypi_release_requirements(
    client: httpx2.Client,
    canonical_name: str,
    version: str,
    *,
    previous: UpstreamReleaseRequirements | None = None,
    etag: str | None = None,
) -> ReleaseFetchOutcome:
    """Fetch and parse one exact PyPI release without throwing transport errors."""
    import httpx2
    from packaging.utils import is_normalized_name

    if not is_normalized_name(canonical_name):
        return ReleaseFetchOutcome(error="Invalid PyPI project name")
    expected = public_pypi_version(version)
    if expected is None:
        return ReleaseFetchOutcome(error="Not a public PyPI version")

    url = pypi_release_url(canonical_name, version)
    try:
        raw, tag = _download(client, url, etag if previous is not None else None)
        if raw is None:
            return ReleaseFetchOutcome(release=previous, etag=tag)
        payload = json.loads(raw.decode("utf-8"))
    except httpx2.HTTPError, OSError:
        return ReleaseFetchOutcome(error="PyPI request failed")
    except _ResponseError as err:
        return ReleaseFetchOutcome(error=str(err))
    except ValueError, RecursionError:
        return ReleaseFetchOutcome(error="PyPI returned malformed JSON")

    info = cast(dict[str, object], payload).get("info") if isinstance(payload, dict) else None
    if not isinstance(info, dict):
        return ReleaseFetchOutcome(error="PyPI JSON payload missing info object")
    metadata = cast(dict[str, object], info)
    # The cache is shared across streams. Never label a response with the request alone.
    if not _matches_release(metadata, canonical_name, expected):
        return ReleaseFetchOutcome(error="PyPI release identity missing or mismatched")
    release = parse_pypi_release_metadata(canonical_name, version, metadata, source_url=url)
    profile = _release_profile(metadata, cast(dict[str, object], payload).get("urls"))
    return ReleaseFetchOutcome(release=replace(release, registry_json=profile), etag=tag)


def _release_profile(info: dict[str, object], urls: object) -> str | None:
    # File withdrawal can change independently of dependency declarations.
    # Preserve the distinction between a response with no files and no file list.
    if not isinstance(urls, list):
        return None
    files: list[dict[str, object]] = []
    for item in cast(list[object], urls):
        if not isinstance(item, dict):
            return None
        row = cast(dict[str, object], item)
        files.append({"filename": row.get("filename"), "yanked": row.get("yanked")})
    fields = ("name", "version", "license", "license_expression")
    return json.dumps(
        {"info": {k: info.get(k) for k in fields}, "urls": files}, separators=(",", ":")
    )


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
