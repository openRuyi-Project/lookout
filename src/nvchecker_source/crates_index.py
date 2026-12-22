# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Share the Cargo index, not the chosen maintenance line."""

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from lookout.domains.upstream_version._plugin_api import (
    AsyncCacheLike,
    get_session,
    raise_version_error,
)
from lookout.domains.upstream_version.models import (
    active_crate_releases,
    ambiguous_crate_bases,
    crate_series_heads,
    resolve_plugin_request_url,
)


async def _fetch_versions(url: str) -> tuple[str, tuple[str, ...]]:
    response = await get_session().get(url)
    try:
        project, versions = active_crate_releases(response.body)
        parsed = urlsplit(url)
        if parsed.hostname == "index.crates.io" and not parsed.path.endswith("/" + project.lower()):
            raise ValueError("Cargo index path mismatch")
        return project, versions
    except (ValueError, RecursionError) as err:
        raise_version_error("invalid Cargo index record", cause=err)


async def get_version(
    name: str,
    conf: Mapping[str, Any],
    *,
    cache: AsyncCacheLike,
    **kwargs: Any,
) -> list[str]:
    """Fetch and filter non-yanked versions for one crate, copying the cached sequence."""
    del name, kwargs
    try:
        url = resolve_plugin_request_url(conf)
    except ValueError as err:
        raise_version_error("invalid Cargo index source", cause=err)
    # Return a fresh list per caller so nvchecker's in-place list filtering never mutates cache.
    project, cached = await cache.get(url, _fetch_versions)
    if conf.get("cratesio", project) != project:
        raise_version_error("Cargo project mismatch")
    if line := conf.get("series"):
        if head := crate_series_heads(cached).get(line):
            return [head]
        raise_version_error("missing or ambiguous Cargo series head")
    # An arbitrary selector has no declared maintenance line.
    if ambiguous_crate_bases(cached):
        raise_version_error("ambiguous Cargo release")
    return list(cached)
