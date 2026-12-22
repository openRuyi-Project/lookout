# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Non-yanked versions from the Cargo sparse index; selection stays in nvchecker."""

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
    resolve_plugin_request_url,
)


async def _fetch_versions(url: str) -> tuple[str, ...]:
    response = await get_session().get(url)
    parsed = urlsplit(url)
    project = parsed.path.rsplit("/", 1)[-1] if parsed.hostname == "index.crates.io" else None
    try:
        return active_crate_releases(response.body, project)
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
    cached = await cache.get(url, _fetch_versions)
    return list(cached)
