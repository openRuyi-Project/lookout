# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Non-yanked versions from the Cargo sparse index; selection stays in nvchecker."""

import json
from collections.abc import Mapping
from typing import Any, cast

from lookout.domains.upstream_version._plugin_api import (
    AsyncCacheLike,
    get_session,
    raise_version_error,
)
from lookout.domains.upstream_version.models import resolve_plugin_request_url


async def _fetch_versions(url: str) -> tuple[str, ...]:
    response = await get_session().get(url)
    versions: list[str] = []
    for raw_line in response.body.splitlines():
        try:
            parsed = json.loads(raw_line)
            if not isinstance(parsed, dict):
                raise ValueError("Cargo sparse index line must be a JSON object")
            record = cast(dict[str, object], parsed)
            version = record["vers"]
            yanked = record["yanked"]
            if not isinstance(version, str) or not version or type(yanked) is not bool:
                raise ValueError("Cargo sparse index record requires str vers and bool yanked")
        except (ValueError, KeyError, TypeError) as err:
            raise_version_error("invalid Cargo index record", cause=err)
        if not yanked:
            versions.append(version)
    return tuple(versions)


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
