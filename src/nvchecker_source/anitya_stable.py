# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""The first stable version in Anitya's own project ordering, not a generic max."""

from collections.abc import Mapping
from typing import Any, cast

from lookout.domains.upstream_version._plugin_api import AsyncCacheLike, raise_version_error
from lookout.domains.upstream_version.models import resolve_plugin_request_url


async def get_version(
    name: str,
    conf: Mapping[str, Any],
    *,
    cache: AsyncCacheLike,
    **kwargs: Any,
) -> list[str]:
    """Return at most the leading entry from Anitya's project-ordered stable_versions list."""
    del name, kwargs
    try:
        url = resolve_plugin_request_url(conf)
    except ValueError as err:
        raise_version_error("invalid Anitya stable source", cause=err)
    data = await cache.get_json(url)
    raw_versions = (
        cast(dict[str, object], data).get("stable_versions") if isinstance(data, dict) else None
    )
    if not isinstance(raw_versions, list):
        raise_version_error("invalid Anitya stable history")
    items = cast(list[object], raw_versions)
    if any(not isinstance(item, str) or not item for item in items):
        raise_version_error("invalid Anitya stable history")
    return cast(list[str], items[:1])
