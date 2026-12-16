# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Go proxy @latest releases, excluding pseudo-versions and prereleases."""

import re
from collections.abc import Mapping
from typing import Any, Final, cast

from lookout.domains.upstream_version._plugin_api import AsyncCacheLike, raise_version_error

_GO_RELEASE_RE: Final[re.Pattern[str]] = re.compile(r"^v[0-9]+(?:\.[0-9]+){2}(?:\+incompatible)?$")


async def get_version(
    name: str,
    conf: Mapping[str, Any],
    *,
    cache: AsyncCacheLike,
    **kwargs: Any,
) -> list[str]:
    """Read the @latest Go proxy endpoint and accept only formal SemVer tag releases."""
    del name, kwargs
    url = conf.get("url")
    if not isinstance(url, str) or not url:
        raise_version_error("invalid Go proxy source")
    data = await cache.get_json(url)
    version = cast(dict[str, object], data).get("Version") if isinstance(data, dict) else None
    if not isinstance(version, str):
        raise_version_error("invalid Go proxy version response")
    return [version] if _GO_RELEASE_RE.fullmatch(version) else []
