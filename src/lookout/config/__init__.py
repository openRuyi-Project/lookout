# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Immutable configuration models, TOML catalog loader, and host overlay merger.

Validation, fingerprint consistency, and read-only MappingProxyType views are
established by load_catalog_dir(), load_catalog_with_overlay(),
merge_catalog_with_overlay(), and the parse_*() entrypoints. Direct dataclass
construction is a low-level assembly path where the caller owns input invariants.
"""

from lookout.config._common import ConfigError, ScalarValue, canonical_digest
from lookout.config.catalog import ResolvedCatalog, load_catalog_dir
from lookout.config.overlay import (
    RuntimeSettings,
    SecretToken,
    load_catalog_with_overlay,
    merge_catalog_with_overlay,
)
from lookout.config.packages import PackagePolicy
from lookout.config.streams import BuildTarget, StreamConfig, VersionPolicy
from lookout.config.versions import VersionTrack

__all__ = [
    "BuildTarget",
    "ConfigError",
    "PackagePolicy",
    "ResolvedCatalog",
    "RuntimeSettings",
    "ScalarValue",
    "SecretToken",
    "StreamConfig",
    "VersionPolicy",
    "VersionTrack",
    "canonical_digest",
    "load_catalog_dir",
    "load_catalog_with_overlay",
    "merge_catalog_with_overlay",
]
