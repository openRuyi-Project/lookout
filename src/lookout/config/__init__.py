# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Immutable configuration models, TOML catalog loader, and hot-reload manager.

Validation, fingerprint consistency, and read-only MappingProxyType views are
established by CatalogManager, load_catalog_dir(), and the parse_*()
entrypoints. Direct dataclass construction is a low-level assembly path where
the caller owns input invariants.
"""

from lookout.config._common import ConfigError, ConfigValue, ScalarValue, canonical_digest
from lookout.config.catalog import ResolvedCatalog, load_catalog_dir
from lookout.config.dependencies import EMPTY_DEPENDENCIES, DependencyConfig
from lookout.config.manager import CatalogManager, atomic_write_bytes
from lookout.config.packages import PackagePolicy, PackageRules
from lookout.config.runtime import RuntimeSettings, SecretToken
from lookout.config.streams import BuildTarget, StreamConfig
from lookout.config.versions import VersionTrack

__all__ = [
    "BuildTarget",
    "CatalogManager",
    "ConfigError",
    "ConfigValue",
    "DependencyConfig",
    "EMPTY_DEPENDENCIES",
    "PackagePolicy",
    "PackageRules",
    "ResolvedCatalog",
    "RuntimeSettings",
    "ScalarValue",
    "SecretToken",
    "StreamConfig",
    "VersionTrack",
    "atomic_write_bytes",
    "canonical_digest",
    "load_catalog_dir",
]
