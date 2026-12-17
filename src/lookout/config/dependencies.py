# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Upstream dependency mapping and target-environment rules (dependencies.toml)."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from lookout.config._common import (
    ConfigError,
    entity_fingerprint,
    reject_unknown_keys,
    require_table,
    require_trimmed_str,
    validate_package_name,
)

_TOP_KEYS: Final[frozenset[str]] = frozenset({"packages", "environments"})
_ENV_KEYS: Final[frozenset[str]] = frozenset({"pep508"})
_PEP508_ENV_VARS: Final[frozenset[str]] = frozenset(
    {
        "os_name",
        "sys_platform",
        "platform_machine",
        "platform_python_implementation",
        "platform_release",
        "platform_system",
        "platform_version",
        "python_version",
        "python_full_version",
        "implementation_name",
        "implementation_version",
    }
)


@dataclass(frozen=True, slots=True)
class DependencyConfig:
    """Validated distro package mappings and default PEP 508 environment attributes."""

    packages: Mapping[str, str] = field(default_factory=dict[str, str])
    pep508_environment: Mapping[str, str] = field(default_factory=dict[str, str])
    fingerprint: str = field(init=False)

    def __post_init__(self) -> None:
        # A mapping proxy may still have a mutable owner outside the snapshot.
        pkgs = MappingProxyType(dict(self.packages))
        env = MappingProxyType(dict(self.pep508_environment))
        object.__setattr__(self, "packages", pkgs)
        object.__setattr__(self, "pep508_environment", env)
        fp = entity_fingerprint(
            {
                "environments": {"pep508": env},
                "packages": pkgs,
            }
        )
        object.__setattr__(self, "fingerprint", fp)


EMPTY_DEPENDENCIES: Final[DependencyConfig] = DependencyConfig()


def _validate_dep_key(raw: str, context: str) -> str:
    from packaging.utils import is_normalized_name

    key = require_trimmed_str(raw, context)
    if len(key) > 128 or any(ch.isspace() for ch in key):
        raise ConfigError(f"{context}: dependency key must be <= 128 non-whitespace characters")
    namespace, _, name = key.partition(".")
    if namespace.lower() == "pypi" and (namespace != "pypi" or not is_normalized_name(name)):
        raise ConfigError(f"{context}: expected pypi.<normalized-name>, e.g. pypi.my-project")
    return key


def parse_dependencies(raw: Mapping[str, Any], source: Path | str) -> DependencyConfig:
    """Parse and validate dependencies.toml (or [dependencies] overlay)."""
    ctx = str(source)
    reject_unknown_keys(raw, _TOP_KEYS, ctx)

    packages: dict[str, str] = {}
    if "packages" in raw:
        raw_pkgs = require_table(raw["packages"], f"{ctx}: packages")
        for dep_key, pkg_val in raw_pkgs.items():
            clean_key = _validate_dep_key(dep_key, f"{ctx}: packages.{dep_key}")
            packages[clean_key] = validate_package_name(
                pkg_val, f"{ctx}: packages.{clean_key}"
            )

    pep508: dict[str, str] = {}
    if "environments" in raw:
        raw_envs = require_table(raw["environments"], f"{ctx}: environments")
        reject_unknown_keys(raw_envs, _ENV_KEYS, f"{ctx}: environments")
        if "pep508" in raw_envs:
            raw_pep = require_table(raw_envs["pep508"], f"{ctx}: environments.pep508")
            reject_unknown_keys(raw_pep, _PEP508_ENV_VARS, f"{ctx}: environments.pep508")
            for env_key, env_val in raw_pep.items():
                pep508[env_key] = require_trimmed_str(
                    env_val, f"{ctx}: environments.pep508.{env_key}"
                )

    if not packages and not pep508:
        return EMPTY_DEPENDENCIES
    return DependencyConfig(packages=packages, pep508_environment=pep508)
