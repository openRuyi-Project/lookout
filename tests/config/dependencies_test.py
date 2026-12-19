# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Unit tests for dependencies.toml parsing, overlay merging, and catalog digest changes."""

import shutil
from pathlib import Path
from types import MappingProxyType

import pytest

from lookout.config import CatalogManager, ConfigError, DependencyConfig, load_catalog_dir
from lookout.config.dependencies import parse_dependencies


def test_parse_dependencies_validates_packages_and_pep508_keys() -> None:
    cfg = parse_dependencies(
        {
            "packages": {"python": "python", "pypi.torch": "python-torch"},
            "environments": {"pep508": {"sys_platform": "linux", "os_name": "posix"}},
        },
        "dependencies.toml",
    )
    assert cfg.packages["pypi.torch"] == "python-torch"
    assert cfg.pep508_environment == {"sys_platform": "linux", "os_name": "posix"}

    with pytest.raises(ConfigError, match="unknown configuration keys: extra"):
        parse_dependencies({"environments": {"pep508": {"extra": "dev"}}}, "dependencies.toml")

    with pytest.raises(ConfigError):
        parse_dependencies({"bogus": {}}, "dependencies.toml")


def test_dependencies_toml_hot_reload_and_overlay_update_catalog_digest(
    fixture_catalog_dir: Path, tmp_path: Path
) -> None:
    cat_dir = shutil.copytree(fixture_catalog_dir, tmp_path / "catalog")
    loaded = load_catalog_dir(cat_dir)
    assert loaded.dependencies.packages["pypi.torch"] == "python-torch"
    assert loaded.dependencies.pep508_environment["platform_system"] == "Linux"

    overlay = tmp_path / "overlay.toml"
    overlay.write_text('[dependencies.packages]\n"pypi.msgspec" = "python-msgspec"\n', "utf-8")
    manager = CatalogManager(cat_dir, overlay)
    assert manager.current.dependencies.packages["pypi.msgspec"] == "python-msgspec"
    assert manager.current.catalog_digest != loaded.catalog_digest

    # Editing dependencies.toml in base triggers reload_if_changed -> True.
    dep_file = cat_dir / "dependencies.toml"
    dep_file.write_text(
        dep_file.read_text("utf-8").replace(
            "[packages]\n", '[packages]\n"pypi.numpy" = "python-numpy"\n', 1
        ),
        encoding="utf-8",
    )
    changed, _ = manager.reload_if_changed()
    assert changed is True
    assert manager.current.dependencies.packages["pypi.numpy"] == "python-numpy"


@pytest.mark.parametrize("key", ["pypi.Torch", "PyPI.torch", "pypi.a_b", "pypi.-a", "pypi."])
def test_pypi_mapping_requires_canonical_identity(key: str) -> None:
    with pytest.raises(ConfigError, match="normalized-name"):
        parse_dependencies({"packages": {key: "python-a"}}, "dependencies.toml")


def test_dependency_fingerprint_owns_its_input_even_with_proxies() -> None:
    packages = {"pypi.my-project": "python-demo"}
    environment = {"sys_platform": "linux"}
    cfg = DependencyConfig(MappingProxyType(packages), MappingProxyType(environment))
    packages.clear()
    environment.clear()
    assert cfg.packages == {"pypi.my-project": "python-demo"}
    assert cfg.pep508_environment == {"sys_platform": "linux"}
    assert cfg.fingerprint == DependencyConfig(cfg.packages, cfg.pep508_environment).fingerprint
