# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Shared repository-path fixtures anchored at the top-level tests directory."""

from pathlib import Path

import pytest

from lookout.config import ResolvedCatalog, load_catalog_dir

_REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def repo_root() -> Path:
    """Return the lookout-ng repository root regardless of test subdirectory depth."""
    return _REPO_ROOT


@pytest.fixture(scope="session")
def repo_catalog_dir() -> Path:
    """Return the shipped openRuyi base catalog directory."""
    return _REPO_ROOT / "catalog" / "openruyi"


@pytest.fixture(scope="session")
def shipped_catalog(repo_catalog_dir: Path) -> ResolvedCatalog:
    """Load the immutable shipped openRuyi catalog once per test session."""
    return load_catalog_dir(repo_catalog_dir)


@pytest.fixture(scope="session")
def fixture_catalog_dir() -> Path:
    """Return the compact representative test fixture catalog directory."""
    return _REPO_ROOT / "tests" / "fixtures" / "catalog"


@pytest.fixture(scope="session")
def fixture_catalog(fixture_catalog_dir: Path) -> ResolvedCatalog:
    """Load the compact representative test fixture catalog once per test session."""
    return load_catalog_dir(fixture_catalog_dir)
