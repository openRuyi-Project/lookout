# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Shared repository-path fixtures anchored at the top-level tests directory."""

from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def repo_root() -> Path:
    """Return the lookout-ng repository root regardless of test subdirectory depth."""
    return _REPO_ROOT


@pytest.fixture
def repo_catalog_dir() -> Path:
    """Return the shipped openRuyi base catalog directory."""
    return _REPO_ROOT / "catalog" / "openruyi"
