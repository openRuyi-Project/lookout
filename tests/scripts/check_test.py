# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""The complexity limit applies to functions, never class averages."""

import json

import pytest

from scripts.check import check_complexity


def test_complexity_distinguishes_functions_from_aggregate_scores() -> None:
    blocks = [
        {"type": "class", "complexity": 21},
        {"type": "method", "complexity": 15},
    ]
    check_complexity(json.dumps({"a.py": blocks}).encode())
    blocks.append({"type": "function", "name": "f.g", "lineno": 2, "complexity": 16})
    with pytest.raises(SystemExit, match="a.py:2: f.g CC 16 > 15"):
        check_complexity(json.dumps({"a.py": blocks}).encode())


@pytest.mark.parametrize("report", [b"{}", b'{"a.py": {"error": "invalid syntax"}}'])
def test_incomplete_analysis_cannot_pass(report: bytes) -> None:
    with pytest.raises(SystemExit):
        check_complexity(report)
