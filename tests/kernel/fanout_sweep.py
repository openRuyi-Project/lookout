# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Report durations, not a runner-dependent latency threshold."""

import sqlite3

from tests.kernel.projection_test import exercise_fanout


def test_remove_provider_with_30000_consumers(writer: sqlite3.Connection) -> None:
    assert exercise_fanout(writer, 30_000, multi_relation=True, batch_size=500) == (0, 1, 30_000)
