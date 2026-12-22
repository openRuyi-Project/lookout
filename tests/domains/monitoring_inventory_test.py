# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Which concurrent changes invalidate an in-flight monitoring decision?"""

from dataclasses import replace

import pytest

from lookout.domains.monitoring.inventory import Entry, Inventory
from lookout.domains.monitoring.models import Subject

_SUBJECT = Subject("demo", "1", "PyPI", "demo", candidate="2")
_ENTRY = Entry(_SUBJECT, "sha", 100, 200, "track", "demo", "outdated", 0, (), False)
_START = Inventory("creek", 1, "sha", {"demo": _ENTRY}, 1)


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        (replace(_ENTRY, deadline=101, candidate_deadline=201), None),
        (replace(_ENTRY, deadline=99, candidate_deadline=201), "SPEC lease shortened"),
        (replace(_ENTRY, deadline=101, candidate_deadline=199), "candidate lease shortened"),
        (replace(_ENTRY, subject=replace(_SUBJECT, candidate="3")), "candidate changed"),
        (replace(_ENTRY, subject=replace(_SUBJECT, candidate=None)), "candidate changed"),
        (replace(_ENTRY, subject=replace(_SUBJECT, project="other")), "package inputs changed"),
    ],
)
def test_only_renewals_may_cross_publication(entry: Entry, reason: str | None) -> None:
    newer = replace(_START, revision=2, entries={"demo": entry})
    assert _START.input_drift(newer) == reason


def test_publication_requires_the_same_inventory() -> None:
    assert _START.input_drift(replace(_START, head="other"))
    assert _START.input_drift(replace(_START, entries={}, total=0))
