# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Optional in-process OpenAPI campaign. Invoke this file explicitly with the contracts group."""

from typing import Any

import pytest
from fastapi import FastAPI
from hypothesis import strategies as st

from lookout.config import ResolvedCatalog
from lookout.kernel import PROJECTION_DOMAIN_COLUMNS, PROJECTION_FACET_COLUMNS
from lookout.kernel.query import MAX_FACET_VALUE_LEN

schemathesis = pytest.importorskip("schemathesis", exc_type=ModuleNotFoundError)


@pytest.fixture(scope="module")
def api_schema(published_app: FastAPI, fixture_catalog: ResolvedCatalog) -> Any:
    # Build selectors name targets in this particular inventory, not arbitrary identifiers.
    facets = PROJECTION_DOMAIN_COLUMNS.keys() | PROJECTION_FACET_COLUMNS.keys()
    facets.update(f"build:{target}" for target in fixture_catalog.streams["creek"].targets)
    values = st.text(
        st.characters(min_codepoint=32, exclude_characters="\x7f", codec="utf-8"),
        min_size=1, max_size=MAX_FACET_VALUE_LEN,
    ).filter(lambda s: bool(s.strip()))
    schemathesis.openapi.format(
        "lookout-facet",
        st.one_of(
            st.from_regex(r"check[:=](ok|stale|error)", fullmatch=True),
            st.builds("{}={}".format, st.sampled_from(sorted(facets)), values),
        ),
    )
    return schemathesis.openapi.from_asgi("/openapi.json", published_app)


schema = schemathesis.pytest.from_fixture("api_schema")


@schema.parametrize()
def test_http_contract(case: Any) -> None:
    case.call_and_validate()
