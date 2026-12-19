# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Optional in-process OpenAPI campaign. Invoke this file explicitly with the contracts group."""

from typing import Any

import pytest
from fastapi import FastAPI

schemathesis = pytest.importorskip("schemathesis", exc_type=ModuleNotFoundError)


@pytest.fixture(scope="module")
def api_schema(published_app: FastAPI) -> Any:
    return schemathesis.openapi.from_asgi("/openapi.json", published_app)


schema = schemathesis.pytest.from_fixture("api_schema")


@schema.parametrize()
def test_http_contract(case: Any) -> None:
    case.call_and_validate()
