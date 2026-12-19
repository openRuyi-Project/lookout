# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Shared JSON boundary for stored domain evidence."""

from functools import cache
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pydantic import TypeAdapter


@cache
def json_adapter[T](model: type[T]) -> TypeAdapter[T]:
    # nvchecker plugins import domain models without reading or writing stored facts.
    from pydantic import TypeAdapter

    return TypeAdapter(model)


def decode_record[T](model: type[T], raw: str) -> T:
    """Read a whole record. Projections intentionally accept unrelated fields."""
    try:
        return json_adapter(model).validate_json(raw, strict=True, extra="forbid")
    except ValueError:
        pass
    # Validation diagnostics can contain the original payload, even in __context__.
    raise ValueError(f"invalid {model.__name__} JSON")
