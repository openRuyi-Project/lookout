# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Share product calendars, not lifecycle decisions, across packages and streams."""

import re
from collections import defaultdict
from datetime import date
from functools import lru_cache
from urllib.parse import unquote

from packaging.utils import canonicalize_name
from pydantic import BaseModel

from .models import Fetch, FetchError, Finding, Subject

_ROOT = "https://endoflife.date/api/v1"
_PURL = {"PyPI": "pypi", "crates.io": "cargo", "Go": "golang", "npm": "npm"}


class _Name(BaseModel):
    name: str


class _Mapping(BaseModel):
    identifier: str
    product: _Name


class _Index(BaseModel):
    total: int | None = None
    result: list[_Mapping]


class _Cycle(_Name):
    latest: _Name | None = None
    isEol: bool | None = None
    eolFrom: date | None = None


class _Calendar(_Name):
    releases: list[_Cycle]


class _Product(BaseModel):
    result: _Calendar


@lru_cache(maxsize=1)
def _products(raw: bytes) -> dict[str, set[str]]:
    index = _Index.model_validate_json(raw, strict=True)
    if index.total is not None and index.total != len(index.result):
        raise ValueError("Incomplete identifier list")
    names: dict[str, set[str]] = defaultdict(set)
    for item in index.result:
        names[unquote(item.identifier)].add(item.product.name)
    return dict(names)


def _cycle(version: str, width: int) -> str | None:
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)*)(?:[a-z][0-9]*)?", version)
    parts = match[1].split(".") if match else []
    return ".".join(parts[:width]) if len(parts) >= width else None


def _matches(row: _Cycle, version: str) -> bool:
    latest = row.latest.name if row.latest else ""
    if version in (row.name, latest):
        return True
    # Prefix matches are evidence only if the provider groups its own latest that way.
    width = row.name.count(".") + 1
    return width <= 3 and _cycle(latest, width) == row.name == _cycle(version, width)


def _evaluate(product: str, version: str, width: int | None, fetch: Fetch, today: date) -> Finding:
    if not re.fullmatch(r"[a-z0-9-]{1,128}", product):
        raise ValueError("Invalid product")
    raw = fetch(f"{_ROOT}/products/{product}/")
    calendar = _Product.model_validate_json(raw, strict=True).result
    if calendar.name != product:
        raise ValueError("Mismatched product")
    if width is not None:
        cycle = _cycle(version, width)
        matches = [r for r in calendar.releases if r.name == cycle]
    else:
        matches = [r for r in calendar.releases if _matches(r, version)]
    if len(matches) != 1:
        return Finding("eol", "unknown", f"No unique upstream cycle for {product} {version}")
    row = matches[0]
    ended = today >= row.eolFrom if row.eolFrom else row.isEol
    if ended is None:
        return Finding("eol", "unknown", f"No end-of-life date or status for {product} {row.name}")
    when = f" · EOL from {row.eolFrom}" if row.eolFrom else ""
    return Finding(
        "eol",
        "eol" if ended else "not_eol",
        f"Upstream {product} {row.name}{when}",
        (f"https://endoflife.date/{product}",),
    )


def check(subject: Subject, fetch: Fetch, today: date) -> Finding | None:
    if "eol" in subject.disabled:
        return None
    try:
        rule = subject.monitors.get("eol")
        if rule is not None:
            product, width = rule.get("product"), rule.get("cycle_parts")
            if (
                set(rule) != {"product", "cycle_parts"}
                or not isinstance(product, str)
                or type(width) is not int
                or not 1 <= width <= 3
            ):
                return Finding("eol", "unknown", "Expected product and cycle_parts (1–3)")
            return _evaluate(product, subject.rpm_version or subject.version, width, fetch, today)

        kind = _PURL.get(subject.ecosystem or "")
        if not kind or not subject.project:
            return None
        name = canonicalize_name(subject.project) if kind == "pypi" else subject.project
        purl = f"pkg:{kind}/{name}"
        products = _products(fetch(f"{_ROOT}/identifiers/purl")).get(purl)
        if not products:
            return None
        if len(products) != 1:
            return Finding("eol", "unknown", f"Ambiguous lifecycle product for {purl}")
        return _evaluate(next(iter(products)), subject.version, None, fetch, today)
    except ValueError, FetchError:
        return Finding("eol", "error", "Lifecycle data unavailable or invalid")
