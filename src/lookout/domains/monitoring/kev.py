# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Global CISA feed, independent of the subset matched to a stream's packages."""

import json
import sqlite3
from dataclasses import dataclass
from datetime import date
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from .models import resource_key

KEV_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/main/"
    "known_exploited_vulnerabilities.json"
)
KEV_KEY = resource_key(urlsplit(KEV_URL).netloc, KEV_URL)
CveId = Annotated[str, Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$")]
type FeedState = Literal["missing", "failed", "stale", "current", "invalid"]


@dataclass(frozen=True, slots=True)
class KevEntry:
    cve_id: Annotated[CveId, Field(validation_alias="cveID")]
    date_added: Annotated[str, Field(validation_alias="dateAdded")]
    vendor: Annotated[str, Field(validation_alias="vendorProject", min_length=1)]
    product: Annotated[str, Field(min_length=1)]

    def __post_init__(self) -> None:
        if date.fromisoformat(self.date_added).isoformat() != self.date_added:
            raise ValueError("Expected an ISO calendar date")


@dataclass(frozen=True, slots=True)
class KevFeed:
    state: FeedState
    version: str | None = None
    checked_at: int | None = None
    last_attempt_at: int | None = None
    stale_at: int | None = None
    entries: tuple[KevEntry, ...] = ()

    @property
    def ids(self) -> frozenset[str]:
        return frozenset(event.cve_id for event in self.entries)


class _Catalog(BaseModel):
    version: str = Field(validation_alias="catalogVersion", min_length=1)
    count: int = Field(gt=0)
    vulnerabilities: list[KevEntry]


def parse_catalog(raw: str | bytes) -> _Catalog:
    """Validate before replacing the last good body or using an older HTTP cache."""
    catalog = _Catalog.model_validate_json(raw, strict=True)
    rows = catalog.vulnerabilities
    if len(rows) != catalog.count or len({row.cve_id for row in rows}) != catalog.count:
        raise ValueError("Incomplete or duplicate KEV records")
    return catalog


def cached_catalog(payload: str) -> _Catalog | None:
    # Older installations may have cached HTTP 200 without validating the feed.
    try:
        return parse_catalog(json.loads(payload))
    except (ValueError, TypeError, RecursionError):
        return None


def read_kev(conn: sqlite3.Connection, now: int) -> KevFeed:
    """Read the caller's snapshot. A failed retry can retain historical events."""
    row = conn.execute(
        """SELECT check_state, checked_at, last_attempt_at, stale_at, evidence_json
           FROM upstream_evidence
           WHERE domain='monitor_http' AND subject_key=? AND input_fingerprint=?""",
        (KEV_KEY, KEV_KEY),
    ).fetchone()
    if not row:
        return KevFeed("missing")
    check, checked, attempted, until, raw = row
    if raw is None:
        return KevFeed("failed", last_attempt_at=attempted)
    catalog = cached_catalog(raw)
    if catalog is None:
        return KevFeed("invalid", None, checked, attempted, until)
    state: FeedState = "current" if until and until > now else "stale"
    if check != "ok":
        state = "failed"
    rows = sorted(catalog.vulnerabilities, key=lambda entry: entry.cve_id)
    rows.sort(key=lambda entry: entry.date_added, reverse=True)
    return KevFeed(state, catalog.version, checked, attempted, until, tuple(rows))
