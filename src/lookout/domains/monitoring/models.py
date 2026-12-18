# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0


"""Verified current identity and evidence shared by independent release checks."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol


class FetchError(Exception):
    """Redacted upstream failure; never treat a failed request as negative evidence."""


class Fetch(Protocol):
    def __call__(
        self, url: str, *, body: dict[str, Any] | None = None, ttl: int = 21600
    ) -> bytes: ...


@dataclass(frozen=True, slots=True)
class Subject:
    name: str
    version: str
    ecosystem: str | None = None
    project: str | None = None
    candidate: str | None = None
    source_url: str | None = None
    monitors: Mapping[str, Mapping[str, Any]] = field(default_factory=dict[str, Mapping[str, Any]])
    disabled: frozenset[str] = frozenset()
    versions: Mapping[str, str] = field(default_factory=dict[str, str])
    mappings: Mapping[str, str] = field(default_factory=dict[str, str])
    cves: tuple[str, ...] = ()
    go_module: str | None = None
    rpm_version: str | None = None
    sources: tuple[str, ...] = ()
    source_commit: str | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    domain: str
    state: str
    summary: str
    details: tuple[str, ...] = ()
    advisory_ids: tuple[str, ...] = ()


SCOPES = {
    "security": ("security",),
    "eol": ("eol",),
    "registry": ("yanked", "toolchain"),
    "license": ("license",),
    "ecosystems": ("ecosystem_requires", "yanked"),
    "github": ("github",),
}

# Worklist signals are not the complement of success (unknown and outage are distinct).
REVIEW_STATES = {
    "security": "advisory",
    "yanked": "yanked",
    "eol": "eol",
    "license": "changed",
    "toolchain": "blocked",
    "ecosystem_requires": "blocked",
    "github": "active",
}
