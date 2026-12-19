# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0


"""Verified current identity and evidence shared by independent release checks."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeGuard

from lookout.config import canonical_digest


class BudgetReached(RuntimeError):
    """Stop a pass without turning unattempted requests into negative results."""


class FetchError(Exception):
    """Redacted upstream failure; never treat a failed request as negative evidence."""


class Fetch(Protocol):
    def __call__(
        self, url: str, *, body: dict[str, Any] | None = None, ttl: int = 21600
    ) -> bytes: ...


class FetchPool(Protocol):
    """A shared response limits only the findings it actually supports."""

    def for_signals(self, *signals: tuple[str, str]) -> Fetch: ...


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
    source_repository: str | None = None


_ADVISORY_URL = re.compile(
    r"https://(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"([A-Za-z]{2,63})(?::443)?(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?"
)


def is_advisory_url(value: object) -> TypeGuard[str]:
    """Display only; never fetch links supplied by an advisory."""
    if not isinstance(value, str) or len(value) > 2048:
        return False
    match = _ADVISORY_URL.fullmatch(value)
    return bool(match and match[1].lower() not in {"local", "localhost", "internal", "invalid"})


@dataclass(frozen=True, slots=True)
class FixEvent:
    kind: str
    introduced: str
    fixed: str
    repository: str | None = None


@dataclass(frozen=True, slots=True)
class AdvisoryEvidence:
    advisory_id: str
    url: str
    references: tuple[str, ...] = ()
    fixed_events: tuple[FixEvent, ...] = ()


@dataclass(frozen=True, slots=True)
class Finding:
    domain: str
    state: str
    summary: str
    details: tuple[str, ...] = ()
    advisory_ids: tuple[str, ...] = ()
    query: tuple[str, str, str] | None = None
    kev_ids: tuple[str, ...] | None = None
    advisories: tuple[AdvisoryEvidence, ...] | None = None
    # Local RPM versions justify the decision independently of the upstream manifest.
    providers: tuple[tuple[str, str], ...] = ()


def rule_fingerprint(domain: str, monitors: Mapping[str, Mapping[str, Any]]) -> str | None:
    """Bind a decision to its own rule, not to the entire catalog revision."""
    key = "upstream_requirements" if domain == "ecosystem_requires" else domain
    rule = monitors.get(key)
    return canonical_digest(rule) if rule is not None else None


def effective_disabled(declared: frozenset[str]) -> frozenset[str]:
    # Upstream dependency policy spans ecosystems, but Go retractions remain independent.
    if "upstream_requirements" in declared:
        return declared | {"ecosystem_requires"}
    return declared


def monitor_disabled(domain: str, disabled: frozenset[str]) -> bool:
    return domain in effective_disabled(disabled)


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
