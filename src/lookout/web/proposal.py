# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Read-only catalog rule summary and pre-filled Git contribution links for package detail views."""

from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlencode

from lookout.config import PackagePolicy, ResolvedCatalog
from lookout.config.catalog import render_catalog_entry
from lookout.domains.rpm_spec.models import SpecFact
from lookout.domains.upstream_version.models import (
    UpstreamVersionFact,
    extract_source_release,
)


@dataclass(frozen=True, slots=True)
class RuleProposalView:
    """Active catalog rule summary and zero-write-API Git contribution links."""

    target_file: Literal["packages.toml", "versions.toml"]
    declared_policy: bool
    comparison_track: str | None
    track_defined: bool
    watches: tuple[str, ...]
    track_label: str | None
    notes: str | None
    pending_collection: bool
    toml_snippet: str
    edit_url: str | None
    prefilled_url: str | None


def _untracked_version_snippet(name: str, spec: SpecFact | None) -> str:
    # Source0 can include local paths or credentials. Only export a verified identity.
    release = extract_source_release(spec, None) if spec else None
    if release and name != "__config__":
        if release.ecosystem == "PyPI":
            return render_catalog_entry(name, {"source": "pypi", "pypi": release.name})
        if release.ecosystem == "crates.io":
            return render_catalog_entry(name, {"source": "crates_index", "cratesio": release.name})
    return "# Confirm the provider and upstream identity before adding a track for " + name


def _is_pending_collection(
    catalog: ResolvedCatalog,
    policy: PackagePolicy,
    fact: UpstreamVersionFact | None,
) -> bool:
    if fact is None:
        return False
    track = catalog.tracks.get(policy.comparison_track or "")
    active_watches = tuple(
        (t.track_id, t.fingerprint) for t in catalog.active_watches(policy)
    )
    return (
        fact.comparison_track != policy.comparison_track
        or fact.track_label != policy.track_label
        or fact.comparison_track_fingerprint != (track.fingerprint if track else None)
        or tuple((w.track_id, w.track_fingerprint) for w in fact.watches) != active_watches
    )


def _forge_urls(
    rule_repo_url: str | None,
    *,
    target_file: str,
    stream_id: str,
    name: str,
    revision: int,
    version_state: str,
    packaged_version: str | None,
    spec_commit: str | None,
    snippet: str,
) -> tuple[str | None, str | None]:
    if rule_repo_url is None:
        return None, None
    edit_url = f"{rule_repo_url}/edit/main/catalog/openruyi/{target_file}"
    title = f"rules({stream_id}): update {name} in {target_file}"
    lines = [
        f"- Package: `{name}`",
        f"- Stream: `{stream_id}` (snapshot revision `{revision}`)",
        f"- Packaged version: `{packaged_version or 'unresolved'}`",
        f"- SPEC commit: `{spec_commit or 'none'}`",
        f"- Observed version state: `{version_state}`",
        f"- Direct web editor (Fork & PR): {edit_url}",
        "",
        f"Proposed `catalog/openruyi/{target_file}` entry:",
        "```toml",
        snippet,
        "```",
    ]
    query = urlencode([("title", title), ("body", "\n".join(lines))])
    draft = f"{rule_repo_url}/issues/new?{query}"
    # The editor and full snippet remain available if the draft won't fit a URL.
    return edit_url, draft if len(draft.encode()) <= 4096 else None


def build_rule_proposal(
    catalog: ResolvedCatalog,
    *,
    stream_id: str,
    name: str,
    revision: int,
    version_state: str,
    packaged_version: str | None,
    spec_commit: str | None,
    spec: SpecFact | None,
    version_fact: UpstreamVersionFact | None,
    rule_repo_url: str | None,
) -> RuleProposalView:
    """Build deterministic rule state and Git contribution URLs without I/O."""
    policy = catalog.policy_for(name, stream_id)
    declared = name in catalog.packages
    cmp_track = policy.comparison_track
    track_defined = cmp_track is not None and cmp_track in catalog.tracks
    target_file: Literal["packages.toml", "versions.toml"]
    # The editor targets the public base, not host overrides or inherited values.
    entry = catalog.declarations.package(name)
    if entry is None and name not in catalog.declarations.track_ids:
        target_file = "versions.toml"
        if spec and (spec.name, spec.spec_commit, spec.version) != (
            name,
            spec_commit,
            packaged_version,
        ):
            spec = None
        snippet = _untracked_version_snippet(name, spec)
    else:
        target_file = "packages.toml"
        if entry is None:
            entry = {"notes": "Explain the rule or exemption."}
        snippet = render_catalog_entry(name, entry)

    edit_url, prefilled_url = _forge_urls(
        rule_repo_url,
        target_file=target_file,
        stream_id=stream_id,
        name=name,
        revision=revision,
        version_state=version_state,
        packaged_version=packaged_version,
        spec_commit=spec_commit,
        snippet=snippet,
    )
    return RuleProposalView(
        target_file=target_file,
        declared_policy=declared,
        comparison_track=cmp_track,
        track_defined=track_defined,
        watches=policy.watch,
        track_label=policy.track_label,
        notes=policy.notes,
        pending_collection=_is_pending_collection(catalog, policy, version_fact),
        toml_snippet=snippet,
        edit_url=edit_url,
        prefilled_url=prefilled_url,
    )
