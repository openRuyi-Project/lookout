# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Evidence links and detail-only projections. No collector or remote I/O."""

import json
import re
import sqlite3
from dataclasses import dataclass
from urllib.parse import quote

from lookout.config import ResolvedCatalog, StreamConfig, VersionTrack
from lookout.domains.rpm_spec.models import SpecFact
from lookout.domains.upstream_version.models import (
    VERSION_DOMAIN_ID,
    TrackProbeEvidence,
    UpstreamVersionFact,
    decode_track_probe_evidence,
    is_commit_hash,
    observed_track_commit,
)
from lookout.kernel import StorageError


@dataclass(frozen=True, slots=True)
class Dependent:
    """One witness to a static reverse edge, not a version or installability verdict."""

    name: str
    target_id: str
    relation: str
    capability_name: str


def static_dependents(conn: sqlite3.Connection, pkg_id: int) -> tuple[Dependent, ...]:
    # Follow both covering indexes (including the provider rowid tie-break)
    # so a preview of 20 consumers never sorts a toolchain's entire fan-out.
    seen: dict[str, Dependent] = {}
    for row in conn.execute(
        """
        SELECT p.name, req.target_id, req.relation, req.capability_name
        FROM package_capabilities prov CROSS JOIN package_capabilities req
        USING (stream_id, capability_name, target_id)
        CROSS JOIN packages p ON p.pkg_id=req.pkg_id
        WHERE prov.pkg_id=? AND prov.relation='provides'
          AND req.relation IN ('requires_build', 'requires_run') AND req.pkg_id!=prov.pkg_id
        ORDER BY prov.stream_id, prov.capability_name, prov.target_id, prov.rowid,
                 req.pkg_id, req.relation
        """,
        (pkg_id,),
    ):
        if row[0] not in seen:
            seen[row[0]] = Dependent(*row)
            if len(seen) == 20:
                break
    return tuple(seen[k] for k in sorted(seen))


def source_permalink(
    stream: StreamConfig, spec: SpecFact | None, name: str, commit: str | None
) -> str | None:
    if not spec or spec.name != name or spec.spec_commit != commit or not is_commit_hash(commit):
        return None
    root = stream.git_repo_url.removesuffix("/").removesuffix(".git")
    if not re.fullmatch(r"https://github\.com/[A-Za-z0-9-]+/(?!\.\.?$)[A-Za-z0-9_.-]+", root):
        return None
    path = spec.spec_path
    if (
        not path.startswith(f"SPECS/{name}/")
        or not path.isprintable()
        or "\\" in path
        or any(p in {"", ".", ".."} for p in path.split("/"))
    ):
        return None
    return f"{root}/blob/{commit}/{quote(path)}"


def _same_comparison(
    fact: UpstreamVersionFact, track: VersionTrack, probe: TrackProbeEvidence
) -> bool:
    if (fact.comparison_track_fingerprint, fact.comparison_source) != (
        track.fingerprint, track.source
    ):
        return False
    if fact.revision:
        tip = observed_track_commit(track, probe)
        return tip is not None and tip == fact.revision.latest_commit
    return fact.latest_version == probe.version


def probe_times(
    conn: sqlite3.Connection, catalog: ResolvedCatalog, fact: UpstreamVersionFact | None
) -> dict[str, int]:
    """A shared track may have moved since the package's last local comparison."""
    if not fact:
        return {}
    watches = {w.track_id: w for w in fact.watches}
    ids = list(watches)
    if fact.comparison_track:
        ids.append(fact.comparison_track)
    result: dict[str, int] = {}
    for tid, fp, checked, raw in conn.execute(
        """
        SELECT subject_key, input_fingerprint, checked_at, evidence_json FROM upstream_evidence
        WHERE domain=? AND subject_key IN (SELECT value FROM json_each(?))
          AND checked_at IS NOT NULL AND evidence_json IS NOT NULL
        """,
        (VERSION_DOMAIN_ID, json.dumps(ids)),
    ):
        track = catalog.tracks.get(tid)
        if not track or track.fingerprint != fp:
            continue
        try:
            probe = decode_track_probe_evidence(raw, expected_track_id=tid)
        except ValueError as exc:
            raise StorageError(f"invalid evidence for track {tid!r}") from exc
        if not probe.matches(track):
            continue
        if tid == fact.comparison_track:
            if not _same_comparison(fact, track, probe):
                continue
        else:
            w = watches[tid]
            if (w.track_fingerprint, w.source, w.version, w.revision) != (
                fp, probe.source, probe.version, probe.revision
            ):
                continue
        result[tid] = checked
    return result
