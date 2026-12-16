# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""A public rule draft carries the base declaration, never the host's resolved policy."""

import shutil
import tomllib
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from lookout.config import CatalogManager, ResolvedCatalog, load_catalog_dir
from lookout.domains.upstream_version.models import UpstreamVersionFact, WatchedTrackFact
from lookout.web.proposal import RuleProposalView, build_rule_proposal


def _proposal(
    catalog: ResolvedCatalog,
    name: str,
    stream: str = "creek",
    fact: UpstreamVersionFact | None = None,
) -> RuleProposalView:
    return build_rule_proposal(
        catalog,
        name=name,
        stream_id=stream,
        revision=1,
        version_state="unknown",
        packaged_version=None,
        spec_commit=None,
        spec=None,
        version_fact=fact,
        rule_repo_url="https://forge.example.org/project/rules",
    )


def test_public_entry_preserves_inheritance_and_omits_host_changes(
    fixture_catalog_dir: Path, tmp_path: Path
) -> None:
    overlay = tmp_path / "lookout.toml"
    overlay.write_text(
        '[versions]\nopenssl = false\n[packages.openssl]\nnotes = "private"\n'
        'watch = ["glibc"]\nmonitors.security = {vendor = "private"}\n',
        encoding="utf-8",
    )
    catalog = CatalogManager(fixture_catalog_dir, overlay).current
    with (fixture_catalog_dir / "packages.toml").open("rb") as f:
        original = tomllib.load(f)["openssl"]
    for stream in ("creek", "2027"):
        draft = _proposal(catalog, "openssl", stream)
        assert draft.notes == "private"
        assert draft.target_file == "packages.toml"
        assert draft.prefilled_url
        body = parse_qs(urlsplit(draft.prefilled_url).query)["body"][0]
        assert "private" not in body and draft.toml_snippet in body
        assert tomllib.loads(draft.toml_snippet + "\nsibling = {}") == {
            "openssl": original,
            "sibling": {},
        }


def test_oversize_draft_keeps_editor_and_full_entry(
    fixture_catalog_dir: Path, tmp_path: Path
) -> None:
    base = shutil.copytree(fixture_catalog_dir, tmp_path / "catalog")
    notes = "规则" * 600
    with (base / "packages.toml").open("a", encoding="utf-8") as f:
        f.write(f'\n[python-msgspec]\nnotes = "{notes}"\n')
    draft = _proposal(load_catalog_dir(base), "python-msgspec")
    assert draft.edit_url and draft.prefilled_url is None
    assert tomllib.loads(draft.toml_snippet)["python-msgspec"]["notes"] == notes


def test_missing_source_is_not_a_github_track(fixture_catalog: ResolvedCatalog) -> None:
    draft = _proposal(fixture_catalog, "untracked")
    assert draft.target_file == "versions.toml"
    assert tomllib.loads(draft.toml_snippet) == {}


def test_watch_identity_includes_source_fingerprint(fixture_catalog: ResolvedCatalog) -> None:
    watch = fixture_catalog.tracks["avahi"]
    for fingerprint in (watch.fingerprint, "old"):
        fact = UpstreamVersionFact(
            name="avahi",
            fact_state="not_applicable",
            packaged_version=None,
            spec_commit=None,
            comparison_track=None,
            comparison_source=None,
            comparison_track_fingerprint=None,
            track_label=None,
            latest_version=None,
            upstream_id=None,
            watches=(WatchedTrackFact("avahi", watch.source, fingerprint, "0.8"),),
        )
        assert _proposal(fixture_catalog, "avahi", fact=fact).pending_collection == (
            fingerprint != watch.fingerprint
        )
