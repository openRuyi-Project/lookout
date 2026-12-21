# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Binary provider provenance and whole-snapshot integrity, without repository access."""

import gzip
import json
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import httpx2
import pytest

from lookout.cli import main
from lookout.cli.collect import collection_writer
from lookout.config import ResolvedCatalog
from lookout.domains.contract import json_adapter
from lookout.domains.requires.collector import collect_stream_requires
from lookout.domains.requires.collector._rpmmd import Primary, parse_repomd, read_primary
from lookout.domains.requires.collector.repository import check_repositories
from lookout.domains.requires.models import (
    MAX_CANDIDATE_PROVIDERS,
    ProvidedCapability,
    UnknownRequirement,
    UnmetRequirement,
)
from lookout.domains.requires.repository import (
    RepositoryIndex,
    cached_index,
    repository_indices,
    repository_states,
    repository_views,
)
from lookout.kernel import (
    CapabilitySpec,
    ObservationWrite,
    PackageSourceWrite,
    SpecInventory,
    commit_package_batch,
    open_writer,
    sync_catalog_streams,
)


def _package(arch: str) -> str:
    return f"""
    <package type="rpm">
      <name>devel-{arch}</name><arch>{arch}</arch>
      <version ver="1.0.8" rel="9"/>
      <format>
        <rpm:provides>
          <rpm:entry name="pkgconfig(bzip2)" flags="EQ" epoch="0" ver="1.0.6"/>
          <rpm:entry name="tool" flags="EQ" epoch="1" ver="2" rel="3"/>
          <rpm:entry name="ignored"/>
        </rpm:provides>
        <rpm:requires><rpm:entry name="not-a-provider"/></rpm:requires>
        <file>/usr/bin/tool</file>
      </format>
    </package>"""


_XML = f"""<metadata xmlns="http://linux.duke.edu/metadata/common"
  xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="4">
  {_package("src")}{_package("x86_64")}{_package("noarch")}{_package("riscv64")}
</metadata>""".encode()


def _snapshot(xml: bytes) -> tuple[bytes, bytes]:
    data = gzip.compress(xml)
    digest = sha256(data).hexdigest()
    index = f"""<repomd xmlns="http://linux.duke.edu/metadata/repo">
      <tags><repo>obsrepository://private/openruyi/rva20</repo></tags>
      <data type="primary">
        <location href="repodata/{digest}-primary.xml.gz"/>
        <checksum type="sha256">{digest}</checksum>
        <open-checksum type="sha256">{sha256(xml).hexdigest()}</open-checksum>
        <size>{len(data)}</size><open-size>{len(xml)}</open-size><timestamp>123</timestamp>
      </data></repomd>"""
    return index.encode(), data


def _index(primary: Primary, data: bytes, arch: str, wanted: set[str]) -> RepositoryIndex:
    return read_primary(primary, data, arch, wanted, "https://repo.example/repomd.xml", "token")


def test_binary_capability_not_package_evr_or_source_rpm() -> None:
    record, data = _snapshot(_XML)
    primary = parse_repomd(record)
    assert (primary.project, primary.repository) == ("openruyi", "rva20")
    wanted = {"pkgconfig(bzip2)", "tool", "/usr/bin/tool", "not-a-provider"}
    hits = _index(primary, data, "riscv64", wanted).providers
    assert hits["not-a-provider"] == ()
    assert {
        cap: tuple(ProvidedCapability(p.provider_name, p.version_constraint) for p in entries)
        for cap, entries in hits.items() if entries
    } == {
        cap: tuple(ProvidedCapability(f"devel-{arch}", evr) for arch in ("noarch", "riscv64"))
        for cap, evr in (
            ("pkgconfig(bzip2)", "= 1.0.6"),
            ("tool", "= 1:2-3"),
            ("/usr/bin/tool", None),
        )
    }


def test_noarch_alone_cannot_confirm_repository_architecture() -> None:
    index, data = _snapshot(_XML)
    with pytest.raises(ValueError, match="architecture"):
        _index(parse_repomd(index), data, "aarch64", {"tool"})


@pytest.mark.parametrize(
    "bad",
    [
        b"<!DOCTYPE repomd>",
        b'<?xml version="1.0" encoding="bogus"?>',
    ],
)
def test_reject_unsafe_xml_in_both_documents(bad: bytes) -> None:
    index, data = _snapshot(bad + _XML)
    with pytest.raises(ValueError):
        parse_repomd(bad + index)
    with pytest.raises(ValueError):
        _index(parse_repomd(index), data, "riscv64", {"tool"})


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (b"repodata/", b"https://example.org/"),
        (b"repodata/", b"repodata/../"),
        (b"sha256", b"sha1"),
        (b"<size>", b"<size>9999999999"),
        (b"<open-size>", b"<open-size>9999999999"),
    ],
)
def test_reject_untrusted_location_or_size_before_fetch(old: bytes, new: bytes) -> None:
    index, _ = _snapshot(_XML)
    with pytest.raises(ValueError):
        parse_repomd(index.replace(old, new))


def test_no_early_match_can_mask_corruption_or_truncation() -> None:
    index, data = _snapshot(_XML)
    primary = parse_repomd(index)
    for invalid in (
        replace(primary, digest="0" * 64),
        replace(primary, open_digest="0" * 64),
        replace(primary, open_size=len(_XML) - 1),
    ):
        with pytest.raises(ValueError):
            _index(invalid, data, "riscv64", {"tool"})
    for xml in (_XML[:-8], _XML.replace(b'packages="4"', b'packages="5"')):
        index, data = _snapshot(xml)
        with pytest.raises(ValueError):
            _index(parse_repomd(index), data, "riscv64", {"tool"})


def test_binary_proof_requires_usable_evidence_for_the_requested_version() -> None:
    gap = UnmetRequirement("requires_build", "pkgconfig(bzip2)", ">= 1.0.7")
    cap = gap.capability_name
    old = ProvidedCapability("bzip2-devel", "= 1.0.6")
    other = ProvidedCapability("compat", "= 1:1.0.5-2")
    index = RepositoryIndex("https://example.org/repodata/repomd.xml", 100, "c" * 64, {})
    assert index.match(gap).status == "not_checked"
    assert replace(index, providers={cap: ()}).match(gap).status == "not_seen"
    assert replace(index, providers={cap: (old,)}).match(gap).status == "incompatible"
    name_only = replace(index, providers={cap: (ProvidedCapability("devel"),)})
    assert name_only.match(gap).status == "name_only"
    opaque = replace(index, providers={cap: (ProvidedCapability("devel", "= 2-unknown"),)})
    assert opaque.match(replace(gap, version_constraint=None)).status == "matched"
    assert opaque.match(gap).status == "unknown"
    for insufficient in (None, "= %{upstream}"):
        unknown = ProvidedCapability("fallback", insufficient)
        assert replace(index, providers={cap: (old, unknown)}).match(gap).status == "unknown"
    result = replace(index, providers={cap: (old, other)}).match(gap)
    assert result.status == "matched" and result.providers == ("compat (= 1:1.0.5-2)",)


def test_repository_cli_rechecks_each_target_independently(
    fixture_catalog: ResolvedCatalog,
    fixture_catalog_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db = tmp_path / "test.db"
    overlay = tmp_path / "lookout.toml"
    overlay.write_text(f'[runtime]\ndb_path="{db}"\n', encoding="utf-8")
    cmd = [
        "repo-check",
        "--catalog-dir",
        str(fixture_catalog_dir),
        "--overlay",
        str(overlay),
        "--stream",
        "creek",
        "--base-url",
        "https://repo.example/creek",
    ]
    stream = fixture_catalog.streams["creek"]
    edges = tuple(
        CapabilitySpec("pkgconfig(bzip2)", "requires_build", tid) for tid in ("rva20", "rva23")
    )
    manifest, data = _snapshot(_XML)
    indices = {"rva20": manifest, "rva23": manifest.replace(b"/rva20", b"/riscv64")}
    downloads: list[str] = []

    def reply(req: httpx2.Request) -> httpx2.Response:
        with collection_writer(db, fixture_catalog, [stream], status_only=True):
            pass  # Even slow primary downloads must leave the OBS writer available.
        _, branch, target, folder, filename = req.url.path.split("/")
        assert (req.url.host, branch, folder) == ("repo.example", "creek", "repodata")
        if filename == "repomd.xml":
            body = indices[target]
        else:
            downloads.append(target)
            body = data
        return httpx2.Response(200, stream=httpx2.ByteStream(body))

    def client(timeout: float) -> httpx2.Client:
        return httpx2.Client(transport=httpx2.MockTransport(reply), timeout=timeout)

    monkeypatch.setattr("lookout.kernel.http.open_client", client)
    with closing(open_writer(db)) as writer:
        sync_catalog_streams(writer, fixture_catalog)
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("creek", "perl", capabilities=edges)],
            publication=SpecInventory(
                "creek", fixture_catalog, None, "a" * 40, frozenset({"perl"})
            ),
        )
        collect_stream_requires(writer, fixture_catalog, "creek")
        assert main(cmd) == 0
        targets = json.loads(capsys.readouterr().out)["targets"]
        assert targets["x86_64"]["state"] == "no_demand"
        assert targets["rva20"]["names_seen"] == 1
        assert sorted(downloads) == ["rva20", "rva23"]
        downloads.clear()
        assert main(cmd) == 0 and downloads == []

        # New name, identical repository: a previously unindexed capability is not a miss.
        more = (
            *edges,
            CapabilitySpec("tool", "requires_run", "rva20", ">= %{lookout_buildroot_evr}"),
            CapabilitySpec("ignored", "requires_run", "rva23", ">= %{other_macro}"),
        )
        commit_package_batch(
            writer, sources=[PackageSourceWrite("creek", "perl", capabilities=more)]
        )
        collect_stream_requires(writer, fixture_catalog, "creek")
        assert main(cmd) == 0 and downloads == ["rva20"]

        # The two riscv64 repositories are not interchangeable even on the warm path.
        indices["rva23"] = manifest
        assert main(cmd) == 1
        assert repository_states(writer, stream, 1) == {"rva20": "ok", "rva23": "error"}
        # Same compressed digest but conflicting integrity metadata invalidates a hit.
        indices["rva23"] = manifest.replace(b"/rva20", b"/riscv64")
        indices["rva20"] = manifest.replace(sha256(_XML).hexdigest().encode(), b"0" * 64)
        assert main(cmd) == 1
        assert repository_states(writer, stream, 1) == {"rva20": "error", "rva23": "ok"}
        indices["rva20"] = manifest
        assert main(cmd) == 0
        assert main([*cmd[:-1], "http://repo.example/creek"]) == 2


def _pair(source: str, version: str, arch: str = "riscv64") -> str:
    filename = f"{source}-{version}-1.src.rpm"
    checksum = sha256(filename.encode()).hexdigest()
    return f"""
      <package type="rpm"><name>same</name><arch>{arch}</arch>
        <version ver="{version}"/><checksum type="sha256">{checksum}</checksum>
        <format>
          <rpm:sourcerpm>{filename}</rpm:sourcerpm>
          <rpm:provides><rpm:entry name="cap" flags="EQ" ver="{version}"/></rpm:provides>
          <rpm:requires><rpm:entry name="rt" flags="GE" ver="{version}"/></rpm:requires>
        </format>
      </package>
      <package type="rpm"><name>{source}</name><arch>src</arch>
        <version ver="{version}"/><location href="src/{filename}"/>
        <format><rpm:requires><rpm:entry name="build"/></rpm:requires></format>
      </package>"""


def _pairs(*pairs: str) -> tuple[bytes, bytes]:
    return _snapshot(f"""<metadata xmlns="http://linux.duke.edu/metadata/common"
      xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="{len(pairs)*2}">
      {''.join(pairs)}</metadata>""".encode())


def test_sparse_index_preserves_artifact_identity_and_declaration_owners() -> None:
    manifest, data = _pairs(_pair("one", "1", "noarch"), _pair("two", "2"))
    index = _index(parse_repomd(manifest), data, "riscv64", {"cap", "build", "rt"})
    index = cached_index(json_adapter(RepositoryIndex).dump_json(index).decode())
    provider = index.match(UnmetRequirement("requires_run", "cap", ">= 2"))
    assert provider.providers == ("same (= 2)",)
    assert provider.provider_sources == ("two",)
    assert provider.provider_checksums == (sha256(b"two-2-1.src.rpm").hexdigest(),)
    runtime = UnmetRequirement("requires_run", "rt", ">= 1")
    assert index.match(runtime).owner_state == "not_checked"
    assert index.match(runtime, "one").owners == ("same",)
    other = index.match(runtime, "two")
    assert (other.owner_state, other.owner_version) == ("not_seen", "2")
    assert index.match(replace(runtime, version_constraint=">= 2"), "two").owners == ("same",)
    assert index.match(replace(runtime, relation="requires_build"), "one").owners == ()
    assert index.match(replace(runtime, capability_name="new"), "one").owner_state == "not_checked"
    build = index.match(UnmetRequirement("requires_build", "build"), "one")
    assert build.status == "not_seen" and build.owners == ("one-1-1.src.rpm",)


def test_published_minimum_is_context_not_a_buildroot_verdict() -> None:
    issue = UnknownRequirement("requires_run", "rt", ">= %{lookout_buildroot_evr}", "buildroot")
    provider = _pair("provider", "3").replace('name="cap"', 'name="rt"').replace(
        'flags="EQ" ver="3"', 'flags="EQ" ver="2"'
    )
    manifest, data = _pairs(_pair("desktop", "1"), provider)
    index = _index(parse_repomd(manifest), data, "riscv64", {"rt"})
    hit = index.match(issue, "desktop")
    assert (hit.status, hit.providers, hit.provider_sources) == (
        "unknown", ("same (= 2)",), ("provider",)
    )
    assert (hit.owner_state, hit.owners, hit.owner_constraint) == ("confirmed", ("same",), ">= 1")
    assert replace(index, providers={}).match(issue).status == "not_checked"
    assert replace(index, providers={"rt": ()}).match(issue).status == "unknown"
    release, = index.sources["desktop"]
    for claims in (
        (), (("rt", ">= 9", None),), (("rt", "= 1", "same"),),
        (("rt", issue.version_constraint, "same"),),
        (*release.requires, ("rt", ">= 1", "sibling")),
        (*release.requires, ("rt", ">= 2", "same")),
    ):
        ambiguous = replace(index, sources={"desktop": (replace(release, requires=claims),)})
        hit = ambiguous.match(issue, "desktop")
        assert (hit.owner_state, hit.owners, hit.owner_constraint) == ("unknown", (), None)


def test_unlinked_or_ambiguous_releases_never_identify_an_owner() -> None:
    manifest, data = _pairs(
        _pair("foreign", "1", "x86_64"), _pair("multi", "1"), _pair("multi", "2"),
        _pair("collision", "3"), _pair("collision", "3"),
    )
    index = _index(parse_repomd(manifest), data, "riscv64", {"cap", "build"})
    assert index.published_versions("foreign") == index.published_versions("collision") == ()
    assert index.published_versions("multi") == ("1", "2")
    build = index.match(UnmetRequirement("requires_build", "build"), "multi")
    assert build.owner_state == "unknown" and build.owners == () and build.owner_version is None
    assert index.match(UnmetRequirement("requires_run", "cap", ">= 3")).provider_sources == (None,)


def test_provider_limit_does_not_claim_uniqueness() -> None:
    limit = MAX_CANDIDATE_PROVIDERS
    manifest, data = _pairs(*(_pair(f"source{i}", str(i)) for i in range(limit + 1)))
    index = _index(parse_repomd(manifest), data, "riscv64", {"cap"})
    all_hits = index.match(UnmetRequirement("requires_run", "cap"))
    assert all_hits.truncated and len(all_hits.provider_sources) == len(all_hits.providers) == limit
    last = index.match(UnmetRequirement("requires_run", "cap", f"= {limit}"))
    assert not last.truncated and last.provider_sources == (f"source{limit}",)


def test_delivery_without_gaps_requires_a_fresh_target_rpm_identity(
    fixture_catalog: ResolvedCatalog, tmp_path: Path,
) -> None:
    manifest, data = _pairs(_pair("different", "1"))
    stream = fixture_catalog.streams["creek"]
    spec = {"targets": {"rva20": {
        "status": "ok", "architecture": "riscv64", "rpm_name": "different",
    }}}
    calls: list[str] = []

    def reply(req: httpx2.Request) -> httpx2.Response:
        assert "/rva20/" in req.url.path
        calls.append(req.url.path)
        content = manifest if req.url.path.endswith(".xml") else data
        return httpx2.Response(200, stream=httpx2.ByteStream(content))

    with (
        closing(open_writer(tmp_path / "test.db")) as conn,
        httpx2.Client(transport=httpx2.MockTransport(reply)) as client,
    ):
        sync_catalog_streams(conn, fixture_catalog, now=100)
        commit_package_batch(
            conn, sources=[PackageSourceWrite("creek", "managed")],
            observations=[ObservationWrite.fresh(
                stream_id="creek", name="managed", domain="rpm_spec", fact_state="ok",
                fact_json=json.dumps(spec), input_fingerprint="spec", next_due_at=180,
                stale_after_sec=200,
            )], now=100,
        )
        reports = check_repositories(conn, client, stream, "https://repo.example/creek", 101)
        assert reports["rva20"].state == "fresh" and len(calls) == 2
        states = repository_states(conn, stream, 102)
        views = repository_views(conn, stream, states, None, {"rva20": "different"})
        assert views["rva20"].published_versions == ("1",)
        assert repository_indices(conn, stream, repository_states(conn, stream, 90_000)) == {}
        check_repositories(conn, client, stream, "https://repo.example/creek", 300)
        assert len(calls) == 2
