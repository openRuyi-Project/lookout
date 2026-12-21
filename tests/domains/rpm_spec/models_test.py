# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Pure domain model, CVE/bundling signal, JSON codec, and Git log parser contract tests."""

import json
from types import MappingProxyType

import pytest

from lookout.domains.rpm_spec.collector._git import parse_git_log_stream
from lookout.domains.rpm_spec.models import (
    SpecChangelogEntry,
    SpecFact,
    SpecFileRef,
    TargetSpecSummary,
    current_source_identity,
    decode_spec_fact,
    detect_bundling_signals,
    encode_spec_fact,
    extract_cve_ids,
    extract_patch_header_cves,
    extract_spec_changelog_cves,
    is_usable_rpm_version,
)
from lookout.kernel import StorageError


def _sample_spec_fact() -> SpecFact:
    return SpecFact(
        spec_path="SPECS/openssl/openssl.spec",
        spec_sha256="a" * 64,
        spec_commit="b" * 40,
        name="openssl",
        version="3.5.1",
        release="2.ruyi",
        summary="TLS toolkit",
        license="Apache-2.0",
        url="https://openssl.org",
        description="Toolkit",
        buildsystem="cmake",
        go_module=None,
        sources=(SpecFileRef(0, "https://example.invalid/openssl-3.5.1.tar.gz"),),
        subpackages=("openssl-devel", "openssl-libs"),
        patch_cves=("CVE-2026-1111",),
        changelog_cves=("CVE-2026-2222",),
        lockfiles=(),
        vendor_artifacts=(),
        bundled_provides=(),
        targets=MappingProxyType(
            {
                "rva23": TargetSpecSummary(
                    target_id="rva23",
                    architecture="riscv64",
                    status="ok",
                    version="3.5.1",
                    release="2.ruyi",
                    buildsystem="cmake",
                    check_state="nonempty",
                    patches=(SpecFileRef(0, "CVE-2026-1111.patch"),),
                    subpackages=("openssl-devel", "openssl-libs"),
                    provides_count=2,
                    requires_build_count=1,
                    requires_run_count=1,
                ),
                "x86_64": TargetSpecSummary(
                    target_id="x86_64",
                    architecture="x86_64",
                    status="error",
                    error="native SPEC parse failed",
                ),
            }
        ),
        changelog=(
            SpecChangelogEntry(
                commit="b" * 40,
                date="2026-12-14T10:00:00+08:00",
                author="Dev",
                subject="Update openssl",
                signed_off_by=("Dev <dev@openruyi.cn>",),
            ),
        ),
    )


def test_usable_version_cve_extractors_and_bundling_signals() -> None:
    assert is_usable_rpm_version("3.5.1")
    assert is_usable_rpm_version("0+git20260202.f60e50e~rc1^2")
    assert not is_usable_rpm_version(None)
    assert not is_usable_rpm_version("unknown")
    assert not is_usable_rpm_version("1.0.MACRO")
    assert not is_usable_rpm_version("%{unexpanded}")

    assert extract_cve_ids(
        "0001-fix_cve-2024-12345_and_(CVE-2025-0001).patch NOTACVE-2024-9999"
    ) == ("CVE-2024-12345", "CVE-2025-0001")

    patch_raw = (
        b"From deadbeef\nSubject: [PATCH] Backport\xfe fix for CVE-2024-2222\n"
        b"---\n src/foo.c | 2 +-\n\n"
        b"diff --git a/src/foo.c b/src/foo.c\n--- a/src/foo.c\n+++ b/src/foo.c\n"
        b"@@ -1,3 +1,3 @@\n- /* unrelated CVE-2019-9999 in hunk context */\n"
    )
    assert extract_patch_header_cves(patch_raw) == ("CVE-2024-2222",)

    spec_raw = (
        b"Name: demo\nVersion: 1.0\n# Preamble comment CVE-2020-0001\n\n"
        b"%changelog\n* Mon Dec 14 2026 Maintainer\xff - 1.0-1\n"
        b"- Address CVE-2026-7777 and cve-2026-8888\n"
    )
    assert extract_spec_changelog_cves(spec_raw) == ("CVE-2026-7777", "CVE-2026-8888")

    # Package names containing 'vendor' must not trigger false-positive archive matches.
    assert detect_bundling_signals(
        "libvendor",
        ("libvendor.spec",),
        ("https://example.invalid/libvendor-1.2.0.tar.gz",),
        (("libvendor.so.1", None),),
    ) == ((), (), ())

    locks, vendors, bundled = detect_bundling_signals(
        "ripgrep",
        (
            "ripgrep.spec",
            "Cargo.lock",
            "vendor/autocfg/Cargo.toml",
            "ripgrep-14.1.0-vendor.tar.zst",
        ),
        ("https://example.invalid/node_modules.tar.xz",),
        (("bundled(pcre2)", "= 10.43"), ("ripgrep", "= 14.1.0")),
    )
    assert locks == ("Cargo.lock",)
    assert vendors == ("node_modules.tar.xz", "ripgrep-14.1.0-vendor.tar.zst", "vendor/")
    assert bundled == ("bundled(pcre2) = 10.43",)


def test_spec_fact_json_roundtrip_and_derived_properties() -> None:
    from dataclasses import replace

    fact = _sample_spec_fact()
    encoded = encode_spec_fact(fact)
    raw_dict = json.loads(encoded)
    assert "cve_ids" not in raw_dict
    assert "has_bundled_vendor" not in raw_dict
    assert "target_id" not in raw_dict["targets"]["rva23"]
    assert "disabled_by" not in raw_dict["targets"]["rva23"]

    decoded = decode_spec_fact(encoded)
    assert decoded == fact
    assert encode_spec_fact(decoded) == encoded
    assert decoded.cve_ids == ("CVE-2026-1111", "CVE-2026-2222")
    assert decoded.has_bundled_vendor is False
    assert list(decoded.targets.keys()) == ["rva23", "x86_64"]

    # Unavailable Git history (changelog=None) and not_applicable status roundtrip cleanly.
    na_targets = MappingProxyType(
        {
            **fact.targets,
            "x86_64": TargetSpecSummary(
                target_id="x86_64",
                architecture="x86_64",
                status="not_applicable",
            ),
        }
    )
    unavailable_fact = replace(fact, targets=na_targets, changelog=None)
    unavailable_json = encode_spec_fact(unavailable_fact)
    assert json.loads(unavailable_json)["changelog"] is None
    redecoded = decode_spec_fact(unavailable_json)
    assert redecoded.changelog is None
    assert redecoded.targets["x86_64"].status == "not_applicable"


def test_source_projection_checks_refs_but_does_not_validate_unrelated_fields() -> None:
    fact = _sample_spec_fact()
    raw = json.loads(encode_spec_fact(fact))
    raw["targets"]["rva23"]["status"] = "invalid"
    payload = json.dumps(raw)
    source = current_source_identity(
        payload, name=fact.name, spec_commit=fact.spec_commit, packaged_version=fact.version
    )
    assert source and source.sources == fact.sources
    with pytest.raises(ValueError, match="invalid target status"):
        decode_spec_fact(payload)

    for number, location in ((False, "file"), (-1, "file"), (0, "")):
        raw["sources"] = [{"number": number, "location": location}]
        with pytest.raises(StorageError, match="invalid SPEC source identity") as error:
            current_source_identity(
                json.dumps(raw),
                name=fact.name,
                spec_commit=fact.spec_commit,
                packaged_version=fact.version,
            )
        assert error.value.__context__ is None


def test_older_spec_facts_do_not_invent_binary_or_source_identities() -> None:
    data = json.loads(encode_spec_fact(_sample_spec_fact()))
    for target in data["targets"].values():
        del target["rpm_name"], target["runtime_owners"]
    legacy = decode_spec_fact(json.dumps(data))
    assert legacy.rpm_name is None
    assert not legacy.targets["rva23"].owners_for("lib", None)

    data["targets"]["rva23"].update(
        rpm_name="openssl", runtime_owners=[["lib", None, ["unrelated-binary"]]]
    )
    with pytest.raises(ValueError, match="invalid runtime requirement owner"):
        decode_spec_fact(json.dumps(data))


def test_target_identity_mismatch_and_nonfinite_json_are_rejected() -> None:
    tampered = json.loads(encode_spec_fact(_sample_spec_fact()))
    tampered["targets"]["rva23"]["target_id"] = "x86_64"
    with pytest.raises(ValueError, match="conflicts with targets mapping key"):
        decode_spec_fact(json.dumps(tampered))

    with pytest.raises(StorageError):
        decode_spec_fact('{"bad": NaN}')


def test_git_log_stream_parses_renames_and_signoff_trailers() -> None:
    c1 = "1" * 40
    c2 = "2" * 40
    raw_log = (
        f"\x1e{c2}\x1f2026-12-14T12:00:00+00:00\x1fAlice\x1fRename pkg\x1f"
        "Alice <a@b>\x1dBob <b@c>\n"
        "R100\tSPECS/oldpkg/oldpkg.spec\tSPECS/newpkg/newpkg.spec\n"
        f"\x1e{c1}\x1f2026-12-13T12:00:00+00:00\x1fAlice\x1fInit\x1f\n"
        "A\tSPECS/newpkg/newpkg.spec\n"
    )
    parsed_logs = parse_git_log_stream(raw_log, limit=5)
    assert len(parsed_logs["oldpkg"]) == 1
    assert len(parsed_logs["newpkg"]) == 2
    assert parsed_logs["newpkg"][0].signed_off_by == ("Alice <a@b>", "Bob <b@c>")
