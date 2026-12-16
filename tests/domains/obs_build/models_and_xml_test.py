# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Unit and contract tests for obs_build domain models, safe XML parsers, and HTTP client."""

import email.message
import io
import urllib.error
import urllib.request
import urllib.response
from dataclasses import dataclass, replace

import pytest

from lookout.config.streams import BuildTarget
from lookout.domains.obs_build.collector import ObsTransportError, UrllibObsClient
from lookout.domains.obs_build.collector._assembly import resolve_obs_success_version
from lookout.domains.obs_build.collector._client import OBS_USER_AGENT
from lookout.domains.obs_build.collector._xml import (
    MAX_OBS_XML_DEPTH,
    ObsParseError,
    parse_obs_binary_success_version,
    parse_obs_build_results,
    parse_obs_inventory,
    parse_obs_last_successes,
    parse_obs_source_index,
    parse_obs_xml,
    select_obs_success_binary,
    validate_obs_project_targets,
)
from lookout.domains.obs_build.models import (
    ObsBinaryProvenance,
    ObsBuildFact,
    ObsBuildIdentity,
    ObsFlavorBuild,
    ObsLastSuccess,
    ObsTargetBuild,
    aggregate_obs_build_state,
    decode_obs_build_fact,
    describe_obs_status,
    encode_obs_build_fact,
    extract_obs_build_reason,
    format_obs_log_url,
    obs_status_label,
    order_obs_statuses,
)
from tests.domains.obs_build.conftest import make_fileinfo_xml, make_jobhist_xml


def test_status_ranking_labels_log_urls_and_build_reasons() -> None:
    assert obs_status_label("succeeded") == "Succeeded"
    assert obs_status_label("finished") == "Finishing"
    assert describe_obs_status("blocked").is_issue is True
    assert describe_obs_status("building").is_issue is False
    assert describe_obs_status("excluded").is_issue is False

    # Excluded/disabled targets never penalize a succeeded build on active architectures.
    assert aggregate_obs_build_state(["excluded", "succeeded", "disabled"]) == "succeeded"
    assert aggregate_obs_build_state(["succeeded", "building"]) == "building"
    assert aggregate_obs_build_state(["building", "blocked"]) == "blocked"
    assert aggregate_obs_build_state(["blocked", "unknown"]) == "unknown"
    assert aggregate_obs_build_state(["unknown", "broken", "unresolvable", "failed"]) == "failed"
    assert aggregate_obs_build_state(()) == "unknown"

    assert order_obs_statuses(["excluded", "custom_z", "failed", "succeeded", "custom_a"]) == (
        "succeeded",
        "failed",
        "excluded",
        "custom_a",
        "custom_z",
    )

    # Multibuild colons and special characters are strictly percent-encoded per path segment.
    log_url = format_obs_log_url(
        "https://build.openruyi.cn/",
        "openruyi:2027",
        "foo3:tools",
        "rva20",
        "riscv64",
    )
    assert (
        log_url
        == "https://build.openruyi.cn/package/live_build_log/openruyi%3A2027/foo3%3Atools/rva20/riscv64"
    )
    assert format_obs_log_url(None, "openruyi", "foo", "rva23", "riscv64") is None

    # Deduplicate leading status labels while keeping genuine scheduling or failure diagnostics.
    assert extract_obs_build_reason("failed", "Failed:   compiler   segfault ") == (
        "compiler segfault"
    )
    assert extract_obs_build_reason("unresolvable", "unresolvable.") is None
    assert extract_obs_build_reason("succeeded", "everything ok") is None
    assert extract_obs_build_reason("scheduled", "waiting for riscv64 worker") == (
        "waiting for riscv64 worker"
    )


def test_obs_build_fact_codec_round_trip_invariants_and_immutability() -> None:
    succ = ObsLastSuccess(
        completed_at=1_788_813_623,
        version="0.7+git20231216.05e79eb",
        srcmd5="84530852fc754c87dd69519f708199a0",
        version_basis="OBS RPM fileinfo/version",
        build_identity=ObsBuildIdentity(rev="6", bcnt="13", versrel="0.7+git20231216.MACRO-6"),
        binary_provenance=ObsBinaryProvenance(
            filename="pkg-0.7-6.13.or.src.rpm",
            release="6.13.or",
            architecture="src",
            repository="riscv64",
            target_architecture="riscv64",
            srcmd5="84530852fc754c87dd69519f708199a0",
            mtime=1_788_813_624,
        ),
    )
    t_rv = ObsTargetBuild(
        target_id="rva23",
        label="RISC-V RVA23",
        repository="riscv64",
        architecture="riscv64",
        flavors=(
            ObsFlavorBuild(
                package="foo3",
                raw_status="succeeded",
                srcmd5="84530852fc754c87dd69519f708199a0",
                last_success=succ,
                log_url="https://build.openruyi.cn/package/live_build_log/openruyi/foo3/riscv64/riscv64",
            ),
            ObsFlavorBuild(
                package="foo3:tools",
                raw_status="failed",
                details="missing tool dependency",
                srcmd5=None,
                last_success=succ,
                log_url="https://build.openruyi.cn/package/live_build_log/openruyi/foo3%3Atools/riscv64/riscv64",
            ),
        ),
        history_confirmed=True,
    )
    fact = ObsBuildFact(
        name="foo3",
        obs_project="openruyi",
        in_obs_inventory=True,
        targets={"rva23": t_rv},
        source_index_confirmed=True,
        obs_api_url="https://obs.openruyi.cn/",
    )
    assert fact.obs_api_url == "https://obs.openruyi.cn"
    assert fact.same_service(obs_api_url="https://obs.openruyi.cn", obs_project="openruyi")
    assert not fact.same_service(obs_api_url="https://other.invalid", obs_project="openruyi")
    assert (
        fact.reusable_target(
            obs_api_url="https://obs.openruyi.cn",
            obs_project="openruyi",
            target=BuildTarget("rva23", "RISC-V RVA23", "riscv64", "riscv64"),
        )
        == t_rv
    )
    assert (
        fact.reusable_target(
            obs_api_url="https://obs.openruyi.cn",
            obs_project="openruyi",
            target=BuildTarget("rva23", "RISC-V RVA23", "new_repo", "riscv64"),
        )
        is None
    )
    with pytest.raises(ValueError, match="obs_api_url"):
        replace(fact, obs_api_url=" / ")
    assert fact.fact_state == "failed"
    assert fact.targets["rva23"].log_url is not None
    assert "foo3%3Atools" in fact.targets["rva23"].log_url
    assert fact.last_successful_version == "0.7+git20231216.05e79eb"

    encoded = encode_obs_build_fact(fact)
    decoded = decode_obs_build_fact(encoded)
    assert decoded == fact
    assert decoded.targets["rva23"].last_success == succ
    assert succ.iso_time == "2026-09-07T20:40:23+00:00"

    with pytest.raises(TypeError):
        decoded.targets["x86_64"] = t_rv  # type: ignore[index]

    # Reject mismatched outer/inner target_id, unusable version, or non-finite numbers.
    with pytest.raises(ValueError, match="conflicts with target_id"):
        ObsBuildFact(
            name="foo3",
            obs_api_url="https://obs.openruyi.cn",
            obs_project="openruyi",
            in_obs_inventory=True,
            targets={"wrong_key": t_rv},
        )
    with pytest.raises(ValueError, match="conflicts with targets mapping key"):
        decode_obs_build_fact(
            '{"name":"foo3","obs_project":"openruyi","in_obs_inventory":true,'
            '"source_index_confirmed":true,"source_index_error":null,'
            '"targets":{"rva23":{"target_id":"x86_64","label":"R","repository":"r",'
            '"architecture":"riscv64","flavors":[{"package":"foo3","raw_status":"succeeded",'
            '"details":null,"srcmd5":null,"last_success":null,"history_unresolved":false,'
            '"log_url":null}],"history_confirmed":true,"history_error":null,"status_error":null}}}'
        )
    with pytest.raises(ValueError, match="usable RPM version"):
        ObsLastSuccess(completed_at=100, version="0.7+MACRO")


def test_obs_fact_requires_service_identity_and_strict_json_types() -> None:
    legacy = (
        '{"name":"demo","obs_project":"p","in_obs_inventory":true,'
        '"source_index_confirmed":true,"targets":{"rv":{"label":"RV","repository":"r",'
        '"architecture":"riscv64","history_confirmed":true,"flavors":[{"package":"demo",'
        '"raw_status":"succeeded","history_unresolved":false,"last_success":{"completed_at":1}}]}}}'
    )
    with pytest.raises(ValueError, match="ObsBuildFact.obs_api_url"):
        decode_obs_build_fact(legacy)
    with pytest.raises(ValueError, match="ObsBuildFact.obs_api_url"):
        decode_obs_build_fact('{"obs_api_url":null,' + legacy[1:])
    current = '{"obs_api_url":"https://obs.example/",' + legacy[1:]
    assert decode_obs_build_fact(current).targets["rv"].last_success == ObsLastSuccess(
        completed_at=1
    )
    with pytest.raises(ValueError, match="ObsLastSuccess.completed_at"):
        decode_obs_build_fact(current.replace('"completed_at":1', '"completed_at":true'))
    with pytest.raises(ValueError, match="ObsFlavorBuild.history_unresolved"):
        decode_obs_build_fact(
            current.replace('"history_unresolved":false', '"history_unresolved":0')
        )


@pytest.mark.parametrize(
    "payload",
    [
        b'<?xml version="1.0"?><!DOCTYPE directory><directory/>',
        b'<!DOCTYPE directory [<!ENTITY x "boom">]><directory>&x;</directory>',
        b'<!DOCTYPE directory [<!ENTITY x SYSTEM "file:///etc/passwd">]><directory>&x;</directory>',
        b"<wrong/>",
        b"",
        b"<directory><entry",
        ("<d>" * (MAX_OBS_XML_DEPTH + 1) + "</d>" * (MAX_OBS_XML_DEPTH + 1)).encode(),
    ],
)
def test_parse_obs_xml_forbids_dtd_entities_deep_nesting_and_malformed_inputs(
    payload: bytes,
) -> None:
    with pytest.raises(ObsParseError):
        parse_obs_xml(payload, "directory")

    with pytest.raises(ObsParseError, match="size limit"):
        parse_obs_xml(b"<directory/>", "directory", max_bytes=4)


def test_obs_xml_inventory_targets_results_and_job_history_contracts() -> None:
    targets = {
        "rva23": BuildTarget("rva23", "RVA23", "riscv64", "riscv64"),
        "rva20": BuildTarget("rva20", "RVA20", "rva20", "riscv64"),
    }
    validate_obs_project_targets(
        b'<project name="openruyi">'
        b'<repository name="riscv64"><arch>riscv64</arch></repository>'
        b'<repository name="rva20"><arch>riscv64</arch></repository>'
        b"</project>",
        "openruyi",
        targets.values(),
    )
    with pytest.raises(ObsParseError, match="absent in OBS metadata"):
        validate_obs_project_targets(
            b'<project name="openruyi">'
            b'<repository name="riscv64"><arch>riscv64</arch></repository>'
            b"</project>",
            "openruyi",
            targets.values(),
        )

    inv = parse_obs_inventory(
        b'<directory><entry name="foo3"/>'
        b'<entry name="foo3:tools" originpackage="foo3"/></directory>'
    )
    assert inv == {"foo3": ("foo3", "foo3:tools")}
    for bad_inv in (
        b'<directory><entry name="x"/><entry name="x"/></directory>',
        b'<directory><entry name="x:y" originpackage="missing"/></directory>',
        b'<directory><entry name="../x"/></directory>',
    ):
        with pytest.raises(ObsParseError):
            parse_obs_inventory(bad_inv)

    idx = parse_obs_source_index(
        b'<sourceinfolist><sourceinfo package="foo3" rev="7" srcmd5="abc123"/></sourceinfolist>'
    )
    assert idx["foo3"].srcmd5 == "abc123"

    res = parse_obs_build_results(
        b'<resultlist><result project="openruyi" repository="riscv64" arch="riscv64">'
        b'<status package="foo3" code="failed"><details>bad &amp; broken</details></status>'
        b"</result></resultlist>",
        "openruyi",
        targets,
    )
    assert res.target_errors == {}
    assert res.targets["rva23"]["foo3"].code == "failed"
    assert res.targets["rva23"]["foo3"].details == "bad & broken"

    # Single-target duplicate status or duplicate result block isolates only that target
    # without picking first or last duplicate entry, while keeping healthy sibling targets.
    dup_status = parse_obs_build_results(
        b"<resultlist>"
        b'<result project="openruyi" repository="riscv64" arch="riscv64">'
        b'<status package="foo3" code="succeeded"/>'
        b'<status package="foo3" code="failed"/>'
        b"</result>"
        b'<result project="openruyi" repository="rva20" arch="riscv64">'
        b'<status package="foo3" code="broken"/>'
        b"</result>"
        b"</resultlist>",
        "openruyi",
        targets,
    )
    assert "rva23" not in dup_status.targets
    assert "rva23" in dup_status.target_errors
    assert dup_status.targets["rva20"]["foo3"].code == "broken"

    dup_block = parse_obs_build_results(
        b"<resultlist>"
        b'<result project="openruyi" repository="riscv64" arch="riscv64">'
        b'<status package="foo3" code="succeeded"/></result>'
        b'<result project="openruyi" repository="riscv64" arch="riscv64">'
        b'<status package="foo3" code="failed"/></result>'
        b'<result project="openruyi" repository="rva20" arch="riscv64">'
        b'<status package="foo3" code="succeeded"/></result>'
        b"</resultlist>",
        "openruyi",
        targets,
    )
    assert "rva23" not in dup_block.targets
    assert "rva23" in dup_block.target_errors
    assert dup_block.targets["rva20"]["foo3"].code == "succeeded"

    # Latest endtime wins regardless of XML order; private worker URI is never retained;
    # unchanged marks history_unresolved only when no succeeded record is visible.
    hist_xml = make_jobhist_xml(
        [
            {
                "package": "binutils",
                "versrel": "3.11.0-1",
                "srcmd5": "new-bin",
                "code": "succeeded",
                "endtime": "1788572131",
                "uri": "http://private-worker:1234",
            },
            {
                "package": "binutils",
                "versrel": "3.10.0-1",
                "srcmd5": "old-bin",
                "code": "succeeded",
                "endtime": "1788572100",
            },
            {"package": "reused_pkg", "code": "unchanged", "endtime": "1788572200"},
            {
                "package": "failed_only",
                "versrel": "9.9.9-1",
                "code": "failed",
                "endtime": "1788572300",
            },
            {
                "package": "macro_pkg",
                "versrel": "0.7+git20231216.MACRO-6",
                "srcmd5": "md5-macro",
                "rev": "6",
                "bcnt": "13",
                "code": "succeeded",
                "endtime": "1788813623",
            },
        ]
    )
    outcomes = parse_obs_last_successes(hist_xml)
    assert "failed_only" not in outcomes
    assert outcomes["binutils"].last_success is not None
    assert outcomes["binutils"].last_success.version == "3.11.0"
    assert outcomes["binutils"].history_unresolved is False
    assert outcomes["reused_pkg"].last_success is None
    assert outcomes["reused_pkg"].history_unresolved is True
    assert outcomes["macro_pkg"].last_success is not None
    assert outcomes["macro_pkg"].last_success.version is None
    assert outcomes["macro_pkg"].last_success.has_resolvable_identity is True


def test_real_openruyi_rpm_header_provenance_and_negative_tamper_guards() -> None:
    # Real openRuyi accounts-qml-module across riscv64, rva20, and x86_64 plus trinity mtime delay.
    cases = (
        ("rva23", "riscv64", "riscv64", "13", "6.13.or", 1_788_813_623, 1_788_813_624),
        ("rva20", "rva20", "riscv64", "17", "6.17.or20", 1_788_785_889, 1_788_785_890),
        ("x86_64", "x86_64", "x86_64", "32", "6.32.or", 1_788_580_519, 1_788_580_520),
    )
    for tid, repo, arch, bcnt, rel, endtime, mtime in cases:
        target = BuildTarget(tid, tid, repo, arch)
        hist = parse_obs_last_successes(
            make_jobhist_xml(
                [
                    {
                        "package": "accounts-qml-module",
                        "rev": "6",
                        "srcmd5": "84530852fc754c87dd69519f708199a0",
                        "versrel": "0.7+git20231216.MACRO-6",
                        "bcnt": bcnt,
                        "endtime": str(endtime),
                        "code": "succeeded",
                    }
                ]
            )
        )["accounts-qml-module"].last_success
        assert hist is not None and hist.version is None
        fname = f"accounts-qml-module-0.7+git20231216.05e79eb-{rel}.src.rpm"
        info_xml = make_fileinfo_xml(
            filename=fname,
            version="0.7+git20231216.05e79eb",
            release=rel,
            arch="src",
            project="openruyi",
            repository=repo,
            srcmd5="84530852fc754c87dd69519f708199a0",
            package="accounts-qml-module",
            mtime=mtime,
        )
        resolved = parse_obs_binary_success_version(
            info_xml, fname, "openruyi", target, "accounts-qml-module", hist
        )
        assert resolved.version == "0.7+git20231216.05e79eb"
        assert resolved.completed_at == endtime
        assert resolved.binary_provenance is not None
        assert resolved.binary_provenance.mtime == mtime

    # Delayed signing/publication mtime (+1759s, missing, or invalid) never alters build completion.
    trinity_target = BuildTarget("rva20", "RVA20", "rva20", "riscv64")
    trinity_succ = ObsLastSuccess(
        completed_at=1_788_521_145,
        version=None,
        srcmd5="3ae3ff416499ba3f32a2ad7c1a0f77c5",
        build_identity=ObsBuildIdentity("2", "17", "1.9+git20260225.MACRO-2"),
    )
    trinity_fname = "trinity-1.9+git20260225.294c465-2.17.or20.src.rpm"
    for raw_mtime, expected_mtime in (("1788522904", 1_788_522_904), ("", None), ("-1", None)):
        trinity_resolved = parse_obs_binary_success_version(
            make_fileinfo_xml(
                filename=trinity_fname,
                version="1.9+git20260225.294c465",
                release="2.17.or20",
                arch="src",
                project="openruyi",
                repository="rva20",
                srcmd5="3ae3ff416499ba3f32a2ad7c1a0f77c5",
                package="trinity",
                mtime=raw_mtime,
            ),
            trinity_fname,
            "openruyi",
            trinity_target,
            "trinity",
            trinity_succ,
        )
        assert trinity_resolved.version == "1.9+git20260225.294c465"
        assert trinity_resolved.completed_at == 1_788_521_145
        assert trinity_resolved.binary_provenance is not None
        assert trinity_resolved.binary_provenance.mtime == expected_mtime

    # Every provenance mismatch fails closed, including prefix collision 2.17 vs 2.170.
    valid_xml = make_fileinfo_xml(
        filename=trinity_fname,
        version="1.9+git20260225.294c465",
        release="2.17.or20",
        arch="src",
        project="openruyi",
        repository="rva20",
        srcmd5="3ae3ff416499ba3f32a2ad7c1a0f77c5",
        package="trinity",
    )
    for before, after in (
        (b"3ae3ff416499ba3f32a2ad7c1a0f77c5", b"other-md5"),
        (b"/openruyi/", b"/other-project/"),
        (b"/rva20/", b"/riscv64/"),
        (b"-trinity<", b"-other-pkg<"),
        (b"2.17.or20", b"2.170.or20"),
        (b"2.17.or20", b"2.18.or20"),
        (b"<arch>src</arch>", b"<arch>aarch64</arch>"),
        (b"1.9+git20260225.294c465", b"1.9+MACRO"),
        (trinity_fname.encode(), b"wrong.src.rpm"),
    ):
        with pytest.raises(ObsParseError):
            parse_obs_binary_success_version(
                valid_xml.replace(before, after, 1),
                trinity_fname,
                "openruyi",
                trinity_target,
                "trinity",
                trinity_succ,
            )

    # Binary selection and identity-before-network guards.
    assert (
        select_obs_success_binary(
            b'<binaryversionlist><binary name="one.src.rpm"/>'
            b'<binary name="one.x86_64.rpm"/></binaryversionlist>',
            "x86_64",
        )
        == "one.src.rpm"
    )
    for bad_bins in (
        b"<binaryversionlist/>",
        b'<binaryversionlist><binary name="a.src.rpm"/>'
        b'<binary name="b.src.rpm"/></binaryversionlist>',
        b'<binaryversionlist><binary name="../bad.src.rpm"/></binaryversionlist>',
    ):
        with pytest.raises(ObsParseError):
            select_obs_success_binary(bad_bins, "x86_64")

    class _NoNetworkTransport:
        def get_bytes(self, path: str) -> bytes:
            raise AssertionError(f"unexpected network call for {path}")

    with pytest.raises(ObsParseError, match="identity unavailable"):
        resolve_obs_success_version(
            _NoNetworkTransport(),
            "openruyi",
            trinity_target,
            "trinity",
            replace(trinity_succ, build_identity=None),
        )


@dataclass
class _StubHttpState:
    status: int = 200
    body: bytes = b"<directory/>"
    headers: dict[str, str] | None = None


def test_urllib_obs_client_enforces_retry_policy_byte_cap_and_redirect_ban() -> None:
    calls: list[tuple[str, str | None]] = []
    state = _StubHttpState()

    class _StubHandler(urllib.request.BaseHandler):
        def https_open(self, req: urllib.request.Request) -> urllib.response.addinfourl:
            calls.append((req.full_url, req.get_header("User-agent")))
            hdrs = email.message.Message()
            for k, v in (state.headers or {}).items():
                hdrs[k] = v
            if state.status >= 300:
                raise urllib.error.HTTPError(
                    req.full_url, state.status, "err", hdrs, io.BytesIO(state.body)
                )
            return urllib.response.addinfourl(
                io.BytesIO(state.body), hdrs, req.full_url, state.status
            )

    opener = urllib.request.OpenerDirector()
    opener.add_handler(_StubHandler())
    sleeps: list[float] = []
    client = UrllibObsClient(
        "https://build.openruyi.cn/public/",
        max_bytes=32,
        attempts=3,
        opener=opener,
        sleep_fn=sleeps.append,
    )

    assert client.get_bytes("/source/openruyi") == b"<directory/>"
    assert calls == [("https://build.openruyi.cn/public/source/openruyi", OBS_USER_AGENT)]

    # Permanent 404/403, 302 redirect, and 503 with Retry-After do not burst-retry;
    # bare 503 retries 3 times.
    for status, headers, expected_calls in (
        (404, {}, 1),
        (403, {}, 1),
        (302, {"Location": "http://169.254.169.254/latest"}, 1),
        (503, {"Retry-After": "60"}, 1),
        (503, {}, 3),
    ):
        calls.clear()
        sleeps.clear()
        state = _StubHttpState(status=status, body=b"", headers=headers)
        with pytest.raises(ObsTransportError) as exc_info:
            client.get_bytes("/build/openruyi/_result")
        assert len(calls) == expected_calls
        assert "169.254" not in str(exc_info.value)

    # Oversized responses fail closed on the first attempt without retrying.
    calls.clear()
    state = _StubHttpState(
        status=200,
        body=b"<directory>" + (b"x" * 64) + b"</directory>",
        headers={},
    )
    with pytest.raises(ObsTransportError, match="byte size limit"):
        client.get_bytes("/source/openruyi")
    assert len(calls) == 1

    for bad_url in (
        "https://user:secret@build.openruyi.cn/public",
        "https://build.openruyi.cn/public?token=secret",
        "ftp://build.openruyi.cn/public",
    ):
        with pytest.raises(ValueError):
            UrllibObsClient(bad_url)
