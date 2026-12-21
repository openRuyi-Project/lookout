# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Unit and property tests for direct RPM dependency models and librpm EVR overlap."""

from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from lookout.config import BuildTarget
from lookout.domains.requires.models import (
    MAX_RECORDED_ISSUES_PER_TARGET,
    DeclaredRequirement,
    ProvidedCapability,
    RequiresFact,
    TargetRequiresSummary,
    UnknownRequirement,
    UnmetRequirement,
    decode_requires_fact,
    describe_requires_state,
    encode_requires_fact,
    evaluate_package_requires,
    evaluate_single_requirement,
    evaluate_target_requires,
    parse_rpm_evr,
    rpm_constraints_satisfy,
)

try:
    import rpm as _native_rpm  # type: ignore[import-not-found]
except ImportError:
    _native_rpm = None

_RPM: Any = _native_rpm


@pytest.mark.parametrize(
    ("prov", "req", "expected"),
    [
        ("= 2", ">= 2", True),
        ("= 1", ">= 2", False),
        (None, ">= 2", True),
        ("= 2", None, True),
        ("= 1.2-3", "= 1.2", True),
        ("= 1.2-3", "< 1.2", False),
        ("= 1.2-3", "<= 1.2", True),
        ("= 1.2-3", "> 1.2", False),
        ("= 1.2-3", ">= 1.2", True),
        ("= 1.2", "= 1.2-3", True),
        ("= 1.2", "< 1.2-3", True),
        ("= 1.2", "> 1.2-3", True),
        ("> 1.2", "<= 1.2-3", False),
        ("> 1.2-3", "< 1.2", False),
        ("= 1:1.0", ">= 2.0", True),
        ("= 0:2.0", "= 2.0", True),
        ("= :2.0", "= 2.0", True),
        ("= 2.0~rc1", ">= 2.0", False),
        ("= 2.0^git1", "> 2.0", True),
        ("= %{unexpanded}", ">= 1.0", None),
        ("= 1.0", ">= %{unexpanded}", None),
        ("= bad:1.0", "= 1.0", None),
        ("!= 1.0", "= 1.0", None),
    ],
)
def test_rpm_constraints_satisfy_matches_librpm_evr_semantics(
    prov: str | None,
    req: str | None,
    expected: bool | None,
) -> None:
    assert rpm_constraints_satisfy(prov, req) is expected


def test_parse_rpm_evr_rejects_malformed_tokens() -> None:
    assert parse_rpm_evr("1:3.3.2-1.or1") == (1, "3.3.2", "1.or1")
    assert parse_rpm_evr(":2.0") == (0, "2.0", None)
    assert parse_rpm_evr("") is None
    assert parse_rpm_evr("1.0-2-3") is None
    assert parse_rpm_evr("1.0-") is None
    assert parse_rpm_evr("1:") is None
    assert parse_rpm_evr("MACRO") is None
    assert parse_rpm_evr("1.0 %{?dist}") is None
    assert parse_rpm_evr("²:1") is None
    assert parse_rpm_evr("٢:1") is None


def _is_usable_evr_token(text: str) -> bool:
    return "MACRO" not in text and text not in {"unknown", "None"}


def _build_evr(epoch: str, ver: str, rel: str | None) -> str:
    return f"{epoch}{ver}{f'-{rel}' if rel else ''}"


_EVR_PART = st.from_regex(r"[0-9]{1,2}(\.[0-9A-Za-z~^]{1,3}){0,2}", fullmatch=True).filter(
    _is_usable_evr_token
)
_EVR_STRATEGY = st.builds(
    _build_evr,
    st.sampled_from(["", "0:", "1:", "2:", ":"]),
    _EVR_PART,
    st.one_of(st.none(), _EVR_PART),
)
_OP_STRATEGY = st.sampled_from([None, "<", ">", "=", "<=", ">="])


@pytest.mark.skipif(_RPM is None, reason="requires python3-rpm native bindings on Linux")
@given(
    p_op=_OP_STRATEGY,
    p_evr=_EVR_STRATEGY,
    r_op=_OP_STRATEGY,
    r_evr=_EVR_STRATEGY,
)
def test_evr_overlap_matches_native_librpm_dssingle(
    p_op: str | None,
    p_evr: str,
    r_op: str | None,
    r_evr: str,
) -> None:
    flag_map = {
        None: _RPM.RPMSENSE_ANY,
        "<": _RPM.RPMSENSE_LESS,
        ">": _RPM.RPMSENSE_GREATER,
        "=": _RPM.RPMSENSE_EQUAL,
        "<=": _RPM.RPMSENSE_LESS | _RPM.RPMSENSE_EQUAL,
        ">=": _RPM.RPMSENSE_GREATER | _RPM.RPMSENSE_EQUAL,
    }
    prov_c = None if p_op is None else f"{p_op} {p_evr}"
    req_c = None if r_op is None else f"{r_op} {r_evr}"
    p_ver = "" if p_op is None else p_evr
    r_ver = "" if r_op is None else r_evr
    ds_p = _RPM.dsSingle(_RPM.RPMTAG_PROVIDENAME, "cap", p_ver, flag_map[p_op])
    ds_r = _RPM.dsSingle(_RPM.RPMTAG_REQUIRENAME, "cap", r_ver, flag_map[r_op])
    assert rpm_constraints_satisfy(prov_c, req_c) is bool(ds_p.Compare(ds_r))


def test_evidence_boundaries_classify_rich_macro_and_file_deps_as_unknown() -> None:
    rich = evaluate_single_requirement(
        DeclaredRequirement("requires_run", "(foo >= 1.0 if bar)"),
        (),
    )
    assert isinstance(rich, UnknownRequirement)
    assert "boolean or rich" in rich.reason

    macro_cap = evaluate_single_requirement(
        DeclaredRequirement("requires_build", "pkgconfig(%{mod})"),
        (),
    )
    assert isinstance(macro_cap, UnknownRequirement)
    assert isinstance(
        evaluate_single_requirement(DeclaredRequirement("requires_build", "%module"), ()),
        UnknownRequirement,
    )

    unmatched_file = evaluate_single_requirement(
        DeclaredRequirement("requires_run", "/bin/sh"),
        (),
    )
    assert isinstance(unmatched_file, UnknownRequirement)
    assert "file path" in unmatched_file.reason

    explicit_file = evaluate_single_requirement(
        DeclaredRequirement("requires_run", "/bin/sh"),
        (ProvidedCapability("bash", None),),
    )
    assert explicit_file is None

    unobserved = evaluate_single_requirement(
        DeclaredRequirement("requires_run", "libplasma", ">= %{lookout_buildroot_evr}"),
        (ProvidedCapability("libplasma", "= 99.0"),),
    )
    assert isinstance(unobserved, UnknownRequirement) and "buildroot" in unobserved.reason

    unusable_prov = evaluate_single_requirement(
        DeclaredRequirement("requires_run", "libfoo", ">= 2.0"),
        (ProvidedCapability("libfoo", "= %{ver}"),),
    )
    assert isinstance(unusable_prov, UnknownRequirement)

    unmet = evaluate_single_requirement(
        DeclaredRequirement("requires_run", "libfoo", ">= 2.0"),
        (ProvidedCapability("libfoo", "= 1.4"),),
    )
    assert unmet == UnmetRequirement(
        "requires_run",
        "libfoo",
        ">= 2.0",
        ("libfoo (= 1.4)",),
    )


def test_retained_provider_cannot_prove_a_match_or_overrule_a_confirmed_provider() -> None:
    req = DeclaredRequirement("requires_run", "liba", ">= 2")
    old = ProvidedCapability("old", "= 2", confirmed=False)
    current = ProvidedCapability("new", "= 2")
    wrong = ProvidedCapability("other", "= 1")
    result = evaluate_single_requirement(req, (old, wrong))
    assert isinstance(result, UnknownRequirement)
    assert "not confirmed" in result.reason
    assert evaluate_single_requirement(req, (old, current)) is None
    assert evaluate_single_requirement(req, (current, old)) is None


def test_target_without_declarations_is_not_a_success_or_a_failed_parse() -> None:
    targets = {k: BuildTarget(k, k, k, "riscv64") for k in ("rva20", "rva23")}
    fact = evaluate_package_requires(
        "demo", "abc", targets, {"rva20": ("ok", None), "rva23": ("error", "failed")}, {}, {}
    )
    assert fact.targets["rva20"].status == "not_applicable"
    assert fact.targets["rva23"].status == fact.fact_state == "unknown"


def test_package_aggregation_isolates_same_arch_targets_and_codec_validates_identity() -> None:
    targets = {
        "rva23": BuildTarget("rva23", "RVA23", "rva23", "riscv64"),
        "rva20": BuildTarget("rva20", "RVA20", "rva20", "riscv64"),
        "x86_64": BuildTarget("x86_64", "x86_64", "x86_64", "x86_64"),
    }
    fact = evaluate_package_requires(
        "demo",
        "c0ffee",
        targets,
        {"rva23": ("ok", None), "rva20": ("ok", None), "x86_64": ("not_applicable", None)},
        {
            "rva23": (DeclaredRequirement("requires_run", "cap", ">= 2"),),
            "rva20": (DeclaredRequirement("requires_run", "cap", ">= 2"),),
        },
        {
            "rva23": {"cap": (ProvidedCapability("liba", "= 2"),)},
            "rva20": {"cap": (ProvidedCapability("liba", "= 1"),)},
        },
    )
    assert fact.fact_state == "conflict"
    assert fact.targets["rva23"].status == "satisfied"
    assert fact.targets["rva20"].status == "conflict"
    assert fact.targets["x86_64"].status == "not_applicable"

    encoded = encode_requires_fact(fact)
    assert decode_requires_fact(encoded, expected_name="demo") == fact
    with pytest.raises(ValueError, match="^invalid RequiresFact JSON$") as error:
        decode_requires_fact('{"unknown":"fixture-only",' + encoded[1:])
    assert error.value.__context__ is None
    with pytest.raises(ValueError, match="does not match"):
        decode_requires_fact(encoded, expected_name="other")
    with pytest.raises(ValueError, match="mismatches"):
        RequiresFact(
            name="demo",
            fact_state="unknown",
            spec_commit=None,
            targets={"rva23": TargetRequiresSummary("rva20", "riscv64", "unknown")},
        )
    assert describe_requires_state("satisfied").kind == "ok"
    assert describe_requires_state("conflict").kind == "warn"
    assert describe_requires_state("unmet").kind == "neutral"
    assert describe_requires_state("unexpected").text == "Unknown"


def test_version_conflict_survives_truncated_spec_gaps() -> None:
    cap = MAX_RECORDED_ISSUES_PER_TARGET
    requirements = [DeclaredRequirement("requires_run", f"auto{i}") for i in range(cap)]
    requirements.append(DeclaredRequirement("requires_build", "api", ">= 2"))
    target = BuildTarget("rva23", "RVA23", "rva23", "riscv64")
    missing = evaluate_target_requires(target, "ok", requirements, {})
    conflict = evaluate_target_requires(
        target, "ok", requirements, {"api": [ProvidedCapability("lib", "= 1")]}
    )
    assert missing.status == "unmet" and conflict.status == "conflict"
    assert missing.unmet_count == conflict.unmet_count == cap + 1
    assert len(conflict.unmet) == cap
    assert conflict.unmet[0].candidate_providers == ("lib (= 1)",)
