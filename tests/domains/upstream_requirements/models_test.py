# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Unit tests for PyPI upstream requirement parsing, PEP 508 isolation, and upgrade verdicts."""

import pytest

from lookout.config import BuildTarget, DependencyConfig
from lookout.domains.upstream_requirements.models import (
    UpstreamReleaseRequirements,
    build_target_pep508_env,
    decode_release_requirements,
    decode_upstream_requirements_fact,
    describe_upstream_requirements_state,
    encode_release_requirements,
    encode_upstream_requirements_fact,
    evaluate_pep508_marker,
    evaluate_upstream_requirements,
    parse_pypi_release_metadata,
)

_TARGETS = {
    "rva23": BuildTarget("rva23", "RVA23", "rva23", "riscv64"),
    "rva20": BuildTarget("rva20", "RVA20", "rva20", "riscv64"),
    "x86_64": BuildTarget("x86_64", "x86_64", "x86_64", "x86_64"),
}
_BASE_ENV = {
    "sys_platform": "linux",
    "os_name": "posix",
    "platform_system": "Linux",
    "implementation_name": "cpython",
    "platform_python_implementation": "CPython",
}


def test_evaluate_pep508_marker_never_leaks_host_environment() -> None:
    linux_only = {**_BASE_ENV, "extra": ""}
    assert evaluate_pep508_marker('platform_machine == "x86_64"', linux_only) is None
    assert evaluate_pep508_marker('python_version >= "3.13"', linux_only) is None
    assert evaluate_pep508_marker('extra == "test"', linux_only) is False
    assert evaluate_pep508_marker('extra == "test" or sys_platform == "linux"', linux_only) is True

    rv_env = build_target_pep508_env(_BASE_ENV, "riscv64", "3.12.7")
    x86_env = build_target_pep508_env(_BASE_ENV, "x86_64", "3.12.7")
    assert evaluate_pep508_marker('platform_machine == "x86_64"', rv_env) is False
    assert evaluate_pep508_marker('platform_machine == "x86_64"', x86_env) is True
    assert evaluate_pep508_marker('python_version >= "3.12"', rv_env) is True


def test_parse_pypi_release_metadata_handles_empty_direct_url_and_duplicates() -> None:
    empty_ok = parse_pypi_release_metadata(
        "demo", "1.0", {"requires_python": None, "requires_dist": []}
    )
    assert empty_ok.status == "ok" and empty_ok.clauses == ()

    omitted = parse_pypi_release_metadata(
        "demo", "1.0", {"requires_python": None, "requires_dist": None}
    )
    assert omitted.status == "unsupported"

    direct_url = parse_pypi_release_metadata(
        "demo", "1.0", {"requires_dist": ["foo @ https://example.invalid/foo.whl"]}
    )
    assert direct_url.status == "unsupported"

    merged = parse_pypi_release_metadata(
        "demo",
        "2.0",
        {
            "requires_python": ">=3.10",
            "requires_dist": [
                "Torch>=2.0",
                "torch<3.0",
                'x86only>=1.0; platform_machine == "x86_64"',
            ],
        },
    )
    assert merged.status == "ok"
    assert len(merged.clauses) == 3
    by_dep = {c.dependency: c for c in merged.clauses}
    assert by_dep["pypi.torch"].specifier == "<3.0,>=2.0"
    assert (
        decode_release_requirements(
            encode_release_requirements(merged), expected_name="demo", expected_version="2.0"
        )
        == merged
    )


@pytest.mark.parametrize(
    ("cur_req", "tgt_req", "expected_state"),
    [
        (">=2.0", ">=2.0", "compatible"),
        (">=2.0", ">=3.0", "blocked"),
        (">=3.0", ">=3.0", "existing_gap"),
        (">=3.0", ">=2.0", "clears_gap"),
        # Missing declarations cannot prove that a gap is new or that it disappeared.
        (None, ">=3.0", "unknown"),
        (">=3.0", None, "unknown"),
        (">=2.0", None, "unknown"),
        (None, None, "unknown"),
    ],
)
def test_upgrade_impact_state_matrix_and_target_scoped_markers(
    cur_req: str | None,
    tgt_req: str | None,
    expected_state: str,
) -> None:
    deps = DependencyConfig(
        packages={"python": "python", "pypi.torch": "python-torch"},
        pep508_environment=_BASE_ENV,
    )

    def release(version: str, spec: str | None) -> UpstreamReleaseRequirements | None:
        if spec is None:
            return None
        requires = [f"torch{spec}"]
        if version == "2.0":
            requires.append('x86dep>=9.0; platform_machine == "x86_64"')
        return parse_pypi_release_metadata("demo", version, {"requires_dist": requires})

    fact = evaluate_upstream_requirements(
        "python-demo",
        "c1",
        ecosystem="PyPI",
        upstream_name="demo",
        current_version="1.0",
        target_version="2.0",
        current_release=release("1.0", cur_req),
        target_release=release("2.0", tgt_req),
        stream_targets=_TARGETS,
        dependencies=deps,
        stream_packages={"python": "3.12.7", "python-torch": "2.4.0", "python-x86dep": "9.1.0"},
        pypi_owners={"x86dep": ("python-x86dep",)},
    )
    assert fact.fact_state == expected_state
    assert fact.current.status == ("ok" if cur_req else "error")
    assert fact.upgrade.status == ("ok" if tgt_req else "error")
    if tgt_req:
        x86_targets = {tid for dep, tid in fact.upgrade.pairs("satisfied") if dep == "pypi.x86dep"}
        assert x86_targets == {"x86_64"}
    encoded = encode_upstream_requirements_fact(fact)
    assert decode_upstream_requirements_fact(encoded, expected_name="python-demo") == fact
    assert describe_upstream_requirements_state(expected_state).text
    assert describe_upstream_requirements_state("other").text == "Unknown"
