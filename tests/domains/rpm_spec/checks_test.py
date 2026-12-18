# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Inactive checks require a causal, target-local restoration, not just a missing body."""

from dataclasses import replace

import pytest

from lookout.domains.rpm_spec.models import DisabledCheck
from lookout.kernel.sandbox import SpecEvalRequest, SpecEvalResult
from tests.domains.rpm_spec.conftest import SpecTestEnv, fixture_spec_bytes


@pytest.mark.parametrize(
    ("directive", "edit", "option"),
    [
        (b"%check", b"%check -a", None),
        (b"%bcond tests 0", b"%bcond tests 1", "tests"),
        (b"%bcond_with check", b"%bcond check 1", "check"),
        (b"%check -a", None, None),
        (b"%check\n%check", None, None),
        (b"%bcond tests 0\n%bcond_with check", None, None),
        (b"# %check", None, None),
    ],
)
def test_disabled_check_provenance(
    spec_env: SpecTestEnv,
    monkeypatch: pytest.MonkeyPatch,
    directive: bytes,
    edit: bytes | None,
    option: str | None,
) -> None:
    spec = b"Name: demo\n" + directive + b"\n# skip\n"
    spec_env.configure(macro_packages=("demo",))
    spec_env.write_files(
        {
            "SPECS/demo/demo.spec": spec,
            "SPECS/demo/macros.demo": b"%buildsystem_demo_check() make check\n",
        }
    )
    spec_env.commit("Add target-specific checks")
    evaluate = spec_env.pool.evaluate
    requests: list[bytes] = []

    def replay(request: SpecEvalRequest) -> SpecEvalResult:
        requests.append(request.spec_bytes)
        probe = request.spec_bytes != spec
        state = "nonempty" if probe else "comments"
        base = {"name": "demo", "buildsystem": "demo", "check_state": state}
        # This switch changes the x86 package identity; its restored test is not proof.
        x86 = dict(base, version="2" if probe else "1.0.0")
        blob = fixture_spec_bytes({"default": base, "by_arch": {"x86_64": x86}})
        return evaluate(replace(request, spec_bytes=blob))

    monkeypatch.setattr(spec_env.pool, "evaluate", replay)
    assert spec_env.collect(now=110).evaluated_packages == 1
    assert spec_env.collect(now=111).evaluated_packages == 0
    assert requests == ([spec] if edit is None else [spec, spec.replace(directive, edit)])
    targets = spec_env.fact("demo").targets
    assert targets["x86_64"].disabled_by is None
    assert targets["x86_64"].version == "1.0.0"
    assert targets["rva23"].disabled_by == (DisabledCheck(2, option) if edit else None)
    assert targets["rva23"].check_state == "comments"


def test_missing_provider_and_failed_restoration_are_not_evidence(
    spec_env: SpecTestEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec_env.configure(macro_packages=("demo",))
    spec_env.write_files(
        {
            "SPECS/demo/demo.spec": b"%check\n",
            "SPECS/demo/macros.aaa-demo": b"%buildsystem_demo_check() %nil\n",
        }
    )
    spec_env.commit("Only a bootstrap check available")
    evaluate = spec_env.pool.evaluate
    requests: list[bytes] = []

    def replay(request: SpecEvalRequest) -> SpecEvalResult:
        requests.append(request.spec_bytes)
        state = {"name": "demo", "buildsystem": "demo", "check_state": "empty"}
        if request.spec_bytes == b"%check -a\n":
            state = {"fail": "probe failed"}
        return evaluate(replace(request, spec_bytes=fixture_spec_bytes({"default": state})))

    monkeypatch.setattr(spec_env.pool, "evaluate", replay)
    spec_env.collect(now=110)
    assert requests == [b"%check\n"]
    spec_env.write_files({"SPECS/demo/macros.demo": b"%buildsystem_demo_check() make test\n"})
    spec_env.commit("Supply final stage")
    assert spec_env.collect(now=111).failed_packages == 0
    assert requests == [b"%check\n", b"%check\n", b"%check -a\n"]
    assert all(
        t.status == "ok" and t.disabled_by is None for t in spec_env.fact("demo").targets.values()
    )
