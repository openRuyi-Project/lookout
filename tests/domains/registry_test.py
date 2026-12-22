# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Fixture-only registry checks, including missing scopes and normalized version collisions."""

import json
from dataclasses import replace
from typing import Any

import pytest

from lookout.domains.monitoring.models import FetchError, Subject
from lookout.domains.monitoring.registry import check


class Responses(dict[str, bytes]):
    def __init__(self) -> None:
        super().__init__()
        self.calls: list[str] = []

    def __call__(self, url: str, *, body: dict[str, Any] | None = None, ttl: int = 21600) -> bytes:
        assert body is None
        self.calls.append(url)
        if url not in self:
            raise FetchError("transport")
        return self[url]


def _states(s: Subject, fetch: Responses) -> dict[str, str]:
    return {finding.domain: finding.state for finding in check(s, fetch)}


_CURRENT = "https://pypi.org/pypi/my-lib/1.0/json"
_NEXT = "https://pypi.org/pypi/my-lib/2.0/json"
_PYPI = Subject(
    "distro-example",
    "1.0",
    "PyPI",
    "my-lib",
    "2.0",
    "https://files.pythonhosted.org/packages/source/m/my-lib/my_lib-1.0.tar.gz",
)
_INDEX = "https://index.crates.io/3/s/syn"
_API = "https://crates.io/api/v1/crates/syn"
_RUST = Subject(
    "rust-syn-2",
    "2.0.0",
    "crates.io",
    "syn",
    "2.0.1",
    versions={"compiler": "1.79.9"},
    mappings={"rust": "compiler"},
)


def _release(version: str, expression: str, name: str = "My_lib") -> bytes:
    return json.dumps(
        {
            "info": {
                "name": name,
                "version": version,
                "license_expression": expression,
                "yanked": False,
            },
            "urls": [
                {"filename": "my_lib-1.0.tar.gz", "yanked": True},
                {"filename": "my_lib-1.0-py3-none-any.whl", "yanked": False},
            ],
        }
    ).encode()


def test_pypi_follows_source_file_and_reuses_current_for_upgrade() -> None:
    fetch = Responses()
    fetch[_CURRENT] = _release("1.0.0", "MIT OR Apache-2.0")
    fetch[_NEXT] = _release("2.0", "Apache-2.0 OR MIT")
    assert _states(_PYPI, fetch) == {"yanked": "yanked", "license": "same"}
    assert fetch.calls == [_CURRENT, _NEXT]
    assert _states(replace(_PYPI, source_url=None, candidate=None), fetch) == {"yanked": "unknown"}
    assert fetch.calls == [_CURRENT, _NEXT]


@pytest.mark.parametrize("bad", [None, _release("2.0", "ISC", "unrelated"), _release("2.1", "ISC")])
def test_candidate_failure_does_not_hide_withdrawn_source(bad: bytes | None) -> None:
    fetch = Responses()
    fetch[_CURRENT] = _release("1.0", "MIT")
    if bad is not None:
        fetch[_NEXT] = bad
    assert _states(_PYPI, fetch) == {"yanked": "yanked", "license": "error"}


def test_no_request_for_local_version_or_disabled_domains() -> None:
    fetch = Responses()
    assert not check(replace(_PYPI, version="1.0+local.1"), fetch)
    assert not check(replace(_PYPI, disabled=frozenset({"yanked", "license"})), fetch)
    assert not check(replace(_RUST, disabled=frozenset({"toolchain", "license", "yanked"})), fetch)
    assert not fetch.calls


def _index(*candidates: str) -> bytes:
    return b"\n".join(
        json.dumps(
            {"name": "syn", "vers": v, "yanked": v == "2.0.0", "rust_version": "1.80"}
        ).encode()
        for v in ("2.0.0", *candidates)
    )


def test_rust_untracked_current_has_its_own_withdrawal_status() -> None:
    fetch = Responses()
    fetch[_INDEX] = _index("2.0.1")
    assert _states(replace(_RUST, candidate=None), fetch) == {"yanked": "yanked"}
    assert fetch.calls == [_INDEX]
    assert _states(replace(_RUST, version="2.0.0-rc.1", candidate=None), fetch) == {
        "yanked": "unknown"
    }


def test_rust_single_build_suffix_identifies_the_same_candidate_for_both_checks() -> None:
    fetch = Responses()
    fetch[_INDEX] = _index("2.0.1+build", "3.0.0")
    fetch[_API] = json.dumps(
        {
            "versions": [
                {"crate": "syn", "num": "2.0.0", "license": "MIT/Apache-2.0", "yanked": False},
                {"crate": "syn", "num": "2.0.1+build", "license": "Apache-2.0", "yanked": False},
            ]
        }
    ).encode()
    assert _states(_RUST, fetch) == {
        "yanked": "yanked",
        "toolchain": "blocked",
        "license": "changed",
    }
    assert fetch.calls == [_INDEX, _API]


@pytest.mark.parametrize(
    ("candidates", "compiler", "expected"),
    [
        (("2.0.1+build", "3.0.0"), "1.80.0", "compatible"),
        (("2.0.1+build", "3.0.0"), "1.79.9", "blocked"),
        (("2.0.1+build", "3.0.0"), None, "unknown"),
        (("2.0.1+a", "2.0.1+b"), "1.79.9", "unknown"),
        (("3.0.0",), "1.79.9", "unknown"),
        (("2.0.1", "2.0.1+a", "2.0.1+b"), "1.79.9", "unknown"),
    ],
)
def test_rust_msrv_uses_only_selected_release_and_branch_compiler(
    candidates: tuple[str, ...], compiler: str | None, expected: str
) -> None:
    fetch = Responses()
    fetch[_INDEX] = _index(*candidates)
    active = replace(
        _RUST,
        versions={"compiler": compiler} if compiler else {},
        disabled=frozenset({"license", "yanked"}),
    )
    (result,) = check(active, fetch)
    assert (result.domain, result.state) == ("toolchain", expected)
    if expected == "blocked":
        assert result.providers == (("compiler", compiler),)
        assert result.bindings_current(active.mappings)
        assert not result.bindings_current({"rust": "different"})
        assert not replace(result, bindings=None).bindings_current(active.mappings)
    assert fetch.calls == [_INDEX]


@pytest.mark.parametrize(
    ("yanked_field", "expected_toolchain", "expected_license"),
    [
        ({"yanked": False}, "blocked", "changed"),
        ({"yanked": True}, "unknown", "unknown"),
        ({"yanked": None}, "unknown", "unknown"),
        ({"yanked": 0}, "unknown", "unknown"),
        ({}, "unknown", "unknown"),
    ],
)
def test_withdrawn_or_unverified_candidate_does_not_assert_msrv_block(
    yanked_field: dict[str, object], expected_toolchain: str, expected_license: str
) -> None:
    fetch = Responses()
    fetch[_INDEX] = b"\n".join(
        [
            json.dumps({"name": "syn", "vers": "2.0.0", "yanked": True}).encode(),
            json.dumps(
                {"name": "syn", "vers": "2.0.1", "rust_version": "1.90", **yanked_field}
            ).encode(),
        ]
    )
    fetch[_API] = json.dumps(
        {
            "versions": [
                {"crate": "syn", "num": "2.0.0", "license": "MIT", "yanked": True},
                {"crate": "syn", "num": "2.0.1", "license": "GPL-3.0-only", **yanked_field},
            ]
        }
    ).encode()
    subject = replace(_RUST, versions={"compiler": "1.75.0"})
    assert _states(subject, fetch) == {
        "yanked": "yanked",
        "toolchain": expected_toolchain,
        "license": expected_license,
    }


def test_withdrawn_pypi_candidate_does_not_assert_license_change() -> None:
    fetch = Responses()
    fetch[_CURRENT] = _release("1.0", "MIT")
    for info_extra, urls in (
        ({"yanked": False}, []),
        ({"yanked": True}, [{"filename": "my_lib-2.0.tar.gz", "yanked": False}]),
        ({}, [{"filename": "my_lib-2.0.tar.gz", "yanked": True}]),
        ({}, [{"filename": "my_lib-2.0.tar.gz", "yanked": False}]),
    ):
        fetch[_NEXT] = json.dumps(
            {
                "info": {
                    "name": "My_lib",
                    "version": "2.0",
                    "license": "GPL-3.0-only",
                    **info_extra,
                },
                "urls": urls,
            }
        ).encode()
        active = info_extra.get("yanked") is False or (
            "yanked" not in info_extra and any(u["yanked"] is False for u in urls)
        )
        assert _states(_PYPI, fetch)["license"] == ("changed" if active else "unknown")


def test_missing_or_invalid_response_cannot_clear_a_signal() -> None:
    fetch = Responses()
    fetch[_INDEX] = b'{"name":"other","vers":"2.0.0","yanked":false}'
    assert _states(_RUST, fetch) == {"yanked": "error", "license": "error", "toolchain": "error"}
    fetch[_CURRENT] = _release("1.0", "A custom license")
    fetch[_NEXT] = _release("2.0", "MIT")
    assert _states(_PYPI, fetch)["license"] == "unknown"


@pytest.mark.parametrize(
    ("current", "state", "expected"),
    [
        ("0.0.1", "untracked", "0.0.10+build.1 is on a new Cargo line"),
        ("0.0.1", "current", "0.0.10+build.1 is on a new Cargo line"),
        ("0.0.2-rc.1", "untracked", "0.0.2 is the stable release"),
        ("0.0.3-rc.1", "untracked", None),  # A different final is not this preview's final.
        ("0.0.1", "not_applicable", None),
        ("0.0.1", None, None),  # No corroborated Source0.
        ("1.2.1", "untracked", "1.2.3 is a newer stable release"),
        ("1.2.1", "current", None),
    ],
)
def test_release_review_is_not_an_upgrade(
    current: str, state: str | None, expected: str | None,
) -> None:
    fetch = Responses()
    versions = {"0.0.10+build.1", "0.0.9", "0.0.2", "3.0.0-alpha.1", "4.0.0", current}
    if current.startswith("1."):
        versions.add("1.2.3")
    fetch[_INDEX] = b"\n".join(
        json.dumps({"name": "syn", "vers": v, "yanked": v == "4.0.0"}).encode()
        for v in sorted(versions)
    )
    source = replace(_RUST, version=current, candidate=None)
    (fact,) = check(source, fetch, comparison_state=state)
    assert (fact.domain, fact.state, fetch.calls) == ("yanked", "available", [_INDEX])
    if expected:
        assert len(fact.details) == 1 and fact.details[0].startswith(f"Release review: {expected}")
    else:
        assert not fact.details


@pytest.mark.parametrize("withdrawn", [True, False, None, 1])
def test_only_confirmed_withdrawal_disambiguates_an_upgrade(withdrawn: object) -> None:
    fetch = Responses()
    fetch[_INDEX] = _index("2.0.1+a") + b"\n" + json.dumps(
        {"name": "syn", "vers": "2.0.1+b", "yanked": withdrawn}
    ).encode()
    fetch[_API] = json.dumps({"versions": [
        {"crate": "syn", "num": "2.0.0", "license": "MIT", "yanked": True},
        {"crate": "syn", "num": "2.0.1+a", "license": "ISC", "yanked": False},
        {"crate": "syn", "num": "2.0.1+b", "license": "MIT", "yanked": withdrawn},
    ]}).encode()
    assert _states(_RUST, fetch) == {
        "yanked": "yanked",
        "toolchain": "blocked" if withdrawn is True else "unknown",
        "license": "changed" if withdrawn is True else "unknown",
    }


@pytest.mark.parametrize("other", ["2.0.1+b", "2.0.1"])
def test_ambiguous_sibling_hides_only_review(other: str) -> None:
    fetch = Responses()
    fetch[_INDEX] = _index("2.0.1+a", other)
    (fact,) = check(replace(_RUST, candidate=None), fetch, comparison_state="untracked")
    assert (fact.state, fact.details) == ("yanked", ())
