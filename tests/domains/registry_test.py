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


def test_rust_candidate_and_observed_compiler_are_branch_scoped() -> None:
    fetch = Responses()
    fetch[_INDEX] = _index("2.0.1+build", "3.0.0")
    fetch[_API] = json.dumps(
        {
            "versions": [
                {"crate": "syn", "num": "2.0.0", "license": "MIT/Apache-2.0"},
                {"crate": "syn", "num": "2.0.1+build", "license": "Apache-2.0"},
            ]
        }
    ).encode()
    assert _states(_RUST, fetch) == {
        "yanked": "yanked",
        "toolchain": "blocked",
        "license": "changed",
    }
    assert fetch.calls == [_INDEX, _API]
    active = replace(_RUST, disabled=frozenset({"license", "yanked"}))
    assert _states(replace(active, versions={"compiler": "1.80.0"}), fetch) == {
        "toolchain": "compatible"
    }
    assert _states(replace(active, versions={}), fetch) == {"toolchain": "unknown"}
    fetch[_INDEX] = _index("2.0.1+a", "2.0.1+b")
    assert _states(active, fetch) == {"toolchain": "unknown"}


@pytest.mark.parametrize(
    ("yanked_field", "expected_toolchain"),
    [
        ({"yanked": False}, "blocked"),
        ({"yanked": True}, "unknown"),
        ({"yanked": None}, "unknown"),
        ({"yanked": 0}, "unknown"),
        ({}, "unknown"),
    ],
)
def test_withdrawn_or_unverified_candidate_does_not_assert_msrv_block(
    yanked_field: dict[str, object], expected_toolchain: str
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
    subject = replace(
        _RUST,
        versions={"compiler": "1.75.0"},
        disabled=frozenset({"license"}),
    )
    assert _states(subject, fetch) == {
        "yanked": "yanked",
        "toolchain": expected_toolchain,
    }


def test_missing_or_invalid_response_cannot_clear_a_signal() -> None:
    fetch = Responses()
    fetch[_INDEX] = b'{"name":"other","vers":"2.0.0","yanked":false}'
    assert _states(_RUST, fetch) == {"yanked": "error", "license": "error", "toolchain": "error"}
    fetch[_CURRENT] = _release("1.0", "A custom license")
    fetch[_NEXT] = _release("2.0", "MIT")
    assert _states(_PYPI, fetch)["license"] == "unknown"
