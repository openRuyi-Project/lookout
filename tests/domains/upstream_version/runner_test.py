# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Boundary checks for provider selection and partial batch output."""

import sys
from pathlib import Path

import pytest

from lookout.config import VersionTrack
from lookout.domains.upstream_version.collector._nvchecker import (
    NvcheckerRunner,
    VersionCollectError,
    parse_nvchecker_events,
)

_TRACKS = {k: VersionTrack(k, "pypi", {"pypi": k}) for k in ("first", "second")}


def test_reject_unsupported_input_before_launch(tmp_path: Path) -> None:
    runner = NvcheckerRunner(nvchecker_bin=str(tmp_path / "never-run"))
    rejected = runner.probe_tracks(
        {
            "unknown": VersionTrack("unknown", "unknown_plugin", {}),
            "local": VersionTrack("local", "git", {"git": "file:///tmp/data"}),
            "url": VersionTrack("url", "regex", {"url": "https://user@example.org"}),
        },
        track_options={},
    )
    assert len(rejected) == 3 and all(item.error for item in rejected.values())
    with pytest.raises(VersionCollectError, match="global option"):
        runner.probe_tracks(_TRACKS, track_options={"max_concurrency": False})


def test_output_budget_preserves_complete_sibling_in_the_same_write(tmp_path: Path) -> None:
    first = b'{"name":"first","event":"updated","version":"3"}\n'
    stub = tmp_path / "nvchecker"
    stub.write_text(
        f"#!{sys.executable}\nimport os\nos.write(1, {first!r} + b'x' * 512)\n",
        encoding="utf-8",
    )
    stub.chmod(0o700)
    result = NvcheckerRunner(nvchecker_bin=str(stub), max_stdout_bytes=len(first)).probe_tracks(
        _TRACKS, track_options={}
    )
    assert result["first"].evidence and result["first"].evidence.version == "3"
    assert result["second"].error == "nvchecker output exceeded byte budget"


def test_broken_utf8_does_not_become_a_version_or_discard_a_sibling() -> None:
    result = parse_nvchecker_events(
        b'{"name":"first","event":"updated","version":"3\xff"}\n'
        + b'{"name":"second","event":"updated","version":"4"}\n',
        _TRACKS,
    )
    assert result["first"].error
    assert result["second"].evidence and result["second"].evidence.version == "4"
