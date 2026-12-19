# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Negative provenance and incomplete evidence remain visible in the offline report."""

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from scripts.evidence_review import review

_CASE = {"stream_id": "creek", "package": "demo", "advisory": "TEST-1"}
_STAMP = {"ref": "evidence:123", "at": "2026-01-01T00:00:00Z"}


def _json(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_delivery_is_not_installation_or_use(tmp_path: Path) -> None:
    target = {
        "prepared": _STAMP | {"prepared_sha256": "a" * 64, "fix_review": "present"},
        "published": _STAMP | {"nevra": "demo-1-1.x86_64", "rpm_sha256": "b" * 64},
        "hosts": {
            "old-process": _STAMP | {
                "installed_rpm_sha256": "b" * 64, "loaded_from_rpm_sha256": "c" * 64,
            },
            "no-inventory": _STAMP | {"prerequisite": "met"},
        },
    }
    case = _json(tmp_path / "case", _CASE | {"targets": {"x86_64": target}})
    detail = {
        "stream_id": "creek", "item": {"stream_id": "creek", "name": "demo"},
        "revision": 7, "targets": [{"target_id": "x86_64"}, {"target_id": "rva23"}],
        "obs_build": {"fact_state": "succeeded"},
    }
    data = review(case, _json(tmp_path / "detail", detail), [])
    assert data["lookout_revision"] == 7 and data["impact"] == "not_assessed"
    assert data["links"]["rva23"] == {"prepared_to_published": "unknown", "hosts": {}}
    assert data["links"]["x86_64"]["prepared_to_published"] == "unknown"
    hosts = data["links"]["x86_64"]["hosts"]
    assert hosts["old-process"] == {
        "published_to_installed": "same", "installed_to_loaded": "different",
        "published_to_loaded": "different",
    }
    assert set(hosts["no-inventory"].values()) == {"unknown"}
    for change in ({"stream_id": "other"}, {"targets": [{"target_id": "rva23"}]}):
        with pytest.raises(ValueError):
            review(case, _json(tmp_path / "detail", detail | change), [])


def test_independent_nested_sbom_and_ambiguous_absence(tmp_path: Path) -> None:
    purl = "pkg:npm/demo@1.2.3"
    case = _json(tmp_path / "case", _CASE | {"package": None, "component_purl": purl})
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5"}
    component = {"type": "library", "name": "demo", "purl": purl}
    app = {"type": "application", "name": "app", "components": [component]}
    inventories = [
        _json(tmp_path / "image", bom | {"components": [app]}),
        _json(tmp_path / "ci", bom | {"components": [component | {"purl": purl + "0"}]}),
    ]
    data = review(case, None, inventories)
    assert data["links"] == {}
    image, ci = data["inventories"]
    assert (image["state"], image["without_purl"], image["matches"]) == ("identifier_seen", 1, 1)
    assert ci["state"] == "unknown" and ci["sha256"] != image["sha256"]


@pytest.mark.parametrize("stamp", [{}, {"at": "2026-01-01T00:00:00"}, {"ref": ""}])
def test_no_unattributed_installations(tmp_path: Path, stamp: dict[str, str]) -> None:
    host = ({} if not stamp else _STAMP | stamp) | {"installed_rpm_sha256": "c" * 64}
    case = _json(tmp_path / "case", _CASE | {"targets": {"rva23": {"hosts": {"one": host}}}})
    with pytest.raises(ValidationError):
        review(case, None, [])


def test_one_nevra_does_not_carry_a_review_between_builds(tmp_path: Path) -> None:
    target = {
        "prepared": _STAMP | {"prepared_sha256": "a" * 64, "fix_review": "present"},
        "published": _STAMP | {"nevra": "demo-1-1.riscv64", "rpm_sha256": "b" * 64},
    }
    for digest, expected in (("a" * 64, "same"), ("d" * 64, "different")):
        target["published"]["prepared_sha256"] = digest
        case = _json(tmp_path / "case", _CASE | {"targets": {"rva23": target}})
        data = review(case, None, [])
        assert data["links"]["rva23"]["prepared_to_published"] == expected
        assert data["impact"] == "not_assessed"
