# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Compare supplied artifact identities offline. Equality is not a remediation verdict."""

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import AwareDatetime, BaseModel, Field, ValidationError

type Name = Annotated[str, Field(pattern=r"^\S(?:.*\S)?$")]
type Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class _Input(BaseModel, extra="forbid"):
    pass


class _Evidence(_Input):
    ref: Name
    at: AwareDatetime


class _Prepared(_Evidence):
    prepared_sha256: Digest
    fix_review: Literal["present", "absent", "unknown"]


class _Release(_Evidence):
    nevra: Name
    rpm_sha256: Digest
    prepared_sha256: Digest | None = None


class _Host(_Evidence):
    installed_rpm_sha256: Digest | None = None
    loaded_from_rpm_sha256: Digest | None = None
    prerequisite: Literal["met", "not_met", "unknown"] = "unknown"


class _Target(_Input):
    prepared: _Prepared | None = None
    published: _Release | None = None
    hosts: dict[Name, _Host] = Field(default_factory=dict[str, _Host])


class _Case(_Input):
    stream_id: Name
    package: Name | None
    advisory: Name
    targets: dict[Name, _Target] = Field(default_factory=dict[str, _Target])
    component_purl: Annotated[str, Field(pattern=r"^pkg:[^/\s]+/\S+$")] | None = None


# Projection only: neither the OBS result nor the advisory list proves delivery.
class _Package(BaseModel):
    name: Name
    stream_id: Name


class _Coordinate(BaseModel):
    target_id: Name


class _Detail(BaseModel):
    revision: int
    stream_id: Name
    item: _Package
    targets: list[_Coordinate]


class _Component(BaseModel):
    purl: str | None = None
    components: list[_Component] = Field(default_factory=list["_Component"])


class _Metadata(BaseModel):
    component: _Component | None = None


class _Bom(BaseModel):
    bomFormat: Literal["CycloneDX"]
    specVersion: Name
    components: list[_Component] = Field(default_factory=list[_Component])
    metadata: _Metadata | None = None


def _inspect_bom(path: Path, purl: str) -> dict[str, str | int]:
    raw = path.read_bytes()
    bom = _Bom.model_validate_json(raw, strict=True)
    stack = list(bom.components)
    if bom.metadata and bom.metadata.component:
        stack.append(bom.metadata.component)
    seen = missing = 0
    while stack:
        component = stack.pop()
        seen += component.purl == purl
        missing += not component.purl
        stack.extend(component.components)
    return {
        "file": path.name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "state": "identifier_seen" if seen else "unknown",
        "matches": seen,
        "without_purl": missing,
    }


def _compare(a: str | None, b: str | None) -> str:
    if not a or not b:
        return "unknown"
    return "same" if a == b else "different"


def _links(target: _Target) -> dict[str, Any]:
    rpm = target.published.rpm_sha256 if target.published else None
    return {
        "prepared_to_published": _compare(
            target.prepared.prepared_sha256 if target.prepared else None,
            target.published.prepared_sha256 if target.published else None,
        ),
        "hosts": {
            host: {
                "published_to_installed": _compare(rpm, h.installed_rpm_sha256),
                "installed_to_loaded": _compare(h.installed_rpm_sha256, h.loaded_from_rpm_sha256),
                "published_to_loaded": _compare(rpm, h.loaded_from_rpm_sha256),
            }
            for host, h in target.hosts.items()
        },
    }


def _align(case: _Case, path: Path) -> int:
    detail = _Detail.model_validate_json(path.read_bytes(), strict=True)
    if not (
        case.stream_id == detail.stream_id == detail.item.stream_id
        and case.package == detail.item.name
    ):
        raise ValueError("detail does not match the stream and package")
    ids = {t.target_id for t in detail.targets}
    if not ids or len(ids) != len(detail.targets) or not case.targets.keys() <= ids:
        raise ValueError("missing, duplicate or unexpected target identity")
    # Missing targets are evidence gaps, not permission to reuse a sibling's release.
    for target in detail.targets:
        case.targets.setdefault(target.target_id, _Target())
    return detail.revision


def review(case_file: Path, detail_file: Path | None, boms: list[Path]) -> dict[str, Any]:
    case = _Case.model_validate_json(case_file.read_bytes(), strict=True)
    if not case.package and (case.targets or detail_file or not boms):
        raise ValueError("package=null is only for standalone SBOM evidence")
    if bool(boms) != bool(case.component_purl):
        raise ValueError("supply component_purl and --bom together")

    revision = _align(case, detail_file) if detail_file else None
    if not (case.targets or boms):
        raise ValueError("provide at least one target, a package detail, or an inventory")
    return {
        "evidence": case.model_dump(mode="json"),
        "lookout_revision": revision,
        "links": {name: _links(target) for name, target in case.targets.items()},
        "inventories": [_inspect_bom(p, case.component_purl) for p in boms if case.component_purl],
        "impact": "not_assessed",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", type=Path)
    parser.add_argument("--detail", type=Path)
    parser.add_argument("--bom", type=Path, action="append", default=[])
    args = parser.parse_args()
    try:
        print(json.dumps(review(args.case, args.detail, args.bom), ensure_ascii=False))
    except ValidationError as exc:
        print(exc.errors(include_input=False, include_url=False)[0], file=sys.stderr)
        return 2
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
