# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""RPM SPEC domain models and JSON codecs."""

from lookout.domains.rpm_spec.models import (
    LOCKFILE_NAMES,
    SPEC_DOMAIN_ID,
    CheckSectionState,
    SpecChangelogEntry,
    SpecFact,
    SpecFactState,
    SpecFileRef,
    SpecTargetStatus,
    TargetSpecSummary,
    decode_spec_fact,
    detect_bundling_signals,
    encode_spec_fact,
    extract_cve_ids,
    extract_patch_header_cves,
    extract_spec_changelog_cves,
    is_usable_rpm_version,
)

__all__ = [
    "CheckSectionState",
    "LOCKFILE_NAMES",
    "SPEC_DOMAIN_ID",
    "SpecChangelogEntry",
    "SpecFact",
    "SpecFactState",
    "SpecFileRef",
    "SpecTargetStatus",
    "TargetSpecSummary",
    "decode_spec_fact",
    "detect_bundling_signals",
    "encode_spec_fact",
    "extract_cve_ids",
    "extract_patch_header_cves",
    "extract_spec_changelog_cves",
    "is_usable_rpm_version",
]
