# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Read-only HTTP API and server-rendered HTML delivery layer."""

from dataclasses import dataclass

PROBLEM_MEDIA_TYPE = "application/problem+json"


@dataclass(frozen=True, slots=True)
class ProblemDetails:
    """RFC 9457 Problem Details payload for structured HTTP error responses."""

    title: str
    status: int
    detail: str
    instance: str
    type: str = "about:blank"


PROBLEM_RESPONSE: dict[str, object] = {
    "model": ProblemDetails,
    "content": {PROBLEM_MEDIA_TYPE: {}},
}
