# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Counterfactual %check evidence. Never publish metadata from an amended SPEC."""

import re
from collections.abc import Iterable, Iterator
from dataclasses import replace

from lookout.domains.rpm_spec.models import DisabledCheck
from lookout.kernel.sandbox import (
    MacroInput,
    SandboxInputError,
    SandboxPool,
    SpecEvalRequest,
    SpecEvalResult,
    TargetSpecEvaluation,
)

_HEADER = re.compile(rb"(?m)^%check(?=[ \t\r\n]|$)[^\n]*")
_DEFAULT = re.compile(rb"(?m)^%buildsystem_([a-z0-9_-]+)_check\(")
_SWITCH = re.compile(
    rb"(?m)^%(?:bcond[ \t]+(tests?|checks?|run_tests?)[ \t]+0"
    rb"|bcond_with[ \t]+(tests?|checks?|run_tests?))[ \t]*\r?$"
)


def check_providers(macros: Iterable[MacroInput]) -> frozenset[str]:
    """Only a pinned, non-bootstrap provider can support a default-stage claim."""
    providers: set[str] = set()
    for macro in macros:
        bootstrap = macro.path.rsplit("/", 1)[-1].startswith("macros.aaa-")
        for name in _DEFAULT.findall(macro.content):
            if bootstrap:
                providers.discard(name.decode())
            else:
                providers.add(name.decode())
    return frozenset(providers)


def _edits(spec: bytes) -> Iterator[tuple[DisabledCheck, bytes]]:
    # Change exactly one unambiguous directive; keep all target guards and bodies intact.
    headers = _HEADER.finditer(spec)
    header = next(headers, None)
    if header and header[0].rstrip() == b"%check" and next(headers, None) is None:
        end = header.start() + len(b"%check")
        yield DisabledCheck(spec.count(b"\n", 0, end) + 1), spec[:end] + b" -a" + spec[end:]
    switches = _SWITCH.finditer(spec)
    switch = next(switches, None)
    if switch and next(switches, None) is None:
        option = switch[1] or switch[2]
        action = DisabledCheck(spec.count(b"\n", 0, switch.start()) + 1, option.decode())
        yield action, spec[: switch.start()] + b"%bcond " + option + b" 1" + spec[switch.end() :]


def _restored(before: TargetSpecEvaluation, after: object) -> bool:
    return (
        isinstance(after, TargetSpecEvaluation)
        and after.check_state == "nonempty"
        and (before.name, before.version, before.release, before.buildsystem)
        == (after.name, after.version, after.release, after.buildsystem)
    )


def probe_disabled_checks(
    sandbox: SandboxPool,
    request: SpecEvalRequest,
    original: SpecEvalResult,
    providers: frozenset[str],
) -> dict[str, DisabledCheck]:
    """Only a successful reparse on the same target can distinguish disabled from missing."""
    pending = {
        tid: out
        for tid, out in original.targets.items()
        if isinstance(out, TargetSpecEvaluation)
        and out.check_state in ("absent", "empty", "comments")
    }
    found: dict[str, DisabledCheck] = {}
    if not pending:
        return found
    for action, spec in _edits(request.spec_bytes):
        # %check -a appends to a BuildSystem default. An unresolved bootstrap stub
        # stays unresolved, not evidence of an executable default check.
        targets = tuple(
            t
            for t in request.targets
            if (out := pending.get(t.target_id))
            and (action.option or (out.buildsystem in providers and out.check_state != "absent"))
        )
        if not targets:
            continue
        try:
            probe = sandbox.evaluate(replace(request, spec_bytes=spec, targets=targets))
        except SandboxInputError:
            # A larger synthetic input may exceed admission limits; keep the original fact.
            continue
        for target in targets:
            tid = target.target_id
            if _restored(pending[tid], probe.targets.get(tid)):
                found[tid] = action
                del pending[tid]
    return found
