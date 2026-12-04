# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Check direct imports against the Lookout architecture rules.

R1: Kernel modules must not import domain or web modules.

R2: Web modules and domain views must not import domain collectors.
They must not import targets in `_FORBIDDEN_READ_KERNEL_TARGETS` or names
under those targets.
A domain view is `lookout.domains.<domain>.view` or a module under it.
A domain collector is `lookout.domains.<domain>.collector` or a name under it.

R3: An import between two domains must target the destination domain's
`models` module or a name under it.
R3 does not apply to imports to or from `lookout.domains.contract` or its
submodules.
"""

import argparse
import ast
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

_FORBIDDEN_READ_KERNEL_TARGETS = frozenset(
    {
        "lookout.kernel.http",
        "lookout.kernel.sandbox",
        "lookout.kernel.scheduler",
    }
)


@dataclass(frozen=True, slots=True)
class BoundaryViolation:
    """A single forbidden import edge discovered in the source tree."""

    file_path: Path
    line: int
    importer: str
    imported: str
    rule: str


def module_name_for_path(src_root: Path, py_file: Path) -> str:
    """Convert a file path under `src_root` into its dotted Python module name."""
    rel_parts = list(py_file.relative_to(src_root).with_suffix("").parts)
    if rel_parts and rel_parts[-1] == "__init__":
        rel_parts.pop()
    return ".".join(rel_parts)


def _resolve_import_from(
    pkg_parts: list[str],
    node: ast.ImportFrom,
) -> list[tuple[int, str]]:
    """Return line numbers and target names without loading modules."""
    prefix = node.module or ""
    if node.level:
        ascend = node.level - 1
        if ascend >= len(pkg_parts):
            return []
        package = ".".join(pkg_parts[: len(pkg_parts) - ascend])
        prefix = f"{package}.{prefix}".removesuffix(".")

    if any(alias.name == "*" for alias in node.names):
        return [(node.lineno, prefix)] if prefix else []

    return [(node.lineno, f"{prefix}.{alias.name}".removeprefix(".")) for alias in node.names]


def resolve_imports(
    module_name: str,
    is_package: bool,
    tree: ast.AST,
) -> list[tuple[int, str]]:
    """Extract `(lineno, resolved_target)` pairs for every import in `tree`."""
    parts = module_name.split(".") if module_name else []
    pkg_parts = parts if is_package else parts[:-1]

    resolved: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            resolved.extend((node.lineno, alias.name) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            resolved.extend(_resolve_import_from(pkg_parts, node))
    return resolved


def _is_within(target: str, prefix: str) -> bool:
    return target == prefix or target.startswith(f"{prefix}.")


def _is_read_only_module(importer: str) -> bool:
    if _is_within(importer, "lookout.web"):
        return True
    parts = importer.split(".")
    return parts[:2] == ["lookout", "domains"] and parts[3:4] == ["view"]


def _is_forbidden_for_reader(target: str) -> bool:
    if any(_is_within(target, forbidden) for forbidden in _FORBIDDEN_READ_KERNEL_TARGETS):
        return True
    parts = target.split(".")
    return parts[:2] == ["lookout", "domains"] and parts[3:4] == ["collector"]


def _violates_r3(importer: str, target: str) -> bool:
    src = importer.split(".")
    dst = target.split(".")
    domain_root = ["lookout", "domains"]

    if src[:2] != domain_root or dst[:2] != domain_root or len(src) < 3 or len(dst) < 3:
        return False

    dom_src = src[2]
    dom_dst = dst[2]
    if dom_src == dom_dst or "contract" in (dom_src, dom_dst):
        return False

    return dst[3:4] != ["models"]


def _check_edge(importer: str, target: str) -> str | None:
    """Return the first violation in rule order, or None if no rule matches."""
    if _is_within(importer, "lookout.kernel") and (
        _is_within(target, "lookout.domains") or _is_within(target, "lookout.web")
    ):
        return "R1: kernel must not import domains or web"

    if _is_read_only_module(importer) and _is_forbidden_for_reader(target):
        return "R2: read/view layer must not import collectors or IO engines"

    if _violates_r3(importer, target):
        return "R3: cross-domain imports may only reference models or contract"

    return None


def check_source_tree(src_root: Path) -> list[BoundaryViolation]:
    """Scan all Python files under `src_root` and return any boundary violations."""
    if not src_root.is_dir():
        raise NotADirectoryError(f"Source root is not a directory: {src_root}")
    violations: list[BoundaryViolation] = []
    for py_file in sorted(src_root.rglob("*.py")):
        if not py_file.is_file():
            continue
        module_name = module_name_for_path(src_root, py_file)
        if not module_name:
            continue
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))
        is_package = py_file.name == "__init__.py"

        for line, target in resolve_imports(module_name, is_package, tree):
            rule = _check_edge(module_name, target)
            if rule is not None:
                violations.append(
                    BoundaryViolation(
                        file_path=py_file,
                        line=line,
                        importer=module_name,
                        imported=target,
                        rule=rule,
                    )
                )
    return violations


def main(argv: Sequence[str] | None = None) -> int:
    """Return 0 for a clean scan, or 1 for violations. Exit with 2 for an invalid root."""
    parser = argparse.ArgumentParser(
        description="Check architectural import boundaries across the source tree.",
    )
    parser.add_argument(
        "--src-root",
        type=Path,
        default=Path("src"),
        help="Root directory containing top-level Python packages (default: src)",
    )
    args = parser.parse_args(argv)

    try:
        violations = check_source_tree(args.src_root)
    except NotADirectoryError as err:
        parser.error(str(err))
    if not violations:
        print("Architecture boundaries OK")
        return 0

    for item in violations:
        print(
            f"{item.file_path}:{item.line}: {item.importer} -> {item.imported} ({item.rule})",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
