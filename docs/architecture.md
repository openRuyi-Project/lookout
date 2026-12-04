<!--
SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>

SPDX-License-Identifier: MulanPSL-2.0
-->

# Architecture and Import Boundaries

Lookout separates write-side collection from read-side delivery across three packages.
Dependencies flow downward: `lookout.web` -> `lookout.domains` -> `lookout.kernel`.
The checker verifies direct imports against rules R1–R3.

## Package Ownership

| Package | Owns | External Network / Sandbox IO |
| :--- | :--- | :--- |
| `lookout.kernel` | Storage, scheduling, HTTP pool, sandbox, query compiler, UI primitives. | Allowed in `http`, `sandbox`, `scheduler`. |
| `lookout.domains.<domain>` | One monitoring dimension (`models.py`, `collector.py`, `view.py`). | Allowed in `collector.py` only. |
| `lookout.web` | Read-only HTTP API, SSR pages, caching, health probes. | Forbidden. |

## Import Boundary Rules

`scripts/check_boundaries.py` evaluates direct AST imports in order (`R1`, `R2`, `R3`).
A package path includes its submodules (for example, `lookout.web` matches `lookout.web.*`).

| Rule | Importer | Constraint |
| :--- | :--- | :--- |
| **R1** | `lookout.kernel` | Must not import `lookout.domains` or `lookout.web`. |
| **R2** | `lookout.web`, `lookout.domains.<d>.view` | Must not import any domain's `collector` (`lookout.domains.<any>.collector`, including `<d>`), `lookout.kernel.http`, `lookout.kernel.sandbox`, or `lookout.kernel.scheduler`. |
| **R3** | `lookout.domains.<a>` (`a != contract`) | Imports from `lookout.domains.<b>` (`b != a`, `b != contract`) must target `lookout.domains.<b>.models`. |

## Verification

`scripts/check_boundaries.py` parses direct imports with Python `ast` without executing code.
It exits `0` when clean, `1` on violations (printed to `stderr`), and `2` if `--src-root` is invalid.

```sh
python scripts/check_boundaries.py
```
