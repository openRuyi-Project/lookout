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
| `lookout.domains.<domain>` | One monitoring dimension (models, collector, view). | Allowed in the collector package only. |
| `lookout.web` | Read-only HTTP API, SSR pages, caching, health probes. | Forbidden. |

[Release monitoring](monitoring.md) reuses the published inventory, publication
lock and observation store. Rule evaluation takes an injected evidence reader;
only its collector owns HTTP. Static SPEC dependency evaluation never consumes
OBS build state. A future binary availability check would be a different domain.

## Pre-release compatibility

Before launch, change internal APIs and stored formats together with their actual
callers. Do not maintain aliases, dual readers or automatic migrations just for
earlier development snapshots. Document any reset required. Never silently erase
state. A transport outage or a failed build target is a live condition, not a
legacy format.

Import domain types and codecs from `lookout.domains.<domain>.models`, not the
domain root. Import collection entry points from `collector`. Its private Git,
XML and assembly helpers are not cross-domain APIs.

## Collection contracts

A collector takes one synchronized catalog, reads local state in a short snapshot,
then releases the snapshot before doing Git, HTTP or sandbox work. The writer checks
the same scope again. A successful poll says nothing about another stream.

| Input | Authorized output | Not implied |
| :--- | :--- | :--- |
| Git branch and complete SPEC tree | `SpecInventory`: membership, HEAD, source metadata, target capabilities | A parser failure does not retire a package. A declaration does not prove repository availability. |
| OBS project and target results | `ObsPoll`: OBS checkpoints, target build states, build facts | Build success does not identify the current source. A status poll does not renew source history. |
| Committed checks, facts and projections | Read-only view at a supplied time | A read never fetches missing evidence or schedules repairs. |

**Choose the failure boundary first.** Reject an ambiguous command or malformed local
record. Discard a stale publication without replaying it. Isolate an upstream failure
to the affected package or target when its identity is known. A valid but insufficient
body of evidence yields an unknown answer, not a negative answer.

For example, a change to a SPEC capability on x86_64 invalidates consumers on
that target. An OBS build state change alone does not invalidate static dependencies.
If the entire stream was retired during the request, publish nothing, even if its
historical row still exists. See [publication scope](storage.md#publication-scope).

### Outbound requests

OBS, RPM repositories, PyPI and release monitors use synchronous HTTP pools without redirects.
The shared reader accepts only identity encoding and bounds the bytes actually
read. Each collector owns its deadlines, retries and cache policy. OBS uses the
host proxy for the endpoint scheme and honors bypass rules, not `ALL_PROXY`.
The opt-in RPM repository check uses that same policy only with `--host-proxy`.
By default it connects directly, as do PyPI and release monitors.

For conditional GETs, keep strong or weak ASCII ETags with up to 256 characters
inside the quotes, including the empty tag `""`. This is a local storage limit.
Without a usable validator, request the resource unconditionally.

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
It exits `0` when clean, `1` on violations (printed to `stderr`), and `2` for
an invalid source root or a relative import beyond its package.

```sh
python scripts/check_boundaries.py
```

### Test contracts

Use the project environment and set `PYTHONPATH="$PWD/src:$PWD"` at the root of
the checkout under test. Check `lookout.__file__` before comparing checkouts.
A tool environment may contain an editable install of a different checkout.

| Scope | Command | What it checks |
| --- | --- | --- |
| Local changes | `python -m pytest -q` | Business examples, generated properties, API boundaries, storage and snapshot isolation |
| Before merge | `python -m pytest -q -m exhaustive tests/kernel/evidence_test.py` | All 512 histories of three events with two input identities, each on a fresh SQLite database |
| API campaign | `uv run --group contracts python -m pytest -q tests/web/openapi_sweep.py` | Schemathesis exercises the OpenAPI document against a temporary in-process ASGI app. No running server is needed. |

Run the local checks on an unprivileged Linux host with native RPM bindings,
Landlock and libseccomp before release. A skipped native comparison does not
establish equivalence to librpm. Keep live-provider tests and high-fanout
measurements outside the deterministic local suite.

- Specify known incidents as named examples. The sequence success, transient
  failure, then 304 must clear the error without changing when the evidence was
  observed. Do not rely on random generation to rediscover it.
- Enumerate small state spaces. Generate longer histories or vary one input
  while holding the rest fixed. Equal final capability sets do not permit old
  edges to reappear during an intermediate SPEC update.
- Derive expected results independently. A facet count must agree with both
  the fixture's package sets and the effect of selecting that counter. A test
  that only iterates returned counts cannot detect a missing group.
- Keep product boundaries separate from wire validity. The API declares
  `page >= 1` and `1 <= per_page <= 200`. The search limit applies to the
  stripped query, not the raw string. A valid JSON response can still show
  different packages from the same revision of the worklist.
