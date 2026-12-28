<!--
SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>

SPDX-License-Identifier: MulanPSL-2.0
-->

# Verification and release gates

Run these checks at the root of the Lookout repository. GitHub Actions uses
the same two scripts. They have different jobs: source checks catch defects
quickly; acceptance tests must exercise what will actually ship.

## Pull requests, merge queue and branch pushes

Pushes to `main` and `nextgen` run both checks. Only `main` can produce a release candidate.

1. **Fast** — use Python 3.14 and uv 0.13.14. Install only from the committed
   lock. The project itself comes from this checkout, not an editable install.
   Fail on REUSE, Ruff, Pyright, any function above CC 15, an import boundary
   violation or a failing default test (including template checks).
2. **Native** — from a clean Git commit, build one Fedora 45 image. Verify
   the installed wheel and catalog in a restricted, offline Linux container.
   Include exhaustive histories and real RPM/sandbox tests. A skip fails this
   job even when the fast runner legitimately lacks native bindings.

```sh
uv sync --locked --python 3.14 --no-install-project
.venv/bin/python scripts/check.py
# On Linux, outside the checkout; choose a NEW output directory.
bash scripts/candidate.sh "$HOME/lookout-candidate-$(git rev-parse HEAD)"
```

The default engine is rootless Podman. Set `CONTAINER_ENGINE=docker` to
match hosted CI. Set `FEDORA_IMAGE` to a reviewed
`registry.fedoraproject.org/fedora@sha256:…` to reuse an existing base.
Otherwise the script resolves the tag once per candidate and records its
digest. A new build can still pick up new RPMs. Promote by image ID.

After the first successful hosted run, require **CI result** from GitHub
Actions on `main` in branch protection. It accepts only two successful
jobs, never a skipped prerequisite. No path filters, production credentials,
self-hosted runners or deployment steps. Review workflow and lock changes
like code. Dependabot proposes weekly changes to Actions and uv dependencies;
regenerate intentional dependency changes with `uv lock`, not on the runner.

## Weekly diagnostics (also manual)

Use `uv sync --locked --group contracts --no-install-project` and run
`PYTHONPATH=src .venv/bin/python -m pytest -q --durations=5 FILE` for:

| File | Question |
| --- | --- |
| `tests/web/openapi_sweep.py` | Does a temporary published inventory honor its OpenAPI contract? |
| `tests/kernel/fanout_sweep.py` | Does a 30,000-consumer invalidation finish correctly? Report time, don't assert runner speed. |
| `tests/domains/registry_sweep.py` | Do public Cargo maintenance lines and PyPI conditional requests still work? |

The jobs report independently. A CDN outage must not block a PR. Reduce a
discovered regression to an offline example in the regular suite.

## Manual release candidate

Dispatch **Release candidate** on `main`. The same workflow runs both jobs
and saves that exact image, revision, dependency exports, RPM inventory,
checksums and native log for 14 days. No registry push or automatic cutover.
Verify the run, commit and artifact provenance before using the checksums;
they detect corruption, not a malicious replacement of both files.

Follow [deployment](deployment.md) for the preflight, shadow and restore
drills. Finish with `shadow_soak.py --closure` against private evidence on the
analysis host. Never upload the database, production configuration or tokens
to CI. Green CI is not approval to redirect traffic.
