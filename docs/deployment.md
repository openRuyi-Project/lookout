<!--
SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>

SPDX-License-Identifier: MulanPSL-2.0
-->

# P1: run a shadow collector, not a second public site

Use a dedicated Linux service account and a pinned checkout. Record both revisions, the
legacy branch, its serving port, resource use and backup location. The loopback ports
18730 (legacy) and 18732 (NextGen) below are examples; confirm them on the host.
Do not change the proxy, share volumes, or seed the new database from a replay.
Only the operator's comparison tool contacts both systems.

## 1. Prepare the account

The examples assume a checkout in ~/lookout-ng with a Python 3.14 venv containing
the project and its upstream extra (.[upstream]). The isolated worker must be able
to import the host RPM bindings; the collector also needs Git and nvchecker on PATH.
Run the commands as the service user, not as root.

```sh
umask 077
cd "$HOME/lookout-ng"
export PATH="$PWD/.venv/bin:/usr/bin:/bin"
ROOT="$HOME/.local/share/lookout-ng"
mkdir -p "$ROOT/config" "$ROOT/data" "$HOME/.config/systemd/user"
python -I -c 'import rpm'
command -v python lookout git nvchecker
loginctl show-user "$USER" -p Linger
```

Confirm that the [user manager](https://www.freedesktop.org/software/systemd/man/latest/loginctl.html)
will survive logout before scheduling work. Check host memory, free disk, quota and
outbound policy. Do not borrow credentials from the old deployment.

Create config/web.toml under ROOT. Replace SERVICE_USER and use absolute paths.
Copy the same settings into config/collect.toml. Only the collector needs the optional
github_token_file (0400 or 0600). Keep the same catalog rules and database path.

```toml
[runtime]
db_path = "/home/SERVICE_USER/.local/share/lookout-ng/data/lookout.sqlite3"
data_dir = "/home/SERVICE_USER/.local/share/lookout-ng/data"
listen_host = "127.0.0.1"
listen_port = 18732
enabled_streams = ["creek"]
# Collector only:
# github_token_file = "/home/SERVICE_USER/.local/share/lookout-ng/config/github.token"
```

## 2. Preflight before the first writer

```sh
python scripts/p1_preflight.py --catalog-dir catalog/openruyi \
  --overlay "$ROOT/config/collect.toml" --stream creek --expect-empty-db --json
```

Require exit 0, scope=full and six successful checks. Exit 1 means a failed probe,
2 an invalid invocation or configuration. --skip-network is local diagnostics only.
Preflight checks the absence of the database and SQLite sidecars, builds a disposable
WAL schema in the parent directory, and evaluates a minimal SPEC on every configured
target. It does not reserve the path or prove the full inventory can be collected.

Run with the same service environment. Git uses the collector's restricted environment;
OBS uses urllib and checks the configured coordinates. nvchecker passes through selected
proxy settings and samples up to three sources, preferring GitHub when configured.
The PyPI client ignores environment proxies. A conditional 200 is valid; only an
observed 304 demonstrates revalidation. A proxy-only host needs an explicit egress plan.

## 3. Install user units, leave the timer off

Save these three files under ~/.config/systemd/user/. Use the same checkout and
venv for both services. No web request initiates a collection.

### lookout-ng-collect.service

```ini
[Unit]
Description=Lookout NG single collection pass

[Service]
Type=oneshot
UMask=0077
WorkingDirectory=%h/lookout-ng
Environment="PATH=%h/lookout-ng/.venv/bin:/usr/bin:/bin"
ExecStart=%h/lookout-ng/.venv/bin/lookout collect --catalog-dir catalog/openruyi --overlay %h/.local/share/lookout-ng/config/collect.toml --stream creek
```

### lookout-ng-web.service

```ini
[Unit]
Description=Lookout NG read-only HTTP server

[Service]
WorkingDirectory=%h/lookout-ng
UMask=0077
ExecStart=%h/lookout-ng/.venv/bin/lookout serve --catalog-dir catalog/openruyi --overlay %h/.local/share/lookout-ng/config/web.toml --host 127.0.0.1 --port 18732
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=default.target
```

### lookout-ng-collect.timer

```ini
[Unit]
Description=Lookout NG incremental collection

[Timer]
OnActiveSec=2min
OnUnitInactiveSec=15min

[Install]
WantedBy=timers.target
```

The [timer](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html)
activates the namesake service. Use this same unit for manual runs; never start a
second CLI writer. Adjust the interval to the measured cost and legacy schedule.

## 4. Cold and incremental acceptance

```sh
systemctl --user daemon-reload
systemctl --user start lookout-ng-collect.service
journalctl --user -u lookout-ng-collect.service --no-pager -n 150
systemctl --user start lookout-ng-web.service
curl -fsS 'http://127.0.0.1:18732/api/v1/status?stream=creek'
```

Record the complete JSON report per invocation, duration, peak memory, DB size,
source HEAD, catalog_digest and revision. A zero exit does not exclude individual
package errors. An empty synchronized database can return 200 from /readyz.
Require status.total > 0, the expected package and target inventory, real SPEC
commits, and observations for each applicable domain. Review domains[].active,
errors, stale, unknown, untracked and not_applicable separately. Degraded checks
count as both active and errors. last_ok_at is not a full-pass completion time.

After reviewing the first pass, start the same collection service again. Compare
upstream_requirements.fetched_releases and degraded_packages. Only unchanged, valid
release evidence without due retries should require zero requests. Investigate
unexpected repeats, quota pressure or legacy degradation before scheduling.

## 5. Compare during a quiet window

```sh
python scripts/shadow_reconcile.py --legacy-url http://127.0.0.1:18730 \
  --ng-url http://127.0.0.1:18732 --stream creek --catalog-dir catalog/openruyi \
  --overlay "$ROOT/config/web.toml" --json > "$ROOT/comparison.json"
```

Exit 2 rejects unusable input. Exit 0 means a report was produced, not parity.
Keep each run's report and relevant source evidence. The tool prefers a complete
/api/v2/export; --legacy-file accepts a saved export or a paginated list ZIP.
The ZIP can verify summary transport but lacks per-package commits and full
requirements. Do not infer empty dependency sets. Check repository, branch and
OBS project against the frozen deployment before comparison.

Status, pages and requested details must agree on one NG revision. The client
retries the whole read up to three times; it does not lock writers. Revisions
are not comparable across sites. Keep configuration fixed. Inspect missing
packages, differing target coordinates and exclusions before agreement rates.
A null percentage means no comparable pairs.

* Compare raw OBS status by target, repository and architecture. Inspect individual
  flavors on discrepancies. A target failure does not erase a healthy sibling.
* Compare the upstream release separately from its relation. Old monitors.requires
  means upstream release requirements, not local RPM requires_state. Only complete
  unconditional runtime pairs with aligned release identities and current NG detail
  enter the upgrade comparison. The old artifact and new registry declarations
  may differ. Audit samples against original metadata when overlap is small.
* Classify differences manually: NG defect, legacy defect, sampling drift, intentional
  design, or insufficient evidence. Save a reproduction before assigning fault.

Only after both runs and the comparison are reviewed:

```sh
systemctl --user enable --now lookout-ng-web.service lookout-ng-collect.timer
systemctl --user list-timers lookout-ng-collect.timer
```

If the old site is affected, disable the timer first, then stop any active writer.
Keep the database and reports for investigation. Public cutover is a separate decision.

```sh
systemctl --user disable --now lookout-ng-collect.timer
systemctl --user stop lookout-ng-collect.service
```
