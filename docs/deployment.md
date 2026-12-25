<!--
SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>

SPDX-License-Identifier: MulanPSL-2.0
-->

# P1 and Production Deployment: Rootless Podman and systemd Quadlet

Deploy Lookout NextGen as systemd-managed Rootless Podman containers via Quadlet (`~/.config/containers/systemd/`), never as bare host Python processes. Record both revisions, the legacy serving endpoint, resource use, and backup location. Do not change the reverse proxy, share volumes with legacy Lookout, borrow legacy credentials, or seed the new database from a replay.

## 1. Prepare the Account and Host Directories

Run all commands as a dedicated non-root Linux service user, never as root. Require `Linger=yes` and one verified post-logout tick for the chosen service account before relying on unattended operation, including on Debian/Ubuntu. Verify rootless Podman, subordinate UID/GID ranges, and [user manager linger](https://www.freedesktop.org/software/systemd/man/latest/loginctl.html) before enabling unattended timers:

```sh
set -eu
umask 077
podman info --format 'rootless={{.Host.Security.Rootless}}'
loginctl show-user "$USER" -p Linger
ROOT="$HOME/.local/share/lookout-ng"
mkdir -p "$ROOT/config" "$ROOT/data" "$ROOT/backups" \
  "$HOME/.config/containers/systemd" "$HOME/.config/systemd/user"
```

Create `$ROOT/config/web.toml` and `$ROOT/config/collect.toml` using container-internal paths (`/data` and `/config`). Only `collect.toml` references the optional `0400` or `0600` `github.token`, and only `lookout-ng-collect.container` mounts the token file into its filesystem namespace.

`web.toml`:

```toml
[runtime]
db_path = "/data/lookout.sqlite3"
data_dir = "/data"
listen_host = "0.0.0.0"
listen_port = 8080
enabled_streams = ["creek"]
```

`collect.toml`:

```toml
[runtime]
db_path = "/data/lookout.sqlite3"
data_dir = "/data"
listen_host = "127.0.0.1"
listen_port = 8080
enabled_streams = ["creek"]
github_token_file = "/config/github.token"
```

The containers run with `ReadOnly=true`, `NoNewPrivileges=true`, `DropCapability=all`, and `UserNS=keep-id:uid=10001,gid=10001`. All containers mount `$ROOT/data:/data:rw,z` using shared SELinux container labeling (`:z`, never private `:Z`) because SQLite WAL readers coordinate snapshot locks through `/data/lookout.sqlite3-shm` while `open_reader()` enforces `?mode=ro` and `PRAGMA query_only = ON`.

## 2. Build the Container Image and Run Containerized Preflight

Use a clean checkout of the reviewed commit and the matching target
architecture. Choose **one** source for the [candidate](ci.md). For a
verified GitHub Actions artifact, extract it into a new private directory
and set `ARTIFACT` to that absolute path. Otherwise build locally with uv
and rootless Podman. Never replace a tested candidate by rebuilding a tag.

```sh
set -euo pipefail
cd "$HOME/lookout-ng"
REV=$(git rev-parse --verify HEAD)
changes=$(git status --porcelain)
test -z "$changes"
if [[ -n ${ARTIFACT:-} ]]; then
  INPUTS=$ARTIFACT
  (cd "$INPUTS" && sha256sum -c SHA256SUMS)
  podman load -i "$INPUTS/image.tar"
else
  INPUTS="$ROOT/build-$REV"
  bash scripts/candidate.sh "$INPUTS"
fi
read -r verified IMAGE < "$INPUTS/candidate.txt"
test "$verified" = "$REV"
[[ $IMAGE =~ ^[0-9a-f]{64}$ ]]
test "$(podman image inspect --format '{{.Id}}' "$IMAGE")" = "$IMAGE"
test "$(podman image inspect --format '{{index .Labels "org.opencontainers.image.revision"}}' "$IMAGE")" = "$REV"
BUILD=$(mktemp -d)
trap 'rm -rf -- "$BUILD"' EXIT
git archive "$REV" | tar -x -C "$BUILD"
if [[ -n ${ARTIFACT:-} ]]; then
  # Check the target kernel and Podman confinement without rebuilding the image.
  install -m 644 "$INPUTS/runtime.lock" "$BUILD/runtime.lock"
  uv pip install --require-hashes --only-binary :all: --python-version 3.15 \
    --target "$BUILD/.gate-deps" -r "$INPUTS/native.lock"
  chmod -R a+rX "$BUILD"
  bash "$BUILD/scripts/native_gate.sh" "$IMAGE" 2>&1 | tee "$ROOT/$REV.target.log"
fi
cp "$INPUTS/candidate.txt" "$ROOT/build-$REV.txt"
```

Require zero failures **and zero skips**. The offline test container checks
the installed CLI, Web app, nvchecker plugins, catalog, locks and scripts
without mounting credentials or live data. Its executable scratch space
is for test fixtures only. Missing wheels, RPM macros or kernel support
block the candidate. Keep the verified image for rollback; an RPM inventory
is not a frozen repository.

Run P1.1 preflight inside an ephemeral container with the exact confinement flags of the collector service before starting the first writer:

```sh
podman run --rm --pull=never --http-proxy=false \
  --read-only \
  --security-opt=no-new-privileges \
  --cap-drop=all \
  --userns=keep-id:uid=10001,gid=10001 \
  --user=10001:10001 \
  --network=pasta \
  --memory=8g --pids-limit=512 \
  --tmpfs=/tmp:rw,nosuid,nodev,size=512m,mode=1777 \
  -v "$ROOT/config:/config:ro,z" \
  -v "$ROOT/data:/data:rw,z" \
  "$IMAGE" \
  /opt/venv/bin/python /app/scripts/p1_preflight.py \
  --catalog-dir /app/catalog/openruyi \
  --overlay /config/collect.toml \
  --stream creek \
  --expect-empty-db \
  --json > "$ROOT/preflight-container-full.json"
```

For an existing **schema v3** shadow DB, omit `--expect-empty-db`; never delete the DB to pass this check. Older files must not be opened by the new writer. Use another data path and retain the prior image, configuration and database as a unit; see [storage](storage.md). Record the JSON `catalog_digest` and `stream_fingerprint`. Require exit `0`, `scope="full"`, and all six checks (`host_and_paths`, `rpm_sandbox`, `git_remote`, `obs_api`, `nvchecker`, `pypi_pool`) reporting `"ok"`.

## 3. Install Quadlet Units and Keep Timers Off

Render all Quadlets with the **same local image ID**, not a moving tag. The template tag deliberately cannot run as shipped. Use a new account or verify all timers and writers are inactive before replacing any units.

```sh
Q="$HOME/.config/containers/systemd"
for role in web collect obs backup; do
  unit="lookout-ng-$role.container"
  sed "s/^Image=localhost\/openruyi-lookout-ng:UNCONFIGURED$/Image=$IMAGE/" \
    "$BUILD/deploy/quadlet/$unit" > "$BUILD/$unit"
  grep -Fx "Image=$IMAGE" "$BUILD/$unit"
  install -m 600 "$BUILD/$unit" "$Q/$unit"
done
install -m 600 "$BUILD"/deploy/quadlet/*.timer "$HOME/.config/systemd/user/"
/usr/libexec/podman/quadlet -dryrun -user
systemctl --user daemon-reload
```

* `lookout-ng-web.container` publishes `127.0.0.1:18732:8080` and mounts only `web.toml` (`ro,z`) and `/data` (`rw,z`). Read-only refers to application SQL, not filesystem permissions. Restart Web after an atomic replacement of the single-file `web.toml` bind mount.
* `lookout-ng-collect.container` generates a `Type=oneshot` `lookout-ng-collect.service` (`TimeoutStartSec=3600`) that runs one collection pass and removes the ephemeral container on exit.
* `lookout-ng-collect.timer` activates `lookout-ng-collect.service` via `OnActiveSec` and `OnUnitInactiveSec`. Keep this timer disabled until cold-start, incremental, and shadow reconciliation reports have been reviewed.

* `lookout-ng-obs.timer` requests a status pass once a minute. It uses web.toml
  without secrets; both overlays must resolve identical business rules. A lock
  collision skips the tick (75). Full collection releases the shared write lock
  during upstream version and PyPI probes so minute OBS ticks and optional
  monitors continue publishing while upstream probes run. Run it only alongside
  a healthy full collector:
  a tick cannot renew the 3,600-second project metadata lease. It never drains
  dependency cursors or evaluates SPEC requirements. Stop OBS polling if the
  full collector is paused; backup remains independent.
* [Additional release checks](monitoring.md) are manual by default. Rebuild the runtime
  lock after dependency changes and publish the updated catalog with a full
  collection before using them. No new service or schema reset is required.
* `lookout-ng-backup.timer` schedules a daily, offline-network online SQLite
  backup. Monitor free space; move verified backups off-host and set retention
  before enabling. Never mount the backups directory in Web.

## 4. Cold Start, Read-Only Web, and Manual Incremental Pass

Run the first cold-start collection through the formal systemd service unit, then start the read-only Web container:

```sh
systemctl --user start lookout-ng-collect.service
journalctl --user -u lookout-ng-collect.service --no-pager -n 150
systemctl --user restart lookout-ng-web.service
curl -fsS 'http://127.0.0.1:18732/api/v1/status?stream=creek'
```

Record the complete JSON report, wall time, peak memory, SQLite size, SPEC HEAD, `catalog_digest`, and `revision`. Require a successful same-image SPEC report for the stream, matching HEAD and catalog digest. Record the preflight parser digest. Do not treat `/readyz == 200` as collection completion: verify `inventory_published == true`, `status.total > 0` and inspect `domains[].active`, `errors`, `stale`, `unknown`, `untracked`, and `not_applicable` separately (degraded checks count in both `active` and `errors`).

Next, run a second manual pass using the same service unit (`systemctl --user start lookout-ng-collect.service`) without enabling the timer. Verify incremental work across `rpm_spec`, `obs_build`, `upstream_version`, `requires`, and `upstream_requirements`.

Before reconciliation, manually exercise both new services. A cold collection
can outlast the 300-second OBS status lifetime. Run the poll last, **outside**
the full pass. Verify a real run (not a skipped tick), review OBS stale and
error counts, and use a quiet window. Repeat the poll if the window expires.

```sh
systemctl --user start lookout-ng-backup.service
journalctl --user -u lookout-ng-backup.service --no-pager -n 15
# Open a copy from /backups on an isolated path; verify counts and a known query.
systemctl --user start lookout-ng-obs.service
curl -fsS 'http://127.0.0.1:18732/api/v1/status?stream=creek'
```

## 5. Freeze Legacy Export and Reconcile During a Quiet Window

Download the complete legacy `/api/v2/export` once, record its SHA-256 digest, and run `shadow_reconcile.py` inside a read-only container against `--legacy-file` so subsequent checks replay against identical frozen legacy evidence:

```sh
set -euo pipefail
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
LEGACY="$ROOT/legacy-export-$STAMP.json"
test ! -e "$LEGACY"
START=$(date +%s)
curl -fsS https://lookout.openruyi.cn/api/v2/export -o "$LEGACY"
END=$(date +%s)
sha256sum "$LEGACY" > "$LEGACY.sha256"
read -r DIGEST _ < "$LEGACY.sha256"
printf '{"started_at":%s,"finished_at":%s,"sha256":"%s"}\n' \
  "$START" "$END" "$DIGEST" > "$LEGACY.window.json"

# Replays start here: use the original LEGACY and a new output timestamp.
sha256sum -c "$LEGACY.sha256"
RUN=$(date -u +%Y%m%dT%H%M%SZ)

podman run --rm --pull=never --http-proxy=false \
  --read-only \
  --security-opt=no-new-privileges \
  --cap-drop=all \
  --userns=keep-id:uid=10001,gid=10001 \
  --user=10001:10001 \
  --network=host \
  --tmpfs=/tmp:rw,nosuid,nodev,size=64m,mode=1777 \
  -v "$ROOT/config/web.toml:/config/web.toml:ro,z" \
  -v "$LEGACY:/legacy-export.json:ro,z" \
  "$IMAGE" \
  /opt/venv/bin/python /app/scripts/shadow_reconcile.py \
  --catalog-dir /app/catalog/openruyi \
  --overlay /config/web.toml \
  --legacy-file /legacy-export.json \
  --ng-url http://127.0.0.1:18732 \
  --stream creek \
  --json > "$ROOT/comparison-$RUN.json"
```

Review `only_in_legacy`, `only_in_ng`, `target_coord_mismatches`, `not_comparable` / `exclusions`, and `different` / `differences` in order, classifying differences into NextGen defect, legacy defect, sampling drift, intentional design, or insufficient evidence.

Reconciliation checks status against a single unfiltered `/api/v1/worklist?monitoring=true`, then checks detail revisions and publication. A mismatch discards the attempt; repeated drift aborts. A matching stream, inventory HEAD and packaged version allow a release comparison (`source_basis.same_inventory`); they do not prove identical package evaluations. Keep `spec_commit` differences. Git tracks compare repository, branch and packaged commit first, then `git_commit` and finally `git_relation` for equal tips. Zero comparable rows are **no evidence**, not agreement. Never advance the timer while reviewing a moving snapshot.

Only for the shadow trial, after both passes, reconciliation, restore drill and explicit approval, install the Web auto-start drop-in and enable the **timers only**. [Quadlet generates transient services](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html); do not enable a generated service with systemctl.

```sh
mkdir -p "$Q/lookout-ng-web.container.d"
printf '[Install]\nWantedBy=default.target\n' > "$Q/lookout-ng-web.container.d/start.conf"
systemctl --user daemon-reload
systemctl --user enable --now lookout-ng-{collect,obs,backup}.timer
systemctl --user list-timers 'lookout-ng-*.timer'
```

To pause or stop collection safely, disable the timers before stopping any active writer:

```sh
systemctl --user disable --now lookout-ng-{collect,obs,backup}.timer
systemctl --user stop lookout-ng-{obs,collect,backup}.service
```

## Optional monitor instances

Before cutover, also inspect `monitoring.domains` and `monitoring.review` in
the shadow JSON. These compare visibility, not matching diagnoses. Inspect
KEV first, then unmatched query identities and one-sided findings. Verify
negative controls against their source. Never count missing, stale, disabled,
partial or incomparable evidence as agreement. Keep old and new timestamps.

The [template units](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html#template-files)
in `deploy/optional/` are deliberately outside the default installation.
Each instance runs **one** check against a published inventory. Only the
GitHub monitor receives a separate read-only bind of `config/monitor-github.token`
(mode `0400` or `0600`). Provision a dedicated credential limited to public
repository reads. Do not use the collector's token, mount a directory of secrets,
or put a token in a unit, environment variable or log. The generated GitHub unit
requires this file. Missing credentials must not cause an anonymous fallback.
Manual runs without `--github-token-file` are anonymous.

For an isolated trial prepare a separate `$ROOT/exp-monitors/` with its own restored `data/` and
`config/web.toml` resolving the same catalog. Use the same pinned image as
the trial's full collector. Render for inspection only:

```sh
test -f "$ROOT/exp-monitors/data/lookout.sqlite3"
test -f "$ROOT/exp-monitors/config/web.toml"
STAGE="$BUILD/monitor-units"
bash "$BUILD/deploy/optional/render-monitors.sh" "$IMAGE" "$ROOT/exp-monitors" "$STAGE"
for unit in "$STAGE"/*.timer; do
  systemd-analyze calendar "$(sed -n 's/^OnCalendar=//p' "$unit")"
done
sha256sum "$STAGE"/*
```

Render the same schedule for shadow and release. The table in
`deploy/optional/render-monitors.sh` is the only source of UTC slots and caps.
Registry has 120 HTTP seconds every five minutes, security and ecosystems
90 each every ten minutes, and license 60 every ten. The cap is 100 requests
per run. The service timeout adds 90 seconds for non-HTTP work. Registry
and license share a probe lock. Between the :03 and :08 registry starts,
the :06 license slot leaves one nominal minute on either side after HTTP
budgets. Timer jitter, startup and publication consume that margin.
The separate `--capacity-trial` switch is retired. Do not run a second
schedule or overlay host budget overrides.

These are candidate settings, not evidence of sustainable capacity. Measure
at least two six-hour cycles in isolation before starting the final 24-hour
window. Compare per-host `http_renewals`, overdue keys, skipped ticks and wall
time. For license, measure shared-cache operation and isolated recovery
separately. Count missing current and candidate release keys, not packages:
nine ten-minute slots can fetch at most 900 keys even without retries.
Do not count PyPI requests as Rust throughput. Even with zero latency,
2,059 cold keys take at least 21 registry ticks; seed a cold inventory before
measuring steady-state recovery. At 6.5 seconds between NVD request starts,
90 seconds permits at most 14 starts, not 14 guaranteed renewals. Even 42
single-page keys need at least three ticks. Prewarm a cold security cache and
check NVD and OSV renewals separately. OSV batches use the gaps between
due NVD requests. Only then may spare slots renew still-fresh NVD evidence;
do not extend freshness to hide backlog.

The renderer produces concrete `lookout-ng-monitor-<scope>` names so old
`lookout-ng-monitor@<scope>.container.d/budget.conf` files cannot override
them. Stop and disable the old instance timers before installing replacements;
archive their units and drop-ins to avoid duplicate writers. Do not install
the templates themselves. Install only approved rendered `.container` files
in the user Quadlet directory, dry-run, reload and compare the generated
`ExecStart` and timeouts against staging. Exercise each service manually,
e.g. `lookout-ng-monitor-registry.service`. Use the stream's published
catalog, not a separate trial DB, when preparing a full shadow window.
Check request counts, warm replay, expired inputs and writer contention.
Exit 75 means lock contention or changed publication inputs; 1 requires
review, even when HTTP cache warm-up made progress. A completed scan must
fit the cache lifetime and provider quota: if progress stalls, narrow the
selection or adjust the measured budget, not the correctness checks.

The default three timers do **not** renew optional checks. After approval
for a specific DB, install only its matching rendered timers in the user systemd
directory. Check the next firings before enabling any. These [calendar
slots](https://man7.org/linux/man-pages/man7/systemd.time.7.html) repeat every
ten minutes (five for registry and GitHub). EOL starts just after UTC midnight.
Slots are not lock reservations. Review exit codes
and completed JSON reports: exit 75 is a skipped tick even if systemd treats it
as success. Stop optional timers and OBS if full collection stops. Do not
extend evidence deadlines to hide missed refreshes.

### Optional published repository refresh

Keep the optional `lookout-ng-repocheck` unit on the **same** published
catalog, database and pinned image as the chosen shadow. The example
below stages the pair without installing, starting or enabling it.

```sh
TRIAL="$ROOT/exp-monitors"
unit=lookout-ng-repocheck
sed -e "s|^Image=.*|Image=$IMAGE|" -e "s|@MONITOR_ROOT@|$TRIAL|g"   "$BUILD/deploy/optional/$unit.container" > "$BUILD/$unit.container"
cp "$BUILD/deploy/optional/$unit.timer" "$BUILD/$unit.timer"
systemd-analyze calendar '*-*-* 00,06,12,18:05:15 UTC'
loginctl show-user "$USER" -p Linger
```

After a full collection, install the rendered container in the user Quadlet
directory and the timer in the user systemd directory. Use Quadlet dry-run,
daemon-reload, then run the service twice manually. Verify all three targets
and no repeated primary download when scope and metadata are unchanged.
The timer runs every six hours UTC with catch-up; the index expires after
24 hours. A skipped writer (75) is not a refresh. Check the next firing
and RPM metadata health, not just the timer state. If Linger=no, have an
administrator approve and run `loginctl enable-linger <service-user>` on
the shadow host, then verify a post-logout tick before unattended operation.

The P1 RPM preflight requires an audited stream profile with explicit
`spec_macros.dist` and `spec_macros.__python`. It checks both expansions
on every configured target. This is not proof of buildroot contents.

## 6. Measure the shadow window before cutover

Record the actual image IDs of the running Web and writer units, full preflight,
catalog digest, stream fingerprint and raw reports under one candidate directory.
Restart the window after a change. Record a raw `/api/v1/status?stream=creek`
JSON file every two minutes for at least 24 hours, in UTC timestamp order.
Use the same candidate's GitHub monitor stdout, one original JSON object per
invocation (`--summary` omits the long review list). Keep the raw journal
and compare scheduled starts with reported completions and exit codes,
including 75 and nonzero exits. Do not count a retry as a fresh scan.
For example, with journald and UTC window boundaries on the service host:

```sh
set -o pipefail
journalctl --user CONTAINER_NAME=lookout-ng-monitor-github \
  --since "$START_UTC" --until "$END_UTC" -o cat --no-pager > "$RUN_DIR/github.log"
jq -c 'select(.check == "github")' "$RUN_DIR/github.log" > "$RUN_DIR/github.jsonl"
test -s "$RUN_DIR/github.jsonl"
```

Confirm the filter selects this instance and that the output is intact; if
the journal includes non-JSON diagnostic lines, extract the original monitor
records separately. No run file, no release pass. Review the ordered samples
in a project environment on the **analysis** machine (not the service container):

```sh
PYTHONPATH="$PWD/src:$PWD" .venv/bin/python scripts/shadow_soak.py \
  --preflight "$RUN_DIR/preflight-container-full.json" \
  --github-runs "$RUN_DIR/github.jsonl" "$RUN_DIR"/status-*.json
```

Exit 2 means invalid input. Exit 1 lists blockers, including gaps over five
minutes, changed rules, revision regression, missing domains, a domain with
no renewed success, inconsistent counts or a stale final sample. Recovery
is measured separately, including the interval from the last fresh sample
through the first clean one. Clearing a backlog without a newer successful
check is not recovery. These are acceptance limits, not cache leases.

| Checks | Required freshness |
| --- | --- |
| rpm_spec, obs_build, requires | Every package checked and zero stale at every sample. |
| security, eol | Start clean. Recover within 15 minutes. |
| upstream_version, upstream_requirements | Recover within 45 minutes. |
| github | Recover within 75 minutes. Full scans must also span the window with no gap over 75 minutes, including the first and last intervals. |
| yanked, toolchain, license, ecosystem_requires | Recover within 90 minutes. While behind, set a new low for stale count with a newer successful check at least every 30 minutes. |

For an allowed initial backlog the clock starts at the first sample. Aggregate
progress does not prove that an individual key advanced. Check the actual
successful requests per tick and overdue keys separately; e.g. 2,000 distinct
six-hour resources require at least 28 renewals per five-minute tick on average,
even before early refresh, retries and skipped ticks.

No package errors are accepted by default: pass `--max-error-packages N` only
for a documented, reviewed baseline and verify the error identities separately.
Zero active checks trigger `missing_success:<domain>`. Review the reported
`min_active` against expected coverage separately; most checks apply to subsets. Keep the original files: the gate cannot see between samples.

Full GitHub scans require the same stream, catalog and stream fingerprint,
no package filter, at least one enabled package, no interruption and no
deferred links. Count each oldest issues-page timestamp once, not each
successful replay. Missing scans or gaps block release independently of
package freshness.

Exit 0 here covers sampled health and GitHub scans only. For the final
gate, wait for both inventories to publish the same Git HEAD. With writers
quiet, take the last sample, freeze the legacy export as in §5, reconcile
that exact file and take a fresh backup at the same NextGen revision.
Use synchronized clocks: the last status, both ends of the export download
and the NextGen worklist must fit inside **one** 300-second interval. The
legacy collector's last attempt is not the export time. If either snapshot
moves, capture a new window. Never re-date a historical export.

In a new private `$CLOSURE` directory, restore the backup as `restored.sqlite3`
(not a copy of a live WAL file). New snapshots need no writable mount.
For an older WAL-mode snapshot use a private, writable scratch directory
for the restored copy so SQLite can create sidecars. Keep the archive
read-only. Never use the live database directory for this check.

Copy `$LEGACY.window.json` to `legacy-window.json`,
the reconciliation output to `comparison.json` and the trusted candidate's
`candidate.txt` unchanged. Only a complete frozen JSON export has a digest
for closure; live URLs and summary ZIPs remain diagnostic inputs.
Capture `podman container inspect --format '{{.Image}}' lookout-ng-web`
on the service host as `web-image.txt`. Transfer the files privately to
the analysis host, then run:

```sh
PYTHONPATH="$PWD/src:$PWD" .venv/bin/python scripts/shadow_soak.py \
  --closure "$CLOSURE" --preflight "$RUN_DIR/preflight-container-full.json" \
  --github-runs "$RUN_DIR/github.jsonl" "$RUN_DIR"/status-*.json
```

The gate also checks the restored schema, integrity, foreign keys, pending
work and full worklist, and refuses a mismatched image, stream, scope,
snapshot or empty core comparison. Review all differences and exclusions:
a valid comparison can still expose regressions. Neither a final image ID
nor a matching database revision proves continuous deployment of that image.
Retain the unit logs and inspect each writer's image before routing traffic:

* Inspect `/api/v1/kev?stream=creek` (current feed, version and check/expiry
  times) and `/api/v1/security?stream=creek` (coverage counts and missing
  records). Recheck known KEV positives, withdrawals and license changes.
* Confirm the dedicated account has `Linger=yes`. Log out all of its
  interactive sessions, then verify a scheduled repo-check ran in their
  absence: retain the actual start, successful exit (not 75), and later
  repository check time for all targets. Review source failures, explicit
  ecosystem checks and any exceptions, not just timer status.
* Rehearse switching back to the previous endpoint. Keep the previous instance intact
  until a human signs off.
