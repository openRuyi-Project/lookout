<!--
SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>

SPDX-License-Identifier: MulanPSL-2.0
-->

# Configuration

This manual covers host operations (Sections 1 to 3) and catalog rule authoring (Sections 4 and 5).

## 1. Quick Start

### Default Run (No Overlay)

Lookout runs out of the box with the built-in catalog alone.
No host overlay file and no credential files are required:

```sh
lookout config-dump --catalog-dir catalog/openruyi
```

Without `--overlay`, Lookout enables all shipped streams, binds `127.0.0.1:8080`, stores state under `data/`, and queries upstream APIs with anonymous public quotas.

### Adding an Optional Host Overlay

Create a host overlay (`lookout.toml`) only when you need custom runtime paths, API credentials, mirror URLs, or local rule overrides:

```sh
mkdir -p /tmp/lookout-check && umask 077
printf 'ghp_example_token_value\n' > /tmp/lookout-check/gh.token

cat << 'EOF' > /tmp/lookout-check/lookout.toml
[runtime]
enabled_streams = ["2027"]
github_token_file = "/tmp/lookout-check/gh.token"

[streams."2027"]
display_name = "Local 2027"
EOF

lookout config-dump \
  --catalog-dir catalog/openruyi \
  --overlay /tmp/lookout-check/lookout.toml
```

Check three outcomes in the output:

* `stdout` lists only stream `"2027"`, with `"display_name": "Local 2027"`.
* `stdout` prints `"github_token": "***REDACTED***"`.
* `stderr` is empty.

Unrecoverable configuration errors exit with status `2`, write diagnostics to `stderr`, and leave `stdout` empty.
A broken hot catalog can log a warning to `stderr`, fall back to the built-in catalog, and still exit `0`.
Always inspect `stderr` during validation instead of checking exit status `0` alone.

## 2. Host Configuration (Optional Overlay)

### Configuration Sources and Fault Behavior

Lookout selects one complete base catalog: the hot catalog if usable, or the built-in catalog otherwise.
Lookout applies the optional host overlay last.
The hot catalog replaces the built-in catalog as a whole rather than patching individual files.

| Source | CLI / Config Entry | Required | Fault Behavior |
| :--- | :--- | :--- | :--- |
| **Built-in Catalog** | `--catalog-dir` (`catalog/openruyi/`) | Yes | Startup fails. Reload logs a warning and retains the last valid snapshot. |
| **Hot Catalog** | `runtime.hot_catalog_dir` | No | If missing or empty, Lookout uses the built-in catalog. If corrupt, Lookout logs a warning and falls back to the built-in catalog. |
| **Host Overlay** | `--overlay` (`lookout.toml`) | No | Startup fails. Reload logs a warning and retains the last valid snapshot. |

The selected base catalog must validate on its own before overlay patches apply.
An overlay cannot mask syntax errors, invalid field types, or dangling references in the base catalog.

### `[runtime]` Settings and Paths

Relative paths resolve against the process working directory, not the directory containing `lookout.toml`.
Use absolute paths in service deployments.

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `db_path` | `str` | `"data/lookout.sqlite3"` | SQLite database file path. |
| `data_dir` | `str` | `"data"` | Working directory for local state. |
| `listen_host` | `str` | `"127.0.0.1"` | HTTP bind address. |
| `listen_port` | `int` | `8080` | TCP port in `1..65535`. |
| `hot_catalog_dir` | `str` | `None` | Optional directory path for hot-reloaded base catalogs. |
| `enabled_streams` | `list[str]` | `None` (all) | Non-empty list of active stream IDs, deduplicated in order. |
| `github_token_file` | `str` | `None` | Path to a `0400` or `0600` regular file containing the GitHub token. |

Never write plaintext credentials in `lookout.toml`.
Use `github_token_file`, not an inline token. NVD requests are anonymous;
remove any `nvd_api_key_file` setting before upgrading. Unknown runtime keys
are rejected before opening credential files.

### Independent Overlay Tasks and Merge Rules

`lookout.toml` accepts five optional top-level tables (`[runtime]`, `[streams]`, `[versions]`, `[packages]`, and `[dependencies]`).
Include only the sections that match your operational task:

```toml
# Task A: Change port and storage paths (no tokens or rule patches needed)
[runtime]
db_path = "/var/lib/lookout/lookout.sqlite3"
data_dir = "/var/lib/lookout"
listen_port = 9000

# Task B: Point one stream to an internal Git mirror
[streams.creek]
git_repo_url = "https://git.internal.example/openRuyi.git"

# Task C: Pause a failing upstream track locally (inherited base bindings become untracked)
[versions]
avahi = false
```

Each overlay section follows specific merge granularity:

* **`[streams.<stream_id>]`**: Scalar and array fields replace base fields. `targets.<target_id>` merges individual target fields. Lookout validates all streams before `runtime.enabled_streams` filters active streams.
* **`[versions]`**: `__config__` merges individual scalar options. `<track_id> = { ... }` replaces the entire track. `<track_id> = false` removes the track, while rejecting any newly declared `[packages]` binding that references a missing track.
* **`[packages.<pkg>]` and `[packages.<pkg>.branches.<stream_id>]`**: Scalar and array fields replace base fields. `monitors` merges per monitor name so overriding `monitors.security` replaces the whole `security` identity while preserving `monitors.eol`.

## 3. Deployment and Hot Reload

### Hot Reload vs Service Restart

| Change Category | Fields / Inputs | Effect on `catalog_digest` | Runtime Effect on Reload |
| :--- | :--- | :--- | :--- |
| **Catalog rules** | Stream fields, target order, `enabled_streams`, `hot_catalog_dir`, `__config__`, tracks, `compare`, `watch`, `track_label`, `monitors`, diverging `branches` | Changes | Refreshes active catalog rules immediately on reload and reports affected packages. |
| **Secrets and commentary** | Rotated `*_file` secret contents, `notes` (shared or per-branch), TOML comments, key order | Unchanged | Refreshes credentials and commentary on the configuration snapshot immediately. |
| **Process bindings** | `listen_host`, `listen_port`, `db_path`, `data_dir` | Unchanged | Updates snapshot values only. Restart the service to rebind sockets or reopen storage paths. |

The Web reader checks the three local catalog files on each request. If the
directory, device, inode, mode, size, mtime and ctime match the previous read,
it reuses the validated base without reading the contents. A changed file set
must pass a byte digest check or a fresh parse. A change detected during the
read rejects that candidate. The reader still checks the overlay and secret
files. Use a local filesystem with reliable metadata and atomic replacement.
A Web refresh does not run collection or schedule work.

### Atomicity Boundaries

* **Single file**: Write each update to a temporary file in the same directory, then atomically replace the destination file.
* **Hot catalog directory**: Lookout opens `streams.toml`, `versions.toml`, `packages.toml`, and optional `dependencies.toml` through separate path reads. Flipping a directory symlink replaces the link itself atomically, but an in-flight reload can still read files across two versions. Publish each release into an immutable versioned directory, atomically update `hot_catalog_dir` in `lookout.toml`, and retain previous directories until active reloads finish:

```toml
# /etc/lookout/lookout.toml -> /catalogs/release-001, release-002, release-003
[runtime]
hot_catalog_dir = "/catalogs/release-003"
```

### Fallback Compatibility

If host overrides reference streams or tracks defined only in the hot catalog, fallback to the built-in catalog fails.
Validate `lookout.toml` against the built-in catalog before deployment:

```sh
lookout config-dump --catalog-dir catalog/openruyi --overlay /etc/lookout/lookout.toml
```

### Run a single collection pass and a reader

Use the same catalog, overlay and database path for both processes. Start the
collector on a host with the native Linux SPEC sandbox. Run one writer at a time.
Install the `upstream` extra in the collector environment. Put its `nvchecker`
executable on `PATH` so the worker can import the three bundled source plugins.
The reader needs neither this extra nor a background collector. It does not create the database.

```sh
lookout collect --catalog-dir catalog/openruyi --overlay /etc/lookout/lookout.toml --stream creek
lookout serve --catalog-dir catalog/openruyi --overlay /etc/lookout/lookout.toml
```

* Repeat `--stream` to select streams in first-occurrence order. Omit it to collect
  all active streams. Selection limits network and SPEC work, not catalog sync or
  draining the database-wide dependency queue. Unknown IDs fail before opening
  the database.
* A pass publishes each SPEC inventory before polling OBS, probes due upstream
  version tracks once across authorized streams, drains queued capability
  invalidations, evaluates per-target direct RPM dependencies, and evaluates
  upstream release requirement changes. A reader can see the new SPEC and the
  previous build, version, or dependency evidence together. Rerun `collect`
  after an interruption. Do not assume the entire pass committed or rolled back
  as a unit.
* If Git is offline, OBS and upstream version checks may still run against a
  previously published inventory for the same repository and branch. A new source
  has no such authority. Its first successful inventory must establish its own
  SPEC provenance even for identical files. Branches with the same Git URL share
  the bare object store, not HEADs.
* `serve` uses one Uvicorn worker. `--host` and `--port` override the runtime
  settings for that process only. An unavailable database leaves `/healthz` live
  and `/readyz` unavailable. Each listing or detail request hot-reloads catalog
  rules, `enabled_streams`, `hot_catalog_dir`, and `notes`
  without restarting; invalid overlay edits retain the last valid snapshot, and
  a corrupt `hot_catalog_dir` falls back to `--catalog-dir`. Restart `serve` to
  change `db_path`, `listen_host`, or `listen_port`.

`collect` writes one JSON report to stdout when it can finish the pass. Diagnostics
go to stderr. A null stage means no summary was produced. A committed stage may
have recorded failures. `retry_pending_packages` counts prior failed checks still
waiting for retry, not fresh skips. `drained_dirty_packages` counts visits, not
distinct packages across capabilities.

| Exit | Meaning |
| --- | --- |
| `0` | All selected stages produced usable results. Observed build failures, partial target results and isolated package errors are not stage outages. |
| `1` | A stage was blocked, failed, or had no usable package checks. Other streams continue. Fatal storage errors stop the pass and can prevent a report. |
| `2` | Invalid command arguments, catalog, overlay or selection. |

### Upstream version checks

Only streams with a published Git inventory participate. A single batch probes
each due track ID once. Each stream's `probed_tracks` counts the distinct probes
it uses. Do not sum these counts across streams. The two OpenSSL tracks have
different filters and are not interchangeable.

* The runner reports upstream values, not upgrade decisions. Lookout compares
  the packaged release or the upstream revision pinned by Source0. It does not
  compare the packaging repository's Git commit with an upstream branch.
* A failed comparison does not hide successful watches. `degraded_packages`
  includes partially available packages. If all tracks for a package fail,
  matching old evidence can remain visible, but it does not become fresh.
* If another writer changes the database during a probe, Lookout rejects the
  batch. Rerun `collect`. Do not replay its output as a new observation.

### Direct RPM dependency checks

Each stream evaluates parser-visible `BuildRequires` and `Requires` edges from
SPEC evaluation against `Provides` declarations on the same `(stream_id, target_id)`.
Distinct targets sharing an architecture (such as `rva23` and `rva20`) remain
isolated. The check runs locally against SQLite without external network requests.

* `satisfied` means every applicable target evaluated cleanly and every declared
  direct requirement matched at least one SPEC provider under `librpm` EVR range
  rules. It does not certify binary repository availability or full package-manager
  installability, because subpackage capabilities aggregate at the source package.
* `conflict` means a requirement has confirmed SPEC providers but none of their
  version ranges match. Check the constraint and candidate providers for that target.
* `unmet` means no provider declaration was seen for at least one requirement.
  The binary package may gain a generated capability during the build. Verify the
  target repository before treating this as a blocker. Neither state is an OBS failure.
  `unmet_packages` counts packages in either state. The `unmet` detail array
  lists conflicts first, up to 64 gaps per target; `unmet_count` is uncapped.
* `unknown` marks inputs that SPEC header evidence cannot prove or falsify,
  including failed or partial SPEC target parses, RPM boolean or rich expressions
  such as `(foo if bar)`, unexpanded macros, and unmatched file-path requirements
  such as `/bin/sh` that depend on built `%files` payloads.
* An excluded target or a successfully parsed target with no direct requirements
  is `not_applicable`. A failed parse is `unknown`, even when no edges survived.
  Package precedence is `conflict`, `unmet`, `unknown`, `satisfied`, then `not_applicable`.
* A retained provider declaration on a failed target cannot prove a match or a
  conflict. A current matching alternative still suffices. Without one, the result
  for that requirement is `unknown`. Expired SPEC evidence is treated the same way.
* Setting `monitors.requires = false` marks the package `untracked` and retains
  its previous verdict as history. Its own `Provides` remain available to other
  packages. Re-enabling the rule triggers a fresh evaluation.

### Upstream release requirement checks

`upstream_requirements` is separate from local RPM `requires` and can be disabled
independently with `monitors.upstream_requirements = false`.

* Release declarations are cached per exact `(ecosystem, name, version)`
  and shared across streams in `upstream_evidence`. M3.2 covers PyPI JSON API
  release metadata (`requires_python` and `requires_dist`) and does not unpack
  wheels or build sdists. Changing a mapping or target environment reuses
  unexpired declarations; it does not change the release key. See the
  [refresh and retry policy](storage.md#pypi-release-comparison).
* PEP 508 markers are evaluated strictly via `Marker.evaluate_prepared` against
  each target's architecture and the stream's observed `python` version, using
  defaults from `dependencies.toml`. Missing environment variables produce
  `unknown` instead of reading the host runtime.
* The indexed `upstream_requirements_state` projection summarizes upgrade impact:
  `compatible` (no new blockers), `blocked` (upgrade introduces unmet constraints),
  `existing_gap` (existing gap persists), `clears_gap` (candidate resolves gap),
  `unknown` (candidate fetch failed, unmapped, or incomplete marker),
  `not_applicable` (no applicable upgrade candidate, including `compare = false`
  or watch-only packages while still retaining current-release declarations), and
  `untracked` (disabled by policy).
* Use normalized PyPI keys such as `pypi.my-project`, not `pypi.My_Project`.
  The exact release endpoint must return the requested project and equivalent
  PEP 440 version. Missing or conflicting identity is a fetch error.
* A blocker is new only if the same dependency on the same target did not
  already fail. Missing baseline evidence cannot prove a new blocker.
  A candidate timeout does not remove the current release's requirements.
  Either fetch failure marks collection as degraded, independent of impact.
  A false marker is outside the default installation, not a satisfied check.
* Package mappings in `dependencies.toml` (`[packages]`, for example
  `"pypi.torch" = "python-torch"`) and `[environments.pep508]` participate in
  `catalog_digest`. Updating a mapping triggers local re-evaluation from cached
  release declarations without external HTTP requests.

### Reading upstream evidence

On a package detail page, the current tracking policy can differ from the
last comparison. The JSON detail response separates `upstream_tracking`
(effective settings for this stream) from `upstream_version` (recorded
evidence). `upstream_tracking.pending_collection` marks a previous result
when the comparison, series label, or active watches change. Run `collect`
to refresh it. A label or watch change alone does not invalidate a candidate
release. Notes are displayed but do not schedule a new collection.

## 4. Catalog Reference

Catalog maintainers edit `streams.toml`, `versions.toml`, `packages.toml`, and `dependencies.toml` inside `catalog/openruyi/` and validate changes directly with `lookout config-dump --catalog-dir catalog/openruyi`. The compact catalog under `tests/fixtures/catalog/` is for automated tests only, not for deployment.

### Naming Rules

Quote TOML keys that contain `.` or `@` so the parser treats them as single keys.

| Object | Pattern / Constraint |
| :--- | :--- |
| Stream ID | `1..64` characters matching `^[a-z0-9][a-z0-9._-]{0,63}$`. |
| Target ID, Architecture | Same identifier pattern as Stream ID. |
| Monitor name, Track option key | Same identifier pattern as Stream ID. |
| Package name | Non-empty printable string without leading/trailing whitespace or `@`. |
| Track ID | `<package>` or `<package>@<channel>`, where both parts follow Package name rules. |

### `streams.toml`

Each top-level `[<stream_id>]` table binds one distribution stream to a Git `.spec` repository and an OBS project.
All stream fields contribute to the stream fingerprint.
Target declaration order is significant because it defines UI column order, while field order inside one target is ignored.

| Field | Type | Required | Rules |
| :--- | :--- | :--- | :--- |
| `display_name` | `str` | Yes | Trimmed non-empty label. |
| `git_repo_url` | `str` | Yes | Printable URL without credentials or a leading `-`. |
| `git_branch` | `str` | Yes | Local branch name, e.g. `main` or `release/2027`, not a ref path, tag or revision expression. The collector uses only `refs/heads/<git_branch>`. |
| `obs_api_url` | `str` | Yes | HTTP(S) base URL without credentials, query, or fragment. |
| `obs_web_url` | `str` | No | HTTP(S) base URL without credentials, query, or fragment. |
| `obs_project` | `str` | Yes | Trimmed non-empty OBS project name. |
| `spec_macro_packages` | `list[str]` | No | Source package names without `@`. Defaults to `[]`. |
| `spec_macros` | table | No | Literal `__python` (/usr/bin/python3 or a minor-version path) and `dist` (dot-prefixed release suffix) only. No scripts, expansion or target overrides. Defaults to `{}`. |
| `targets.<target_id>` | `table` | Yes (1+) | Requires `label`, `repository`, and `architecture`. `(repository, architecture)` must be unique per stream. |

Target lifecycle rules on an existing database:

* **Architecture immutability**: Once a `target_id` is bound to an `architecture` on a stream, never rebind that `target_id` to a different `architecture`. Allocate a new `target_id` (such as `arm64` for `aarch64`) when introducing another architecture.
* **Retirement before re-enablement**: After removing a `target_id` from a stream, run collection and target cleanup before re-enabling that same `target_id` so stale per-target capabilities and builds never carry over without a fresh sync.

### `versions.toml`

`versions.toml` defines flat `nvchecker`-compatible version probing tracks.

* **`__config__`**: The batch runner accepts positive integers for `max_concurrency` and `http_timeout`. It controls `oldver`, `newver` and `keyfile` itself. It rejects other global options.
* **Default track (`<package>`)**: Matches the same-named source package unless `packages.toml` overrides `compare`.
* **Auxiliary track (`"<package>@<channel>"`)**: Never binds automatically. A package must reference it via `compare` or `watch`.
* **Track fields**: Requires `source` (`str`) plus scalar provider options. Base catalogs forbid `<track> = false`.

For the Cargo sparse index, declare the project and the maintenance line:

~~~toml
rust-syn-3 = {source = "crates_index", cratesio = "syn", series = "3"}
"rust-rkyv-0.8" = {source = "crates_index", cratesio = "rkyv", series = "0.8"}
~~~

A line is a positive major, a nonzero minor under 0, or an exact 0.0.patch.
The plugin and the registry cache use the same numeric SemVer selector.
Never mix a declared line with a URL or custom selection options. A custom
regex has no declared line: it cannot borrow a line's verdict and rejects
indexes with ambiguous active builds. A line is not a claim that another
major is a suitable upgrade. The exact archive identity still includes build
metadata for withdrawal checks. The lowercased index path is not the crate
name: spell it exactly as in the records. Historical indexes can predate
Cargo's build-metadata uniqueness rule. Select the highest non-yanked release
on the requested line first. If it has multiple active builds, reject that
selection rather than reporting an older version as latest. Exact duplicate
rows, mixed projects and missing withdrawal flags still invalidate selection.
See [Cargo index rules](https://doc.rust-lang.org/cargo/reference/registry-index.html)
and [offline proposals](monitoring.md).

The runner supports `anitya_stable`, `cpan`, `crates_index`, `cratesio`, `git`,
`gitea`, `github`, `gitlab`, `go_proxy`, `jq`, `pypi` and `regex`. Explicit
`url` and Git repository endpoints must use HTTPS without embedded credentials.
Use trusted catalog sources. The default 360-second and 16 MiB limits apply to
the worker lifetime and its stdout, not to individual network responses.

Version observation and version comparison split across two files:

| Setting | Responsibility |
| :--- | :--- |
| `versions.toml` track | Declares where and how to probe upstream versions or branch commits. |
| `packages.toml` `compare` / `branches.<stream>.compare` | Selects which defined track a package compares against on each stream. |

Maintenance series locking is declared explicitly per package and stream via auxiliary tracks (such as `"openssl@3.0"` with `include_regex`), never inferred from a stream-wide policy flag.

### `packages.toml`

Omitted packages use default rules: compare against the same-named track, with no extra `watch` tracks or configured `monitors`.

| Field | Type | Default | Fingerprint | Rules |
| :--- | :--- | :--- | :--- | :--- |
| `compare` | `str \| false` | `<package_name>` | Yes | Track ID for version comparison, or `false` to disable version comparison. `true` is rejected. |
| `watch` | `list[str]` | `[]` | Yes | Independent upstream track IDs to observe. |
| `track_label` | `str` | `None` | Yes | Trimmed label for the tracked release series. |
| `monitors.<name>` | `table \| false` | Omitted | Yes | Only the options and switches below are supported. |
| `notes` | `str` | `None` | **No** | Maintainer commentary. Editing `notes` does not trigger re-collection. |
| `branches.<stream_id>` | `table` | `{}` | Divergence only | One-level per-stream override accepting `compare`, `watch`, `track_label`, `monitors`, and `notes`. Nested `branches` is rejected. |

A monitor table replaces one complete rule. It cannot borrow a missing field
from a parent policy. Accepted forms:

| Table | Fields |
| :--- | :--- |
| `rpm_spec` | `local_sources`: filenames to stage. An empty list clears inherited files; SPEC collection cannot be switched off. |
| `security` | NVD: `vendor`, `product`, optional `part` (`a`, `h`, `o`). OSV: `ecosystem` (`PyPI`, `Go`, `crates.io`, `npm`, `GIT`) and `name`. Only GIT accepts `tag_prefix`. |
| `eol` | `product` and integer `cycle_parts` (1–3). |
| `upstream_requirements` | `current = true` opts Go or CPAN into checks even without a candidate. Alternatively, `go.include` lists 1–64 current components with `module`, `from_module` and `path`. |

Use `false` on the **domain**: `requires`, `upstream_requirements`, `ecosystem_requires`,
`security`, `eol`, `github`, `license`, `yanked` or `toolchain`. For example,
`monitors.upstream_requirements = false` disables both PyPI and Go/CPAN requirements
without disabling Go retractions. Omit the rule for normal scheduling.
`current = false`, command names such as `registry`, and `monitors.upstream_version`
are not switches.

In the matrix, `/api/v1/packages` and `/api/v1/worklist`, `action` filters on
the current rule (`tracking_mode`), not the last poll. The four values
partition the inventory, even before the first successful check:

* `comparison`: a resolved comparison track, with or without watches.
* `watching`: no resolved comparison, but at least one live binding to a watch.
* `disabled`: comparison explicitly off and no available watches.
* `untracked`: neither binding available and comparison not explicitly off.

By contrast, `select=version=untracked` selects the stored comparison state.
A watch can be configured, overdue or unavailable without producing an
upgrade candidate. Check the watch's own diagnostic and last successful probe.
The detail API returns `runtime_links` as a list of `name`, `owner`,
`constraint` and `targets` records instead of a name-to-targets map.
A subpackage can own the requirement. A matching name supports navigation,
not proof of dependency closure or version inheritance.

For example, Creek `gcc` watches `gcc16`. Review that binding when the
default compiler changes. Do not compare the wrapper's major with a compiler
release. Likewise, an OpenJDK GA tag does not include the packaged build
number. A Fedora `source_review.distribution_url` links to packaging history
without choosing a Fedora branch.

`compare` and `watch` operate independently:

| Policy Configuration | Effective Behavior |
| :--- | :--- |
| No entry in `packages.toml` | Compares against the same-named upstream track. |
| `compare = false` | Disables comparison. Without a watch, no upstream observation is requested. |
| `compare = false`, `watch = ["pkg"]` | Disables version comparison, while still observing `"pkg"` releases. |
| `compare = "pkg@lts"` | Compares against `"pkg@lts"`. |
| `compare = "pkg@lts"`, `watch = ["pkg"]` | Compares against `"pkg@lts"` and observes mainline `"pkg"` alongside it. |

When adding `[<package>.branches.<stream_id>]`, write the parent entry as a standard `[<package>]` table rather than an inline table:

```toml
[openssl]
track_label = "4.x"
monitors = { security = { vendor = "openssl", product = "openssl" }, eol = { product = "openssl", cycle_parts = 2 } }

[openssl.branches."2027"]
compare = "openssl@3.0"
track_label = "3.0-lts"
monitors = { eol = false }
```

This configuration produces the following effective policies across streams `"creek"` and `"2027"`:

| Effective Field | `creek` | `2027` |
| :--- | :--- | :--- |
| `compare` | `openssl` | `openssl@3.0` |
| `track_label` | `4.x` | `3.0-lts` |
| `monitors.security` | Enabled (`openssl/openssl`) | Inherited (`openssl/openssl`) |
| `monitors.eol` | Enabled (`cycle_parts = 2`) | Disabled (`false`) |

Branch overrides follow four rules:

1. Omitted fields inherit the package's shared policy.
2. Array fields such as `watch` replace the shared list instead of appending to it.
3. Each `monitors.<name>` entry replaces that monitor's configuration as a whole without affecting sibling monitors.
4. Branch overrides never modify the shared policy used by other streams.

## 5. Catalog Authoring Recipes

### Observe Upstream Without Version Comparison

The distribution maintains its own snapshot for `avahi`.
Lookout observes upstream releases without treating them as upgrade candidates:

```toml
# packages.toml
avahi = { compare = false, watch = ["avahi"], notes = "Distro snapshot diverges from upstream tags." }
```

### Track a Dedicated Maintenance Series on One Stream

Define the series track in `versions.toml`, then bind only the LTS stream in `packages.toml`:

```toml
# versions.toml
openssl = { source = "git", git = "https://github.com/openssl/openssl.git", prefix = "openssl-", include_regex = '^openssl-4[.][0-9]+[.][0-9]+$' }
"openssl@3" = { source = "git", git = "https://github.com/openssl/openssl.git", prefix = "openssl-", include_regex = '^openssl-3[.][0-9]+[.][0-9]+$' }
"openssl@3.0" = { source = "github", github = "openssl/openssl", use_max_tag = true, prefix = "openssl-", include_regex = '^openssl-3\.0\.[0-9]+$' }

# packages.toml
[openssl-3.branches.creek]
compare = "openssl@3"
track_label = "3.x"

[openssl]
track_label = "4.x"

[openssl.branches."2027"]
compare = "openssl@3.0"
track_label = "3.0-lts"
```

### Disable One Monitor Without Affecting Siblings

```toml
# packages.toml
[openssl.monitors]
security = { vendor = "openssl", product = "openssl" }
eol = false
```

### Stage Local SPEC Auxiliary Files

When a package's `.spec` evaluates sibling files in `%{_sourcedir}` during header parsing (such as `%include`, `%load`, or a patch series list), declare up to 16 distinct flat regular Git filenames (`<= 1 MiB` each, without path separators) under `monitors.rpm_spec.local_sources`:

```toml
# packages.toml
pam = { monitors = { rpm_spec = { local_sources = ["macros.pam"] } } }
```

### SPEC Cache Invalidation

Each worker reports its parser identity before receiving a SPEC. It covers the worker
script, RPM version, loaded `librpm*` and `_rpm.*` binaries and standard system
configuration (`rpmrc`, `platform`, `macros`, `macros.*`, Lua and file attributes
under `/usr/lib/rpm` and `/etc/rpm`, plus `/etc/rpmrc`). Keep those inputs immutable
during a run. Unreadable inputs, symlinked configuration directories or a different
identity on worker rotation stop collection rather than renewing old facts.

Changing the parser invalidates even fresh SPEC facts on the next run. A Web-only
change does not. Declare repository inputs via `spec_macro_packages` or
`local_sources`; arbitrary external macro loaders are outside this cache contract.

Creek declares `spec_macros = { __python = "/usr/bin/python3", dist = ".or" }`
from its [build profile](https://github.com/openRuyi-Project/openRuyi/blob/a6ae59f28ff6409c1de4237df7ee2cf426c1ee8a/.github/build/_config#L44-L60).
Refresh these literals together with the profile. They enter the stream fingerprint
and each sandbox evaluation identity. Do not import the build script itself.
A profile change requires a full collection before resuming status-only polls.

A bootstrap check is not the real test provider. It accepts flags using
[RPM's `(-)` convention](https://rpm.org/docs/6.0.x/man/rpm-macros.7) but remains
unresolved unless the SPEC supplies test commands. For the single-name
`%requires_ge` macro that queries the buildroot RPM database, retain the name
and symbolic lower bound. A source scan cannot infer this version from the
collector or a repository candidate. The constraint remains unknown even if
the package's other declarations can be evaluated. No binary is certified by this scan.

With a current repository index, the package page and `/dependencies` show
published providers and, where unambiguous, the released consumer's actual
`Requires` lower bound on that same target. These observations describe a past
build. They remain in the unknown count and appear separately under `buildroot`
in `/api/v1/dependencies`, never as matches or gaps.
