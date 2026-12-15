<!--
SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>

SPDX-License-Identifier: MulanPSL-2.0
-->

# Storage and Query Kernel

This manual covers SQLite operations, online backup, and recovery (Sections 1 and 2) and storage or query contracts for domain and web callers (Sections 3 to 5).
See [architecture.md](architecture.md) for package import boundaries and [configuration.md](configuration.md) for `[runtime].db_path` settings.

## 1. Database Files and Deployment

### WAL Files and Directory Permissions

`open_writer()` configures SQLite in Write-Ahead Logging (`WAL`) mode (`SCHEMA_VERSION = 1`).
A live database uses three sibling files in the same parent directory:

* `<db_path>`: Primary SQLite database file.
* `<db_path>-wal`: Append-only write-ahead log frames awaiting checkpoint.
* `<db_path>-shm`: Shared-memory WAL index mapped by writer and reader processes.

SQLite `WAL` readers coordinate snapshot locks through `<db_path>-shm`.
In split-container deployments (`collector` and `web`), mount the container root filesystem read-only, but mount the database parent directory writable (`rw`) in both containers.
If a read-only mount blocks `<db_path>-shm` creation after a clean shutdown, `open_reader()` fails with `StorageError`.
`open_reader()` enforces read-only database semantics at the SQLite layer via URI `?mode=ro`, `PRAGMA query_only = ON`, and `PRAGMA trusted_schema = OFF`.

### Connection Validation and Fault Behavior

`open_writer()` inspects an existing file before switching non-WAL databases into `WAL` or executing DDL.
Rejected files leave the primary `<db_path>` bytes untouched (and keep `journal_mode` unchanged on non-WAL files, though SQLite's engine may materialize `-wal` / `-shm` sidecars when inspecting a file already flagged as `WAL`).

| Database State on Disk | `open_writer(db_path)` | `open_reader(db_path)` |
| :--- | :--- | :--- |
| Missing file or `0`-byte empty file (`user_version = 0`, no tables) | Creates parent directories, switches to `WAL`, initializes Schema v1, sets `revision = 0`. | Raises `StorageError`. |
| Non-empty file with `user_version = 0` and foreign tables | Raises `StorageError` without modifying `<db_path>` bytes or `journal_mode`. | Raises `StorageError`. |
| `PRAGMA user_version != 1`, missing required tables, missing `package_projection.has_active_observation` or `observations.attempt_fingerprint`, or missing required capability index names (`idx_capabilities_providers` and `idx_capabilities_consumers` partial indexes, plus `idx_capabilities_pkg`) | Raises `StorageError` without modifying `<db_path>` bytes. | Raises `StorageError`. |
| Initialized Schema v1 database | Opens `WAL` writer (`synchronous = NORMAL`, `foreign_keys = ON`, `trusted_schema = OFF`). | Opens read-only connection (`mode=ro`, `query_only = ON`, `trusted_schema = OFF`). |

Because Lookout NextGen is pre-release and all SQLite state is derived from upstream Git, OBS, and monitor probes, pre-release development databases created with earlier Schema v1 layouts are detected by required table, column, and index names (`recreate database`) rather than carrying full DDL introspection or in-place migration code.

## 2. Online Backup and Recovery

### Creating an Online Snapshot

Never copy `<db_path>` alone with `cp` or `rsync` while a writer runs.
Copying the main file without a matching `<db_path>-wal` state produces a corrupt or truncated database.

Use `backup_database(source_path, output_path, timeout_sec=30.0)` to capture a verified single-file snapshot while writers and readers remain online:

1. Refuses to overwrite `output_path` if any file or dangling symlink exists at that path.
2. Copies pages from `source_path` (`?mode=ro`) into a sibling `.snapshot-*.tmp` file in `output_path.parent`.
3. Runs `PRAGMA integrity_check` and Schema v1 verification under the `timeout_sec` deadline.
4. Calls `fsync` on the temporary file, publishes `output_path` atomically via `os.link()`, removes the temporary link, and `fsync`s `output_path.parent`.

Run this command from the repository root to verify live write, online snapshot isolation, and dynamic staleness:

```sh
python -c '
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from lookout.config import load_catalog_dir
from lookout.kernel import (
    FilterQuery, ObservationWrite, PackageSourceWrite, backup_database,
    commit_package_batch, open_reader, open_writer, query_packages, sync_catalog_streams,
)

with TemporaryDirectory() as tmp:
    db, snap = Path(tmp) / "live.sqlite3", Path(tmp) / "snap.sqlite3"
    with closing(open_writer(db, now=100)) as w:
        sync_catalog_streams(w, load_catalog_dir(Path("catalog/openruyi")), now=100)
        commit_package_batch(
            w,
            sources=(PackageSourceWrite("creek", "openssl"),),
            observations=(ObservationWrite.fresh(
                stream_id="creek", name="openssl", domain="security", fact_state="clean",
                fact_json="{}", input_fingerprint="fp1", stale_after_sec=60, next_due_at=200,
            ),),
            now=100,
        )
        backup_database(db, snap)
    with closing(open_reader(snap)) as r:
        fresh = query_packages(r, stream_id="creek", q="ssl", now=159)
        stale = query_packages(
            r, stream_id="creek", filters=FilterQuery.from_select_params(["check:stale"]), now=160
        )
        print("security:", fresh.items[0].security_state, "fresh_stale:", fresh.items[0].is_stale, "t160_stale:", stale.total)
'
```

Expected output:

```text
security: clean fresh_stale: False t160_stale: 1
```

### Restoring from a Snapshot

If you replace `<db_path>` while leaving an old `<db_path>-wal` file in place, SQLite replays stale frames onto the restored file.
If you delete `<db_path>-wal` before staging the replacement file and disk space runs out, the old database loses uncheckpointed frames.
Stage and verify the new file before retiring the old file set:

1. Stop all `collector` and `web` processes accessing `<db_path>`.
2. Copy the snapshot to a staged file in `<db_path>`'s directory, verify it with `open_reader()`, and `fsync` the staged file before touching live files.
3. Move `<db_path>`, `<db_path>-wal`, and `<db_path>-shm` together into a rollback directory so no old `-wal` or `-shm` sidecar remains at the destination.
4. Atomically move the verified staged file to `<db_path>` and `fsync` the parent directory. Do not start the service on partial failure.
5. Start the service processes.

## 3. Schema Ownership and Write Transactions

```text
PackageSourceWrite ---+
PackageBuildWrite ----+--> commit_package_batch() --> packages / package_capabilities / package_builds
UpstreamEvidenceWrite +      (BEGIN IMMEDIATE)    --> upstream_evidence / observations
ObservationWrite -----+                           --> package_projection / package_fts / dirty_capabilities
```

Every write runs inside `with write_tx(conn, now=ts):`, which executes `BEGIN IMMEDIATE`, increments `meta_state.revision` by `1`, and updates `meta_state.updated_at = ts` before `COMMIT`.
If any validation error or `sqlite3.Error` occurs, `write_tx()` executes `ROLLBACK` and leaves `revision` unchanged.

### Table Ownership

| Table | Primary Key | Owner / Entrypoint | Purpose |
| :--- | :--- | :--- | :--- |
| `meta_state` | `id` (`1`) | `write_tx`, `reconcile_meta_watermarks` | Singleton revision counter, `catalog_digest`, `next_stale_at`, and `dirty_count`. |
| `streams` | `stream_id` | `sync_catalog_streams`, `commit_package_batch` | Active catalog streams, `git_head_commit` checkpoints, upstream Git/OBS endpoints, and ordered `targets_json`. |
| `packages` | `pkg_id` (`UNIQUE(stream_id, name)`) | `PackageSourceWrite` | SPEC-owned package identity, version, `spec_commit`, `buildsystem`, and vendor flag. |
| `package_capabilities` | None (indexed edges) | `PackageSourceWrite` | Target-scoped `provides`, `requires_build`, and `requires_run` edges with constraints. |
| `package_builds` | `(pkg_id, target_id)` | `PackageBuildWrite` | OBS-owned per-target build state isolated from SPEC metadata. |
| `upstream_evidence` | `(domain, subject_key)` | `UpstreamEvidenceWrite` | Stream-independent upstream probe payloads, `etag`, staleness, and failure backoff. |
| `observations` | `(pkg_id, domain)` | `ObservationWrite` | Per-package domain `fact_state`, `check_state`, `input_fingerprint` (retained fact), `attempt_fingerprint` (latest attempt), `fact_json`, and `next_due_at`. |
| `package_projection` | `pkg_id` | `commit_package_batch` | Denormalized read-model row with domain states, `reverse_dep_count`, and `summary_json`. |
| `package_fts` | `rowid` (`= pkg_id`) | `commit_package_batch`, `trg_packages_fts_delete` | `FTS5 trigram` search index over `name`, `subpackages`, `upstream_id`, and `advisory_ids`. |
| `dirty_capabilities` | `(stream_id, capability_name, target_id)` | `commit_package_batch`, `drain_dirty_capabilities` | Cursor queue (`cursor_pkg_id`, `replay_required`) for super-node dependency fan-out. |

### Stream Sync and Inventory Isolation

* **Stream preservation and target lifecycle**: `sync_catalog_streams(conn, catalog, prune_missing=False)` updates active streams idempotently, preserves `streams.git_head_commit` unless `git_repo_url` or `git_branch` changes, and retains rows for temporarily disabled streams. On an existing stream, `sync_catalog_streams()` raises `StorageError` (rolling back `revision`) if a `target_id` changes its `architecture` (allocate a new `target_id` instead) or if a previously removed `target_id` is re-enabled while uncleaned `(stream_id, target_id)` rows still exist in `package_capabilities` or `package_builds`. Passing `prune_missing=True` deletes absent streams (`ON DELETE CASCADE` plus `trg_packages_fts_delete` cleans child rows and `package_fts`) and reconciles `meta_state.dirty_count` and `meta_state.next_stale_at`.
* **SPEC vs OBS ownership isolation**: `PackageSourceWrite` never deletes `package_builds`. `PackageBuildWrite` never overwrites `spec_commit` or `package_capabilities`. By default (`replace_all_targets=False`), `PackageBuildWrite` upserts only supplied targets; set `replace_all_targets=True` only when committing a full target snapshot. Within one `commit_package_batch()` call, each `(stream_id, name, target_id)` may appear at most once across `builds` (and `replace_all_targets=True` cannot be combined with another `PackageBuildWrite` for the same package). Resubmitting unchanged target build states performs zero `package_builds` row updates (the `write_tx()` commit still advances `meta_state.revision`), skips projection rebuilds, and triggers zero downstream invalidations.
* **`PackageSourceWrite` capability completeness** (`CapabilitySpec.target_id` always binds an explicit concrete build target; identical target profiles share evaluation in `SandboxPool` without collapsing persisted target identities):

| Input Condition | `package_capabilities` Storage Behavior |
| :--- | :--- |
| `capabilities=None`, `spec_commit` unchanged | Keeps existing capability rows untouched. |
| `spec_commit` changed (`capabilities=None` or partial) | Drops unverified prior-commit rows from the live graph (absence from the live graph is not a zero-dependency claim; observation evidence retains history and health). |
| `capabilities` provided, `evaluated_targets=None` | Replaces the complete capability snapshot across all targets. |
| `capabilities` provided, `evaluated_targets={...}` | Replaces rows only for targets in `evaluated_targets`. |
| Target in `evaluated_targets` has zero `capabilities` entries | Clears stored capability rows for that target. |
| Target failed evaluation (omitted from `evaluated_targets`, same `spec_commit`) | Retains prior capability rows for that target without interpreting failure as zero dependencies. |
| `evaluated_targets=set()`, same `spec_commit`, no removed target | Preserves existing rows untouched with zero capability table rewrites. |
| `active_targets={...}` excludes a retired target | Prunes stored capability rows belonging to removed stream targets regardless of `sync_catalog_streams` ordering. |
| `PackageSourceWrite.revoke_targets(...)` (`preserve_metadata=True`) | Requires an existing package (raises `StorageError` if unknown) and explicit target scope (`excluded_targets` or `active_targets`). Clears stored capability rows for confirmed excluded targets and retired targets outside `active_targets`, leaving existing `packages` metadata and unverified failed sibling target rows untouched. |
* **In-flight staleness guards**: External callers address packages strictly by `(stream_id, name)`. Staleness protection splits across three distinct checks:
  * **Deleted package (`in_flight=True`)**: Drops writes targeting a missing package (`dropped_stale_count`) instead of raising `StorageError`. On its own, `in_flight=True` does not check `spec_commit`.
  * **Superseded SPEC commit (`expected_spec_commit`)**: Implies `in_flight=True` and also drops writes when `packages.spec_commit` differs from `expected_spec_commit` (`dropped_stale_count`). Within one batch, paired `PackageBuildWrite` and `ObservationWrite(domain="obs_build")` entries for the same package share one atomic precondition and reject conflicting `expected_spec_commit` values.
  * **Same-commit rule or input changes**: Publishers must compare the dispatched `input_fingerprint` against the live collection plan before committing.
* **Finite JSON boundary**: `evidence_json` and `fact_json` (`fact_json` must decode to a JSON object) reject null characters, `NaN`, `Infinity`, and float literals overflowing IEEE-754 finite range (such as `1e999`).

## 4. Evidence Retention and Dependency Fan-Out

### Evidence and Observation Lifecycle

| Write Kind | Prior Row Match | Stored `check_state` | Payload & Timestamp Effect | `failure_count` |
| :--- | :--- | :--- | :--- | :--- |
| `fresh` | Any or none | `'ok'` (or `'degraded'` when `error` is set on `observations`) | Replaces JSON payload, sets `observed_at = checked_at = ts`, sets `stale_at = ts + stale_after_sec` (or `NULL` if `0` on observations), and records optional degraded sub-error in `last_error` (e.g., unavailable `rpm_spec` Git history with `"changelog": null`). | `0` |
| `revalidated` | Must exist with non-null JSON and matching `input_fingerprint` (else raises `StorageError`) | `'ok'` | Preserves `observed_at` and JSON payload, advances `checked_at = ts` and `stale_at = ts + stale_after_sec`. Skips `FTS5` rebuilds. Skips downstream cascades when prior `check_state` was already `'ok'`; revalidating a `'degraded'` `rpm_spec` or `obs_build` observation back to `'ok'` schedules downstream re-evaluation across all provided targets. | `0` |
| `failed` | Prior non-null JSON exists with **matching** `input_fingerprint` and `retain_prior_evidence=True` (default on `upstream_evidence`), or `retain_prior_fact=True` on `observations` | `'degraded'` | Retains prior JSON payload, `fact_state`, `input_fingerprint`, `observed_at`, and `stale_at`; updates `attempt_fingerprint` and `last_error`. | `1` when `attempt_fingerprint` changed; `failure_count + 1` on repeated failures of that same `attempt_fingerprint` |
| `failed` | No prior JSON, `retain_prior_evidence=False` on `upstream_evidence` (refuted cache), or `input_fingerprint` **changed** with `retain_prior_fact=False` | `'error'` | Clears stale JSON payload, `observed_at`, `stale_at`, and `etag` so refuted or superseded evidence is never reused. | `1` on new `attempt_fingerprint`; `failure_count + 1` on repeated failures of that same `attempt_fingerprint` |
| `inactive` | Any or none (`observations` only) | `'untracked'` or `'not_applicable'` | Clears `fact_json` and `stale_at = NULL`. Excluded from `has_active_observation` and `has_check_error`. | `0` |

### `rpm_spec` Domain Evaluation and Scheduling Contracts

* **Git changelog alignment**: `SpecFact.changelog` captures the authoritative last `changelog_limit` Git commits touching `SPECS/<package>/` reachable from `SpecFact.spec_commit` whenever a package is evaluated. Net-zero SPEC content reverts that skip `librpm` retain the prior `SpecFact` (and its self-consistent `spec_commit`) until the package's next actual evaluation. Detail views must display `SpecFact.spec_commit` as the observation provenance anchor. If `git log` fails transiently during a valid SPEC evaluation, `packages` and `package_capabilities` commit immediately while `SpecFact.changelog` stores `None` (`"changelog": null`, distinct from confirmed empty `[]`), `observations.check_state` enters `'degraded'`, and the collector retries after `retry_base_sec` to backfill history.
* **Target applicability vs partial failure vs full failure**: Targets excluded by `ExclusiveArch` or `ExcludeArch` (`RPMSPEC_NONE` vs `RPMSPEC_ANYARCH`) record `TargetSpecSummary.status = 'not_applicable'` with zero target capabilities and do not count as failures; packages excluded on all stream targets record `ObservationWrite.inactive(state='not_applicable')`. Partial target parse failures (`fact_state = 'partial'`, at least one target `'ok'` and at least one `'error'`) preserve last-known-good sibling target capabilities on unchanged commits and retry at a fixed `retry_base_sec` cadence without per-target scheduling tables. Full evaluation failures across all applicable targets retain the prior `SpecFact` (`retain_prior_fact=True`) and apply bounded exponential backoff via `attempt_fingerprint` and `failure_count`.
* **Cross-target version consensus**: When all `'ok'` targets agree on `version` (and other scalar preamble fields), `SpecFact` and `packages.packaged_version` record that consensus value. When `'ok'` targets diverge across architectures, package-level `version` is `None` (never treated as a collection failure or dependent on target declaration order) while per-target versions remain intact in `SpecFact.targets`.

### Bounded Capability Fan-Out

Provider mutations schedule consumer `requires` re-evaluation without rewriting unchanged consumer projections.
Changed `PackageBuildWrite` rows (insertions, state transitions, or `replace_all_targets=True` deletions, including batches paired with `ObservationWrite.fresh(domain="obs_build")` on an already-healthy observation) scope invalidation strictly to the changed `target_id`s; package-level observation health or standalone `fact_state` transitions (`failed`, `inactive`, recovery from non-`'ok'`, or standalone `rpm_spec` / `obs_build` writes) invalidate all provided targets of that package:

* **Distinct-package unit**: Consumer discovery deduplicates `pkg_id` per capability before applying `FANOUT_INLINE_LIMIT` or `DIRTY_DRAIN_BATCH_SIZE`, so packages declaring multiple version constraints or relations on the same capability never truncate fan-out slices.
* **Inline path (`|D| <= FANOUT_INLINE_LIMIT`)**: `commit_package_batch()` pulls `observations.next_due_at` forward to `ts` for active future `requires` observations (`next_due_at > ts`) and reports the exact number of rows advanced in `invalidated_downstream_count`.
* **Queued cursor path (`|D| > FANOUT_INLINE_LIMIT`)**: `commit_package_batch()` upserts one cursor row per changed `(stream_id, capability_name, target_id)` into `dirty_capabilities` (`meta_state.dirty_count` tracks pending capability cursors). If a capability mutates again while `cursor_pkg_id > 0`, `enqueue_dirty_capabilities()` sets `replay_required = 1` without resetting `cursor_pkg_id`, preventing tail starvation. `drain_dirty_capabilities(conn, batch_size=DIRTY_DRAIN_BATCH_SIZE)` advances up to `batch_size` distinct consumer packages per transaction until `dirty_capabilities` empties.
* **Due discovery (`query_due_dependency_checks`)**: Selects packages with `requires_build` or `requires_run` edges whose `requires` observation is missing or `'untracked'`, followed by active `requires` observations with `next_due_at <= now`. Policy-disabled `'not_applicable'` observations remain suppressed until an active observation is written.

## 5. Read Queries, Facets, and Staleness Clock

### Search, Filters, and Disjunctive Facets

`query_packages()` executes listing and facet aggregation on a single `read_tx()` WAL snapshot:

* **Keyword search (`q`)**: Trimmed before matching; values exceeding `MAX_SEARCH_LEN` raise `QueryError`. Inputs of `3+` characters match `package_fts` (`FTS5 trigram` case-insensitive substring over `name`, `subpackages`, `upstream_id`, and `advisory_ids`). Inputs of `1..2` characters use a case-folded prefix range on `idx_proj_stream_sort`.
* **Filter grammar (`FilterQuery.from_select_params`)**: Combines values within the same facet via `OR` and across distinct facets via `AND`. Enforces `MAX_QUERY_NODES` and `MAX_TARGET_FACETS` (`build:<target_id>`), raising `QueryError` on violations.
* **Pagination (`query_packages`)**: Requires `page >= 1` and `1 <= per_page <= MAX_PER_PAGE`, raising `QueryError` on violations, and clamps out-of-range `page` requests to the last available page.
* **Disjunctive facet counts**: Every returned facet bucket counts packages matching `q` and all active filters *except* that facet's own filter, preserving multi-select counts within the active dimension. Pass `facets=()` to skip facet SQL when only page items are needed.

### Health Facet (`check`) and Watermark Semantics

`check` evaluates three non-exclusive predicates dynamically against request timestamp `ts` (`now`):

| Token | SQL Predicate on `package_projection` | Notes |
| :--- | :--- | :--- |
| `check:error` | `has_check_error = 1` | True when any domain observation is `'error'` or `'degraded'`. |
| `check:stale` | `min_stale_at IS NOT NULL AND min_stale_at <= :ts` | Evaluates staleness dynamically with zero background database writes. |
| `check:ok` | `has_active_observation = 1 AND has_check_error = 0 AND (min_stale_at IS NULL OR min_stale_at > :ts)` | Excludes packages with zero `'ok'` / `'degraded'` observations (never-observed or all-inactive). |

Because a package can be both `error` (`degraded`) and `stale`, and unprobed packages match none of the three buckets, `ok + stale + error` does not equal `total`.

`meta_state.next_stale_at` stores only the minimum `min_stale_at` across all stored streams (including disabled streams retained without `prune_missing=True`) as of the last write transaction:

* If `next_stale_at IS NULL` or `now < next_stale_at`, zero observations have expired since `meta_state.revision`, so `(revision, 0)` uniquely identifies freshness in `O(1)`.
* If `now >= next_stale_at` and no writes occur, `revision` and `next_stale_at` remain constant while second and later packages (or sibling domains on the same package) cross their own `stale_at` deadlines. HTTP `ETag` / `304` caches must either query the current expiration boundary (`idx_proj_stale` for stream listings, `observations.stale_at` for package detail pages) or skip `304` reuse once `now >= next_stale_at`.
