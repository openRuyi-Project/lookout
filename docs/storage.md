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

`open_writer()` configures SQLite in Write-Ahead Logging (`WAL`) mode (`SCHEMA_VERSION = 3`).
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
| Missing file or `0`-byte empty file (`user_version = 0`, no tables) | Creates parent directories, switches to `WAL`, initializes Schema v3, sets `revision = 0`. | Raises `StorageError`. |
| Non-empty file with `user_version = 0` and foreign tables | Raises `StorageError` without modifying `<db_path>` bytes or `journal_mode`. | Raises `StorageError`. |
| `PRAGMA user_version != 3`, missing required tables or the `observations` view, missing `streams.spec_catalog_digest`, `package_projection.has_active_observation`, `observation_checks.attempt_fingerprint` or `observation_facts.fact_json`, or missing required capability index names (`idx_capabilities_providers` and `idx_capabilities_consumers` partial indexes, plus `idx_capabilities_pkg`) | Raises `StorageError` without modifying `<db_path>` bytes. | Raises `StorageError`. |
| Initialized Schema v3 database | Opens `WAL` writer (`synchronous = NORMAL`, `foreign_keys = ON`, `trusted_schema = OFF`). | Opens read-only connection (`mode=ro`, `query_only = ON`, `trusted_schema = OFF`). |

Reopening an initialized writer runs [SQLite planner maintenance](https://www.sqlite.org/pragma.html#pragma_optimize).
It skips lock contention and does not advance the business revision.
For a long-lived writer, run `PRAGMA optimize` outside a transaction after the first large
import and during idle maintenance. Never run this in the page reader.

### Upgrading a development database

The writer requires SQLite JSON functions and FTS5 with the trigram tokenizer.
Schema v3 adds nullable `streams.spec_catalog_digest`. A v2 HEAD cannot attest
which rules produced the inventory. Readers, writers and the backup helper
reject older files. There is no automatic migration or destructive rebuild.

Before switching, use the **old** release to take and verify a backup. Stop both
processes and retain the old database and its sidecars. Start the new writer on a
**new path**, synchronize the catalog, collect SPEC, then run a full OBS poll.
Point the matching reader at that database. A fresh collection does not recreate
lost historical evidence. If that history must stay online, defer the upgrade.
To roll back, restore the old binaries and their matching database together.

## 2. Online Backup and Recovery

### Creating an Online Snapshot

Use `lookout backup --catalog-dir catalog/openruyi --overlay web.toml --directory /backups`
for a timestamped file, or `--output /backups/before-upgrade.sqlite3`. Use the
token-free overlay and a separate existing directory. Verify by opening a
**disposable copy** with `open_reader`, comparing revision and inventory counts
against the snapshot, and exercising a known filtered query before promotion.
Never restore over a live database or reuse WAL sidecars from another snapshot.

Never copy `<db_path>` alone with `cp` or `rsync` while a writer runs.
Copying the main file without a matching `<db_path>-wal` state produces a corrupt or truncated database.

Use `backup_database(source_path, output_path, timeout_sec=30.0)` to capture a verified single-file snapshot while writers and readers remain online:

1. Refuses to overwrite `output_path` if any file or dangling symlink exists at that path.
2. Copies pages from `source_path` (`?mode=ro`) into a sibling `.snapshot-*.tmp` file in `output_path.parent`.
3. Switches **only the copy** to `journal_mode=DELETE` and verifies that SQLite accepted it.
   The snapshot opens on a read-only volume without WAL sidecars. The live database stays in WAL mode.
4. Runs `PRAGMA integrity_check` and Schema v3 verification under the `timeout_sec` deadline.
5. Calls `fsync` on the temporary file, publishes `output_path` atomically via `os.link()`, removes the temporary link, and `fsync`s `output_path.parent`.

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
5. Start the writer first. `open_writer()` re-enables WAL on the writable restored copy.
   Start Web after that transition, not while a reader could block the mode switch.

## 3. Schema Ownership and Write Transactions

```text
PackageSourceWrite ---+
PackageBuildWrite ----+--> commit_package_batch() --> packages / package_capabilities / package_builds
UpstreamEvidenceWrite +      (BEGIN IMMEDIATE)    --> upstream_evidence / observation_checks / observation_facts
ObservationWrite -----+                           --> package_projection / package_fts / dirty_capabilities
```

Every write runs inside `with write_tx(conn, now=ts):`, which executes `BEGIN IMMEDIATE`, increments `meta_state.revision` by `1`, and updates `meta_state.updated_at = ts` before `COMMIT`.
If any validation error or `sqlite3.Error` occurs, `write_tx()` executes `ROLLBACK` and leaves `revision` unchanged.

### Publication scope

Pass one `publication` to `commit_package_batch`. It bounds the collector's
authority over the database. It is not an ordered script of edits.

| Scope | Allowed input | Meaning of absence |
| :--- | :--- | :--- |
| `SpecInventory(stream_id, catalog, previous_head, head, names)` | Source writes and `rpm_spec` observations for names in the complete frozen set | Names missing from the set retire. Names with no write keep their prior state. `previous_head=None` requires an unset HEAD. |
| `ObsPoll(stream_id, catalog)` | OBS checkpoints, full target snapshots and `obs_build` observations | A fresh fact requires its snapshot. A missing target in that snapshot is removed. No package is retired. |
| `VersionPoll(revision, stream_ids)` | Shared `upstream_version` evidence and package observations on selected streams | No inventory edits. A changed revision invalidates the in-flight batch. |
| `RequiresEval(stream_id, revision)` | Only `requires` observations on that stream | Any intervening write invalidates the batch, including provider-only changes. |
| `UpstreamRequirementsPoll(revision, stream_ids)` | Shared `upstream_requirements` release metadata and per-stream package observations | No inventory edits. A changed revision invalidates the in-flight batch. |
| `MonitorPoll(stream_id, revision)` | Shared `monitor_http` resources and opt-in [release observations](monitoring.md) | No inventory edits. Incomplete passes can cache HTTP work but cannot clear prior findings. |
| No publication | Trusted local writes, including partial target updates and other domains | No authority to prune a stream or advance Git HEAD. Not a substitute for a collector's scope. |

* A version batch reads authorized inventories and cached tracks at one revision.
  Network I/O runs outside the transaction. Under the write lock, the batch must
  still match that revision. This assumes one collector process at a time.
* When SPEC changes, the projection retains the last upstream value. It reports
  `unknown` instead of applying a verdict for a different SPEC commit or version.
  Detail responses retain the original fact as historical evidence.
* **For SPEC and OBS, before I/O and again under the write lock**, `read_synced_head` checks active
  membership, stream fingerprint and catalog digest. SPEC also compares the previous
  HEAD before replacing it. A retired stream can still have a row. A changed catalog,
  even for unrelated policy edits, requires a new poll. Do not retry the old write.
* Reject duplicate sources or builds per `(stream_id, name)`, observations per
  `(stream_id, name, domain)` and upstream evidence per `(domain, subject_key)`.
  Put all targets of a package in one mapping, including for a partial update.
  Writes outside the selected streams and conflicting anchors fail before mutation.
* One stale **package** is not a stale **stream**. A superseded package and its
  paired build result can be dropped while the rest of an authorized poll commits.

### Table Ownership

| Table | Primary Key | Owner / Entrypoint | Purpose |
| :--- | :--- | :--- | :--- |
| `meta_state` | `id` (`1`) | `write_tx`, `reconcile_meta_watermarks` | Singleton revision counter, `catalog_digest`, `next_stale_at`, and `dirty_count`. |
| `streams` | `stream_id` | `sync_catalog_streams`, `commit_package_batch` | Active catalog streams, `git_head_commit` checkpoints, upstream Git/OBS endpoints, and ordered `targets_json`. |
| `packages` | `pkg_id` (`UNIQUE(stream_id, name)`) | `PackageSourceWrite` | SPEC-owned package identity, version, `spec_commit`, `buildsystem`, and vendor flag. |
| `package_capabilities` | None (indexed edges) | `PackageSourceWrite` | Target-scoped `provides`, `requires_build`, and `requires_run` edges with constraints. |
| `package_builds` | `(pkg_id, target_id)` | `PackageBuildWrite` | OBS-owned per-target build state isolated from SPEC metadata. |
| `upstream_evidence` | `(domain, subject_key)` | `UpstreamEvidenceWrite` | Shared upstream probe payloads, `etag`, staleness, and failure backoff. |
| `observation_checks` | `(pkg_id, domain)` | `ObservationWrite`, dependency scheduling | State, attempt and retained fingerprints, timing, retries. |
| `observation_facts` | `(pkg_id, domain)` | `ObservationWrite` | Fact JSON. A child of the check, removed on cascade or explicit invalidation. |
| `observations` | `(pkg_id, domain)` | Read-only view | Check with optional fact. Use this for details, not scheduling. |
| `package_projection` | `pkg_id` | `commit_package_batch` | Denormalized read-model row with domain states, `reverse_dep_count`, and `summary_json`. |
| `package_fts` | `rowid` (`= pkg_id`) | `commit_package_batch`, `trg_packages_fts_delete` | `FTS5 trigram` search index over `name`, `subpackages`, `upstream_id`, and `advisory_ids`. |
| `dirty_capabilities` | `(stream_id, capability_name, target_id)` | `commit_package_batch`, `drain_dirty_capabilities` | Cursor queue (`cursor_pkg_id`, `replay_required`) for super-node dependency fan-out. |

### Stream Sync and Inventory Isolation

* **Stream preservation and target lifecycle**: `sync_catalog_streams(conn, catalog, prune_missing=False)` updates active streams idempotently, rejects changes to `git_repo_url` or `git_branch` on a populated stream (allocate a new ID), and retains rows for temporarily disabled streams. On an existing stream, `sync_catalog_streams()` raises `StorageError` (rolling back `revision`) if a `target_id` changes its `architecture` (allocate a new `target_id` instead) or if a previously removed `target_id` is re-enabled while uncleaned `(stream_id, target_id)` rows still exist in `package_capabilities` or `package_builds`. Passing `prune_missing=True` deletes absent streams (`ON DELETE CASCADE` plus `trg_packages_fts_delete` cleans child rows and `package_fts`) and reconciles `meta_state.dirty_count` and `meta_state.next_stale_at`.
* **Target ownership**: Source writes never delete builds. Build writes never replace SPEC metadata or capabilities. Local `PackageBuildWrite` defaults to a patch. A full snapshot uses `replace_all_targets=True`. Identical target states alone cause no build writes, projection rebuilds or dependency invalidations.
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
| `revalidated` | Must exist with non-null JSON and matching `input_fingerprint` (else raises `StorageError`) | `'ok'` | Preserves `observed_at` and JSON payload, advances `checked_at = ts` and `stale_at = ts + stale_after_sec`. Skips `FTS5` rebuilds. Skips downstream cascades when prior `check_state` was already `'ok'`; revalidating a `'degraded'` `rpm_spec` observation back to `'ok'` schedules downstream re-evaluation across all provided targets. | `0` |
| `failed` | Prior non-null JSON exists with **matching** `input_fingerprint` and `retain_prior_evidence=True` (default on `upstream_evidence`), or `retain_prior_fact=True` on `observations` | `'degraded'` | Retains prior JSON payload, `fact_state`, `input_fingerprint`, `observed_at`, and `stale_at`; updates `attempt_fingerprint` and `last_error`. | `1` when `attempt_fingerprint` changed; `failure_count + 1` on repeated failures of that same `attempt_fingerprint` |
| `failed` | No prior JSON, `retain_prior_evidence=False` on `upstream_evidence` (refuted cache), or `input_fingerprint` **changed** with `retain_prior_fact=False` | `'error'` | Clears stale JSON payload, `observed_at`, `stale_at`, and `etag` so refuted or superseded evidence is never reused. | `1` on new `attempt_fingerprint`; `failure_count + 1` on repeated failures of that same `attempt_fingerprint` |
| `inactive` | Any or none (`observations` only) | `'untracked'` or `'not_applicable'` | Clears the stale deadline. Drops the fact by default. With `retain_prior_fact=True`, keeps the historical payload, fingerprint and observation times. Excluded from `has_active_observation` and `has_check_error`. | `0` |

A heartbeat updates the check and verifies the fact key without reading or rewriting
the JSON payload. A missing key or fingerprint mismatch rejects the transaction.
A single-domain batch of healthy renewals can update only projection clocks.
It still advances `updated_at`, the domain deadline and the earliest package deadline
in the same transaction. Missing projections and health transitions use the full
projection builder. SQL chunks do not split publication into separate revisions.

### `rpm_spec` Domain Evaluation and Scheduling Contracts

| Situation | Contract |
| :--- | :--- |
| Remote fetch | Supply a dedicated bare repository or an empty or new directory. A worktree is not a fetch cache. Fetch and resolve the same `refs/heads/<git_branch>`. |
| Offline scan | Use a local repository root and its exact local branch. No tracking-ref preference, revision expressions or tag lookup. |
| No packages in the tree | Fail the automatic scan without advancing HEAD or clearing the stream. Retire a whole stream explicitly through catalog administration. |
| Multiple direct SPEC entries under `SPECS/<name>/` | Prefer `<name>.spec`. Otherwise require exactly one. Ambiguity fails that package without selecting the first filename. No direct SPEC means this directory is not a package. |

* **Git changelog alignment**: `SpecFact.changelog` captures the authoritative last `changelog_limit` Git commits touching `SPECS/<package>/` reachable from `SpecFact.spec_commit` whenever a package is evaluated. Net-zero SPEC content reverts that skip `librpm` retain the prior `SpecFact` (and its self-consistent `spec_commit`) until the package's next actual evaluation. Detail views must display `SpecFact.spec_commit` as the observation provenance anchor. If `git log` fails transiently during a valid SPEC evaluation, `packages` and `package_capabilities` commit immediately while `SpecFact.changelog` stores `None` (`"changelog": null`, distinct from confirmed empty `[]`), `observations.check_state` enters `'degraded'`, and the collector retries after `retry_base_sec` to backfill history.
* **Target applicability vs partial failure vs full failure**: Targets excluded by `ExclusiveArch` or `ExcludeArch` (`RPMSPEC_NONE` vs `RPMSPEC_ANYARCH`) record `TargetSpecSummary.status = 'not_applicable'` with zero target capabilities and do not count as failures; packages excluded on all stream targets record `ObservationWrite.inactive(state='not_applicable')`. Partial target parse failures (`fact_state = 'partial'`, at least one target `'ok'` and at least one `'error'`) preserve last-known-good sibling target capabilities on unchanged commits and retry at a fixed `retry_base_sec` cadence without per-target scheduling tables. Full evaluation failures across all applicable targets retain the prior `SpecFact` (`retain_prior_fact=True`) and apply bounded exponential backoff via `attempt_fingerprint` and `failure_count`.
* **Cross-target version consensus**: When all `'ok'` targets agree on `version` (and other scalar preamble fields), `SpecFact` and `packages.packaged_version` record that consensus value. When `'ok'` targets diverge across architectures, package-level `version` is `None` (never treated as a collection failure or dependent on target declaration order) while per-target versions remain intact in `SpecFact.targets`.

SPEC capabilities are declarations visible to the parser in a target macro environment.
They identify candidates for dependency evaluation. They do not include every dependency
generated from installed files and do not establish repository availability.

Version and PyPI collectors read only the SPEC package name, commit, version
and source references. The first three must match the inventory snapshot.
A different packaged version at the same commit invalidates the comparison,
not the upstream probe. The first pass after this change recomputes affected
comparisons from cached evidence. This projection does not validate targets
or history. Use the full SPEC decoder when consuming those fields.

The directory name is the package key (`SpecFact.name`), even when librpm
reports a different `rpm_name`. Only successful targets supply RPM names.
Runtime edge owners belong to the target fact, not to the deduplicated static
graph. Do not relabel retained facts from a failed evaluation.

### Published binary capabilities

The optional [repository check](monitoring.md#cross-check-a-spec-gap-against-published-rpms)
stores one sparse `upstream_evidence` row per stream/target and OBS coordinate
under `rpmmd`. The HTTPS endpoint belongs to the input fingerprint. If present,
the OBS project and repository tag must agree with the catalog. Match only the
configured architecture and noarch binaries. Never pool two targets by CPU.

The supported [RPM-MD](https://en.opensuse.org/openSUSE:Standards_Rpm_Metadata)
profile requires SHA-256, byte lengths for compressed and expanded primary XML,
and gzip. The limits are 256 KiB for repomd, 16 MiB compressed, 160 MiB expanded
and 8 MiB for the saved projection. The checksums bind the data to the fetched
manifest, not to a signing identity. No partial scan is published.

The `rpmmd-v2` projection joins a binary's `rpm:sourcerpm` to a unique
source location basename in the same target; no suffix stripping or package
alias inference. Keep all declarations for each indexed capability, not just
the current requesters: another consumer can appear before the next scan.
Source Version lists are independent of missing dependencies. Unbound or
ambiguous owners do not erase known providers.

An empty provider list records a scanned name. An absent key says nothing.
Only listed issues are projected, never those hidden by the per-target cap.
The detail read joins current evidence after ETag validation; snapshot expiry
also invalidates the validator without a write. No binary observation mutates
`requires_state`, SPEC edges, impact counts, or the OBS fast path.

### OBS status and source evidence

Use `lookout.domains.obs_build.view.read_source_matches(conn, stream, names, now=...)`
for current answers. It reads a batch in one SQLite snapshot. The stored
`ObsBuildFact.source_success` describes the last assembled evidence, not its age.
A build fact requires both `obs_api_url` and `obs_project`. Old facts missing the
service URL fail decoding. Never infer the origin from today's settings. If such
records exist, [start a new database](#upgrading-a-development-database).

OBS fingerprints include the encoded JSON bytes. Preserve field and target
order and store each target ID only as its map key. A change to the encoded
shape can invalidate a whole stream even when no build changed.

OBS XML must use unqualified element names, no DTD, at most 32 levels and at
most 16 MiB. Unsupported encodings and namespaces are parse errors, not empty
inventories.

* Status heartbeats renew only the status observation. A missing, stale or mismatched
  project, source index or status cannot certify a current match.
* A matching source hash remains positive evidence across a history outage. A negative
  needs fresh history for that target. A stream timer does not prove that a new package
  participated in an earlier poll. An `unchanged` record does not date a new artifact.
* Pair each fresh OBS fact with its checked target snapshot, even when only the source or
  details changed. The kernel compares the snapshot in the transaction and writes only
  differences. Omitting the snapshot means the affected targets are unknown.
  A missing target row prevents the fast path from confirming the old projection.
* Collector fingerprint version 2 invalidates version 1 scheduling checkpoints. Run a
  full poll after a fingerprint change. This does not make older database layouts compatible.

**Missing, invalid and unavailable are different.** No stored project payload means
no evidence. A present payload must encode an inventory of distinct flavor names,
a source index of revision/hash pairs, a check time and an optional error. A
malformed checkpoint or a decoded fact naming another package raises `ValueError`.
Do not replace it with an empty success or retry it as a network failure.
A genuine upstream outage uses the failure rules above. For example, on the first
source-index failure an empty index with no check time and a diagnostic is valid,
but cannot establish a match.

The reader can reuse decoded project metadata by exact content, not the current answer.
A status heartbeat does not extend source or history deadlines. Do not issue HTTP 304
for a source-match view solely from the package projection watermark in Section 5.

### Build identity across configuration changes

A target ID selects a column. It does not identify a build by itself. Match the OBS
API, project, repository and architecture before assigning a saved result to that
column. Changing the label or web URL does not invalidate a build. Rebinding an
architecture still requires a different target ID.

Before stream sync, the Web reader masks mismatched cells and omits their facets.
On sync, a repository or service change removes the affected live cells and facet
rows in the same transaction. Historical OBS observations keep their original coordinates. The
aggregate build state describes the last observation, not a newly confirmed build.

### Bounded Capability Fan-Out

Provider mutations schedule consumer `requires` re-evaluation without rewriting unchanged consumer projections.
The evaluator reads SPEC health and capability edges, not OBS. Only changes to
those inputs can invalidate a consumer. Repository moves clear affected build
cells. SPEC target removal still invalidates the corresponding capability edges.

* **Distinct-package unit**: Consumer discovery deduplicates `pkg_id` per capability before applying `FANOUT_INLINE_LIMIT` or `DIRTY_DRAIN_BATCH_SIZE`, so packages declaring multiple version constraints or relations on the same capability never truncate fan-out slices.
* **Inline path (`|D| <= FANOUT_INLINE_LIMIT`)**: `commit_package_batch()` pulls `observations.next_due_at` forward to `ts` for active future `requires` observations (`next_due_at > ts`) and reports the exact number of rows advanced in `invalidated_downstream_count`.
* **Queued cursor path**: one cursor per changed (stream, capability, target).
  Process up to 500 cursors and at most `batch_size` consumer visits per write
  transaction. Count visits before deduplication, but mark a package due only
  once per slice. A repeated change during a scan schedules a replay after
  the tail. Zero visits are returned only after the queue is empty.
* **Broad SPEC replacement**: only an inventory publication replacing more
  than half its packages and changing at least max(500, stream size) provider
  coordinates may mark all active stream checks due in one statement. Retire
  that stream's cursors in the same transaction. Neither branch writes a new
  conclusion. Evaluation, including rechecking provider leases after SPEC
  renewal, runs separately. OBS is not an input to this evaluation.
* **Due discovery**: `query_due_dependency_checks` lists edge-bearing packages
  missing an applicable check and active checks that are due. It cannot by itself
  discover policy changes or a retained provider that expired without an edge edit.

The local collector drains invalidations in groups of 500, then scans each selected
stream at a synced revision. Its reuse key includes target identities, SPEC input,
partial outcomes and affected providers with unconfirmed evidence. The trusted
edge-only write path has no SPEC checks. Published SPEC checks take precedence
whenever present. A disabled consumer does not suppress its provider declarations.
For an active verdict, cap both freshness and the next check at the earliest
known SPEC expiry of the consumer and its confirmed providers on the required
targets. A renewal may extend that time without changing the fact itself.

Evaluation runs outside the write lock. Each publication (64 packages by default)
checks the revision under the lock. An intervening writer aborts the pass. Earlier
batches remain committed. Retry from a new scan, not the old provider cache.
The detail view labels a due verdict as pending. A changed consumer SPEC commit
or a failed attempt on different input also removes the old verdict from the
satisfied/unmet/conflict filters without erasing the last dependency fact.

### Publication and collection clocks

`sync_catalog_streams` records the requested configuration, not a collection.
`git_head_commit` anchors incremental work; it can survive a rules change.
Only the SPEC inventory transaction records `spec_catalog_digest` alongside HEAD;
an all-failed or all-deferred pass clears the digest. A new catalog can therefore
require a pass on every active stream, even if no SPEC needs parsing.
`read_published_head` also verifies the current catalog and stream bindings.
This proves neither that the most recent fetch succeeded nor that other domains
have caught up. Check the matching run report and deadlines separately.

The CLI holds a per-database advisory lock across planning, network calls and
publication. Use one canonical path and a local filesystem. The full pass waits;
`collect --obs-status-only` skips a busy writer (exit 75), never syncs rules,
requires a published inventory and usable OBS project metadata and leaves
SPEC dependency deadlines and pending cursors to the full pass. Status expires in 300 seconds;
project and history evidence have independent 3,600-second lifetimes.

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

### Web read boundary

* `GET /` and `GET /api/v1/packages` use the same listing query. Exact lookup on
  `/packages/{name}` and `/api/v1/packages/{name}` uses the SPEC directory name
  grammar (up to 128 characters), not the 100-character search limit. Omit
  `stream` to select the first tab. A blank stream or an unavailable target filter
  returns 422. Exceeding a filter budget is not the same as reaching it.
* A synchronous request owns one read-only connection. Its transaction pins the
  revision, build bindings and evidence. Render after releasing the snapshot.
  Restart the Web process to change the database path.
* At fixed revision, the greatest expired listing deadline identifies the entire
  expired prefix. Detail validators also depend on the stale domains and current
  OBS source match. Both include tab order because the catalog digest ignores it.
* Links and forms return full pages without JavaScript. The matrix and detail
  JSON include `inventory_published`. Status withholds the public stream
  fingerprint and HEAD until publication. Its shared probe failures count
  cache keys, not packages; diagnostics are classified rather than echoed.
* On package detail, `streams[].present` reports a stored package row.
  Only `inventory_published: true` for that stream makes a missing row proof
  of absence. Otherwise, a retained version is historical. The upgrade panel
  follows the assessment or a failed check, not the impact label: no candidate
  does not mean there is no current-release evidence.
* Action lists, dependency work and security coverage require a published
  inventory. Their `streams` tabs list only published streams. A direct request
  for an unpublished one still returns 503. Package history, collection status
  and the KEV bulletin remain available independently.
* `GET /api/v1/worklist` applies matrix filters and sorting without pagination
  in one read transaction. The JSON includes stream, targets, HEAD, catalog
  digest, revision, sampling time and public rows. A stale requested `revision`
  returns 409, unpublished inventory 503, more than 10,000 matches 422. A
  revision pins writes, not time: expiration is evaluated at download time.
* RPM `unmet` means a gap in declared SPEC providers, not a failed build.
  `conflict` means confirmed declarations have incompatible constraints.
  Both count toward the collector's aggregate `unmet_packages`.

`shared_probe_failures` counts unresolved errors and degraded keys whose
last attempt falls in `(now - 24h, now]`. These are recent attempts, not a
list of outages or affected packages. The window applies independently of
revision. A full collection can retire up to 256 failed `monitor_http` keys
older than seven days after their retry and lease windows close. It does not
delete payloads, validators, retained evidence, the KEV feed or non-HTTP keys.
This is not a general cache size limit; a cache read is not a new attempt.

## PyPI release comparison

The release cache holds stream-independent declarations. A package fact stores
the mapping fingerprint and each applicable or unresolved assessment in
`current.assessments` and `upgrade.assessments`. Successful rows retain their
constraint and observed version, not just a count. This changes the unreleased
M3.2 fact format. Start a new database for this build and recollect. Keep any
old database separately. No schema migration or historical import is implied.

A new SPEC commit or a different candidate makes an old affirmative or negative
upgrade decision `unknown` in both the indexed projection and the summary.
A candidate is a registry project **and** a release, not just a version string.
A watch or display label alone does not change that identity. A verified Source0
version conflict is not permission to guess a release from the configured track.
The detail API preserves the old fact and flags it as
`upstream_requirements_historical`. List facets describe the last published
projection, not a live re-evaluation of changed configuration. Consult collection
health for expiry. Recollect after rule changes.

The local assessment expires with its inputs, including mapped dependency
versions and the Python version used by a marker even if it excluded a clause.
Reassess from cached declarations when only those local inputs change.

Only the parsed PyPI dependency declarations use the long refresh interval.
[PyPI retains the initial upload metadata](https://docs.pypi.org/api/json/);
do not apply this policy to yanks, advisories or release availability.
After a successful check, a stable offset derived from the release key spreads
rechecks across days 7–10.5. The hard expiry is 14 days. Existing rows keep
their recorded deadlines until rechecked. Package assessments expire no later
than the SPEC and candidate inputs used to derive them.

Each nonempty batch shares one synchronous HTTPS client, outside the SQLite
transactions. Requests do not follow redirects and accept only identity
encoding, up to 2 MiB. When a cached declaration has a [usable ETag](architecture.md#outbound-requests), the next request
uses [If-None-Match](https://docs.pypi.org/api/#caching). A conditional 304
refreshes the check, not the observation time. It retains the previous tag
unless a usable replacement arrives. A 200 replaces the validator even if the
parsed facts are equal. Without a usable tag, the next request is unconditional.
A failed check, including 404,
does not extend freshness or prove that a requirement disappeared. Retry after
5 minutes, doubling up to one hour.

The release retry clock belongs to the shared release, not the package.
Re-reading the same failure during backoff must not advance the revision.
The CLI reports `degraded_packages` per stream, including cached errors. Counts
of touched releases from different streams are not additive HTTP request counts.
