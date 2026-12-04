# Snapshot data model

## Data flow

Lookout processes package data in three stages:

1. **Collect:** collectors obtain data from OBS, the packaging Git repository, and upstream providers.
2. **Publish:** collectors merge their owned fields into the latest snapshot and make the updated snapshot available to readers.
3. **Interpret:** readers combine the saved data into package state for the API and pages, without starting provider collection.

The snapshot is the Python dictionary connecting these stages.
It contains collected data, collection state, and configuration needed to interpret the results.
Collectors run independently, so a snapshot combines results collected at different times.

This guide helps contributors follow that flow: where data comes from, how collectors preserve it, and how readers interpret it.
The [field reference](#field-reference) provides details of the saved fields.

## Collectors and data sources

Lookout uses six collectors to obtain data through HTTP(S) requests, Git operations, and native RPM parsing.
Each collector merges its results into the fields it owns in the shared snapshot.
The table links their main snapshot fields to the detailed reference:

| Collector | Data source | Main snapshot fields |
|---|---|---|
| OBS metadata | OBS project metadata, source inventory, source details, and job history. | [`snapshot["obs"]`](#service-scope-and-targets), [`snapshot["targets"]`](#service-scope-and-targets), [`snapshot["inventory"]`](#build-object-inventory-and-source-index), [`snapshot["index"]`](#build-object-inventory-and-source-index), [`snapshot["sources"]`](#source-observations), and history within [`snapshot["builds"]`](#build-records). |
| Build status | OBS project-wide build results. | Status within [`snapshot["builds"]`](#build-records). |
| Upstream version | Providers selected by native nvchecker rules. | [`snapshot["tracks"]`](#track-observations), [`snapshot["bindings"]`](#package-bindings-and-track-names), and [`snapshot["native_ids"]`](#package-bindings-and-track-names). |
| SPEC | SPEC files and Git history in the packaging repository. | [`snapshot["specs"]`](#package-records). |
| Monitor runner | Providers queried by enabled evidence adapters. | [`snapshot["monitors"]`](#check-records-and-findings), [`snapshot["monitor_catalog"]`](#saved-catalog-and-dependency-settings), [`snapshot["dependency_packages"]`](#saved-catalog-and-dependency-settings), and [`snapshot["dependency_environments"]`](#saved-catalog-and-dependency-settings). |
| GitHub | Issues, pull requests, and PR file lists in configured repositories. | [`snapshot["github_repositories"]`](#github-collector), [`snapshot["github_items"]`](#repository-activity-records), and [`snapshot["github_links"]`](#package-associations). |

## Package data relationships

A package's state combines data from several collectors.
The following paths show how that data connects, using identifiers such as `package`, `track`, and `target`:

| Package information | Snapshot fields and reader functions |
|---|---|
| Current source version | `snapshot["specs"][package]` and `snapshot["sources"][package]`; `state.current_source()` selects the source used by readers. |
| Upstream version for comparison | `snapshot["bindings"][package]["compare"]` identifies `track`, which selects `snapshot["tracks"][track]`. |
| OBS objects and flavors | `snapshot["inventory"][object]` identifies the source owner; objects with the same owner contribute builds for that package. |
| Build outcome on a target | `snapshot["builds"][object][target]` contains status and history. `target` identifies an entry in `snapshot["targets"]`. |
| Monitor evidence | `snapshot["monitors"][package][adapter]` contains the check subject, findings, and supporting facts. |
| Repository activity | Entries in `snapshot["github_links"][package]` reference `snapshot["github_items"][repository][id]`. |
| Collection health and progress | Source and monitor check fields describe individual results; `snapshot["components"][component]` describes shared operations and checkpoints. |

These collections preserve different identities.
SPEC metadata describes packaging source; OBS source data describes the build service's source state;
upstream tracks describe versions selected by configured rules.
Build history identifies successful jobs for particular OBS objects and targets.
Keeping them separate lets readers compare their states without treating their versions as interchangeable.

Some fields have more than one writer.
OBS metadata collection also saves `bindings` and `native_ids`, and contributes successful-build history to `builds`.
The build status collector updates status fields within `builds` without replacing that history.
`PHASE_FIELDS` and `BUILD_FIELDS` in [`state.py`](../backend/tracker/state.py) define the exact ownership boundaries.

Collectors also save configuration needed to interpret their results, including freshness thresholds and dependency mappings.
The [field reference](#field-reference) expands these structures; [Design](design.md#persistence-and-publication) explains publication and failure-retention rules.

## Interpretation rules

[`readmodel/snapshot.py`](../backend/tracker/readmodel/snapshot.py) combines the saved fields into package views.
Readers apply the following rules before presenting those results.

### Source selection

[`state.package_names()`](../backend/tracker/state.py) uses the confirmed SPEC catalog, falling back to OBS sources before that catalog exists.
For each package, `state.current_source()` selects `snapshot["specs"][package]` when present, even if its latest parse failed.
It falls back to `snapshot["sources"][package]` only when the SPEC entry is absent.
A parse failure therefore does not silently switch the selected source to OBS.

### Collection state and freshness

Readers distinguish the collected result from the outcome of collecting it:

- Missing data does not establish that a check succeeded with no findings.
- A successful empty check describes only the subject and scope checked.
- A failed refresh can retain earlier data alongside the latest attempt time and error; the retained data keeps its successful observation time.
- Saved data can become stale according to its timestamps and the configured freshness threshold.

For example, `snapshot["builds"][object][target]["raw_status"] == "failed"` with `error=None` means collection succeeded and reported a failed build.
See [Design](design.md#observation-identity-and-time) for timestamp and freshness rules.

### Evidence applicability

Findings in `snapshot["monitors"][package][adapter]` apply to the source, inputs, and scope they checked.
Readers verify that identity before applying saved findings to the current package or upgrade target.
Similarly, `snapshot["builds"][object][target]["last_success"]` describes a historical successful job; it does not establish that the current source built successfully.

The complete identity and scope contracts are in [Design](design.md#observation-identity-and-time) and [Monitor porting](monitor-porting.md#module-contract).

## Field reference

This reference shows the main fields; additional metadata and internal progress fields are omitted.
Paths use general identifiers such as `package`, `object`, `target`, `track`, and `adapter`.
In the Python excerpts, `...` stands for an omitted value, not a value stored in the snapshot.
Empty dictionaries stand for omitted dictionary contents.
Fields may be absent until their collector publishes results.

### Shared metadata and conventions

`snapshot["schema"]` identifies the snapshot format; `snapshot["generation"]` advances when results are merged.
`snapshot["mode"]` is the collection mode.
`snapshot["components"][component]` stores health and checkpoints for shared collection operations, separately from their collected data.
For example, `snapshot["inventory"]` holds build objects, while `snapshot["components"]["inventory"]` describes the inventory refresh.

Collectors use these check fields where applicable:

| Field | Meaning |
|---|---|
| `attempted_at` | Latest attempt time, including failures. |
| `fetched_at` | Successful collection time. |
| `checked_at` | Verification time; for monitors, dates the inputs supporting the result. |
| `error` | Collection failure, or `None` when no collection error is recorded. |

Timestamps are timezone-aware ISO 8601 strings; some can be absent or `None`.
See [Design](design.md#observation-identity-and-time) for timing rules.

### OBS metadata collector

[`collector.collect()` and `collect_obs()`](../backend/tracker/collector.py) collect and publish the following structures.

#### Service scope and targets

`snapshot["obs"]` identifies the OBS project and endpoints; `snapshot["targets"]` defines the configured build targets.

```python
snapshot["obs"] = {"api_url": ..., "web_url": ..., "project": ...}
snapshot["targets"] = [
    {
        "id": target,                  # Key used within snapshot["builds"][object]
        "label": ...,                  # Display label
        "repository": ...,             # OBS repository name
        "architecture": ...,           # OBS build architecture
    },
    # Other targets omitted.
]
```

#### Build-object inventory and source index

`snapshot["inventory"]` maps OBS build objects to their source owners.
Ordinary objects map to themselves; flavors map to their owner's package name and share its source data.
`snapshot["index"]` holds the bulk source identities reported by OBS.

```python
snapshot["inventory"][object] = package
snapshot["index"][object] = {
    "rev": ...,                        # OBS revision, string or None
    "srcmd5": ...,                     # Source content identity, string or None
}
```

#### Source observations

`snapshot["sources"]` stores one source entry per owner named in `inventory`.

```python
snapshot["sources"][package] = {
    "version": ...,                    # Usable RPM Version, string or None
    "raw_version": ...,                # Original OBS version text
    "rev": ...,                        # OBS revision, string or None
    "srcmd5": ...,                     # Source content identity, string or None
    "version_basis": ...,              # How the usable Version was established
    "version_error": ...,              # Why Version could not be resolved, or None
    # Shared check fields and optional parser provenance omitted.
}
```

Shared operation health is stored in `components` under `targets`, `inventory`, `source_index`, and `"build_history:" + target`.
Successful-build history appears inside `builds`, as described below.

### Build status and history

`snapshot["builds"]` stores build results by OBS object and configured target ID.
[`collector.collect_builds()`](../backend/tracker/collector.py) writes status fields;
OBS metadata collection independently writes successful-build history in the same entry.

#### Build records

```python
snapshot["builds"][object][target] = {
    # Build status collector
    "raw_status": ...,                 # OBS result code
    "details": ...,                    # OBS result details
    "fetched_at": ...,                 # Status collection time
    "attempted_at": ...,               # Status attempt time
    "error": ...,                      # Status collection error, or None

    # OBS metadata collector
    "last_success": {                  # Absent or None if no success is established
        "version": ...,                # Successful job's RPM Version, or None
        "time": ...,                   # Job completion time
        "srcmd5": ...,                 # Successful job's source identity
        # Build identity and artifact provenance omitted.
    },
    "history_checked_at": ...,         # Successful-build history check time
    "history_error": ...,              # History collection error, or None
    # Additional history lookup state omitted.
}
```

Status collection health is in `snapshot["components"]["builds"]`.
For the distinction between build outcomes and collection failures, see [Display contracts](design.md#display-contracts).

### Upstream version collector

[`collector.check_upstreams()`](../backend/tracker/collector.py) saves native nvchecker results by track name.

#### Package bindings and track names

`snapshot["bindings"]` connects a package to its main comparison track and optional watch tracks.
OBS metadata collection also saves these bindings and the available native rule names.

```python
snapshot["bindings"][package] = {
    "compare": track,                  # Main track name, or None
    "watch": [...],                    # Additional track names
    # Display labels, comparison policy, and monitor settings omitted.
}
snapshot["native_ids"] = [...]          # Available native rule names
```

`bindings[package]["compare"]` identifies the entry in `snapshot["tracks"]` used for version comparison.
For binding defaults and rule configuration, see [Version rules](../config/README.md#version-rules).

#### Track observations

```python
snapshot["tracks"][track] = {
    "version": ...,                    # Last successful checker result
    "source": {},                      # Public provider identity and selection options
    "configuration_fingerprint": ...,  # Identity of the rule used for this attempt
    "fetched_at": ...,                 # Successful check time
    "attempted_at": ...,               # Latest attempt time
    "error": ...,                      # Latest collection error, or None
    # Provider revision metadata and retry state omitted.
}
```

`version` and `fetched_at` can be absent before the first success.
Aggregate collection health is in `snapshot["components"]["nvchecker"]`.
[`monitors/version/nvchecker.py`](../backend/tracker/monitors/version/nvchecker.py) defines the imported fields.

### SPEC collector

[`collector.check_specs()`](../backend/tracker/collector.py) saves parsed packaging metadata by directory name in `snapshot["specs"]`.

#### Package records

```python
snapshot["specs"][package] = {
    "head": ...,                       # Recorded packaging commit for this package
    "metadata": {                      # None before a successful parse
        "name": ...,                   # RPM Name; may differ from the directory name
        "version": ...,                # RPM Version
        "sources": [                   # SPEC Source entries
            {"number": ..., "url": ...},
            # Other sources omitted.
        ],
        # Descriptive metadata and build-system fields omitted.
    },
    "changelog": [...],                # Packaging Git history, newest first
    "source_origin": {},               # Packaging repository identity
    "native_query": {},                # Parser identity and pinned inputs
    # Shared check fields omitted.
}
```

Repository health and catalog progress are in `snapshot["components"]["spec_git"]`.
Parser provenance is produced by [`monitors/source/rpm.py`](../backend/tracker/monitors/source/rpm.py);
see [Native and network boundaries](design.md#native-and-network-boundaries) for the parser's constraints.

### Monitor runner

`snapshot["monitors"]` stores per-package evidence checks keyed by adapter ID.
[`monitors/runner.py`](../backend/tracker/monitors/runner.py) publishes these checks.

#### Check records and findings

```python
snapshot["monitors"][package][adapter] = {
    "subject": {                       # Source identity used for the check
        "name": package,
        "version": ...,
        "revision": ...,
        # Upgrade checks also identify target_version.
    },
    "scope": ...,                      # Release scope of the check
    "inputs": ...,                     # Resolved adapter inputs; can be None
    "input_status": ...,               # Eligibility for execution
    "status": ...,                     # Planned or completed check state
    "findings": [
        {
            "id": ...,                 # Stable finding identity within the adapter
            "label": ...,              # Classification
            "title": ...,              # Display text
            "facts": [...],            # Provider-attributed supporting facts
            "evidence_url": ...,       # Supporting link
            # Scope and adapter-specific fields omitted.
        },
        # Other findings omitted.
    ],
    # Shared check fields, query identities, and retry state omitted.
}
```

Optional `scope_checks` preserves separate current/upgrade check states; `last_result` retains a previous completed result.
See [Module contract](monitor-porting.md#module-contract) for scopes and states, and [Facts](monitor-porting.md#facts) for evidence fields.
[`monitors/model.py`](../backend/tracker/monitors/model.py) defines the finding and fact schemas;
its `project()` function can derive `expired`, `input_changed`, or `schema_changed` even when the saved `status` is `"ok"`.

#### Saved catalog and dependency settings

`snapshot["monitor_catalog"][adapter]` stores the enabled adapter's display title.
`snapshot["dependency_packages"]` maps dependency identities to distribution source packages;
`snapshot["dependency_environments"]` supplies target facts for dependency checks.
Their configuration is described in [Configuration](../config/README.md).
The runner stores check health within `monitors`, rather than creating per-adapter `components` entries.

### GitHub collector

[`monitors/github/collector.py`](../backend/tracker/monitors/github/collector.py) saves activity from the repositories listed in `snapshot["github_repositories"]`.

#### Repository activity records

`snapshot["github_items"]` stores issues and pull requests by repository (`OWNER/REPO`) and string GitHub item ID.
The item ID differs from its repository-local issue or PR number.

```python
snapshot["github_items"][repository][item_id] = {
    "id": item_id,
    "number": ...,                     # Repository-local issue or PR number
    "kind": ...,                       # "issue" or "pr"
    "status": ...,                     # Normalized issue/PR state
    "url": ...,                        # GitHub item link
    "title": ...,
    "paths": [...],                    # Changed paths for PRs; empty for issues
    "paths_complete": ...,             # Whether the changed-file list is complete
    # Provider timestamps, text, and synchronization identities omitted.
}
```

#### Package associations

`snapshot["github_links"]` connects packages to saved activity items.
Each association key is `repository + "#" + item_id`:

```python
snapshot["github_links"][package][association] = {
    "repository": repository,
    "id": item_id,                     # References github_items[repository][item_id]
    "evidence": [
        {"kind": ..., "value": ...},    # Why this item matches the package
        # Other matching reasons omitted.
    ],
}
```

Items are stored once; multiple packages can link to the same item with different matching evidence.
[`monitors/github/collector.py`](../backend/tracker/monitors/github/collector.py) normalizes activity items;
[`monitors/github/model.py`](../backend/tracker/monitors/github/model.py) defines the matching rules.
Repository health, pagination progress, and cooldowns are saved in `snapshot["components"]["github:" + repository]`.
For collection behavior, see [GitHub activity](../config/README.md#github-activity).
