<!--
SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>

SPDX-License-Identifier: MulanPSL-2.0
-->

# Inspecting an inventory and checking releases

Start from an inventory published by a full collection with the same catalog and
database. The two read commands work offline. The other commands are separate,
opt-in writers. Neither a full collection nor an OBS tick contacts these additional
providers. No timer is installed by these commands. See [optional instances](deployment.md#optional-monitor-instances).

```sh
set -- --catalog-dir catalog/openruyi --overlay /config/collect.toml --stream creek
lookout explain "$@" rust-syn-2
lookout gaps "$@" --limit 20
lookout monitor "$@" --check registry --package rust-syn-2 --max-requests 2
lookout monitor "$@" --check registry --package rust-syn-2 --max-requests 0
```

* `explain`: effective comparison and watch rules, disabled and unrun checks,
  SPEC evaluation and %check declaration per target, origin, candidate and
  observation times. `declared_disabled` lists explicit rules. `disabled` includes
  inherited exclusions. `not_run` excludes both disabled and recorded checks.
  A nonempty %check is **not** proof of a passing test.
* `gaps`: untracked version comparisons, ordered by descending reverse dependency
  count then name. An absent comparison does not imply absent source evidence.
  `tracking_mode` distinguishes missing rules from `watching` (observing
  without a comparison). Review `source_review` and `review_reason` before
  accepting a `proposed_track` or `proposed_watch`. Both are suggestions,
  never writes. Local filenames, distribution packaging URLs and pinned
  commits cannot select an upstream branch. A composite snapshot lists its
  Source numbers, not a single inferred revision. Explicit removals,
  watches, pinned patches, prereleases and conflicting identities are not filled.
  A stable Cargo archive with a +build suffix can establish a maintenance
  line when its numeric base matches the RPM version. Withdrawal checks
  still require the exact artifact. A Go suggestion must round-trip through
  the same root-module archive parser as collection. A tag on a release asset
  is insufficient. Go suggestions are auxiliary watches only: verify the
  tagged go.mod, proxy response and intended series, then explicitly bind
  `watch` for the stream. Do not replace Git evidence used by security.
  An occupied or locally removed auxiliary key is not reused automatically.
* `monitor`: repeat `--package` to sample a cohort. Omit it to consider the stream.
  A targeted registry check also reads the configured Rust compiler, but only
  checks and publishes the named packages. Ecosystem checks need the full
  inventory to resolve CPAN modules.
  The JSON `review` list ranks actionable package/domain pairs by impact.
  No entry in `outcomes` means no finding was produced, not a successful check.
  Public checks disclose project identifiers, exact versions or commit IDs to
  the respective provider. Do not use them for confidential inventories.

A standard Cargo series can reuse a fresh registry index from the same project.
One index supplies all requested lines; each excludes withdrawn and prerelease
versions independently. Backoff blocks borrowing until the retry is due.
Only an index checked after the last attempt can then supersede a failure.
A cached release outside the declared line is a miss; an out-of-line probe
fails only its track. Neither may authorize an upgrade.
The comparison expires no later than its inputs. Reuse does not count as a
network probe, refresh the index or manufacture a last successful probe time.
A cache miss uses the normal version runner.

A **Release review** note on a crate withdrawal check is a packaging lead,
not an upgrade verdict. It uses the same index response and cannot change
the withdrawal state, candidate version or MSRV check. An exact `0.0.x`
line may need a separate package. A preview can become stable at its own
numeric version. An expired observation is historical, not a new finding.

## Cross-check a SPEC gap against published RPMs

After a full collection, run the following with the same catalog and database.
The HTTPS root is explicit: this command reads `<root>/<target_id>/repodata/repomd.xml`,
not an OBS API endpoint. It never sends the package list to the server.

```sh
lookout repo-check --catalog-dir catalog/openruyi --overlay /config/collect.toml \
  --stream creek --base-url https://boat.openruyi.cn/creek
```

* The default is direct HTTPS. On hosts that require a proxy, append `--host-proxy`
  to use the OBS scheme proxy and bypass list. There is no automatic fallback.
* Each target with recorded gaps, unknown paths, dynamic buildroot
  minimums or a current RPM name for
  delivery comparison costs one index GET and
  at most one gzip primary GET. `requested_names` and `names_seen` count distinct
  names, **not** version matches. A new name forces a scan even on an unchanged
  repository. An unchanged primary with sufficient coverage needs no download.
* Only publication uses the collection writer. A separate repo-check lock
  prevents duplicate downloads. Exit 1 means a target failed;
  other targets can still publish. Exit 2 means setup failed and 75 means busy.
  Refresh within 24 hours to keep evidence current. A failed check is reported
  immediately; neither failed nor expired snapshots can supply a positive match.
* On a package page, compare the required capability with the **provided** EVR.
  For example, a `bzip2-devel` RPM at 1.0.8 can provide `pkgconfig(bzip2) = 1.0.6`.
  [RPM generators](https://rpm.org/docs/6.0.x/manual/dependency_generators.html)
  may add it during the build. Do not add a manual Provides just because the SPEC
  lacks it. Check OBS build info for actual selections, not this repository index.

Package-detail JSON adds `published_providers`, keyed by target. Its `gaps` and
`unknown` entries correspond to the recorded SPEC issues in order. An empty
target map means no applicable cross-check, not a clean bill of health.

| Status | Meaning |
| --- | --- |
| `matched` | Binary metadata supplies the name and any requested constraint. |
| `name_only` | The name exists but the provider declares no EVR for a versioned request. |
| `incompatible` | All observed candidates expose incompatible versions. |
| `not_seen` | The indexed capability was not found in this primary snapshot. |
| `unknown` | Inconclusive, including a missing path: primary is not filelists. |
| `not_checked` | The current request was outside the cached projection. Refresh the index. |

### From a gap to an owner

After upgrading, run one complete `lookout collect` (SPEC collector version 3)
before `repo-check`. Recheck enabled source-based monitors against the refreshed
inventory. No schema migration or alias table is needed. Until refreshed, old
facts cannot establish an RPM binding and old repository indexes cannot supply
new evidence.

* Start at `/dependencies?stream=creek`. **Review first** is a shortcut, not
  an additional category: it shows version conflicts and build requirements
  with no provider seen. Check whether the published requester matches the
  SPEC before changing a constraint. **No provider seen** separates Rust
  crate capabilities from other requirements; **Unverified** includes
  providers that advertise a name without a version.
* Search across groups by capability, package or binary. A package page links
  to its exact requester scope (`source`), not a substring search. Each page
  lists up to 25 groups. Expand a large group to page through its requesters;
  targets share a row only when the displayed evidence agrees. A source can
  appear in multiple groups. These counts are **not** broken package counts.
* The full export at `/api/v1/dependencies?stream=creek` is unaffected by
  display filters. It reads one published inventory snapshot.
  It groups unresolved, visible unmet requirements by result, relation, capability
  and constraint. Each site retains the consumer, target and evidence. Counts of
  matches, unchecked sites, unknown requirements, omitted entries and skipped
  assessments are separate. Unknown file paths remain inspectable on the package.
* `owners` is the published requester: a source RPM for a build requirement
  or the declaring binaries for a runtime requirement. `owner_state=not_seen`
  means this **exact** declaration was not found. Compare target macros and
  publication times before changing a SPEC. A subpackage requirement is not an
  installation verdict on its parent.
* `provider_sources` and `provider_checksums` align positionally with `providers`.
  Follow a source link only through an unambiguous current directory binding on
  every requested target. Ambiguous or expired bindings return HTTP 409.
* Compare the per-target SPEC version, last successful OBS build and published
  source Version separately. None proves what is currently installed. Reverse
  dependents are examples of static edges, not a list of broken packages.
  A track probe time refers to matching shared evidence, not local recomputation.

## What a result means

Current release identity comes from fresh, matching SPEC evidence. A corroborated
Source0 can identify a release without a track. An explicit registry track can
supply the project when no archive establishes it; this is not file evidence.
A conflict never joins an unrelated candidate. Candidate checks require a fresh
outdated comparison with the same track fingerprint, project and packaging inputs.
An upstream commit is not the commit of the packaging repository. A single
Source0 archive with a full SHA corroborated by the RPM snapshot suffix does
not need a version track. Comparing that SHA still requires a matching track.
Without a registry binding, GitHub and supported public GitLab archives can
supply the exact [OSV GIT tag](https://google.github.io/osv.dev/post-v1-query/).
The tag must agree with the RPM version; preserve spelling such as release-1.2.
Never derive a repository from an RPM package name or a project homepage.

| --check | Evidence and interpretation |
| --- | --- |
| registry | [Cargo index](https://doc.rust-lang.org/cargo/reference/registry-index.html): look up the current tag even if yanked; compare candidate rust_version to the mapped compiler. A newer maintenance line is not itself a blocker. [PyPI](https://docs.pypi.org/api/json/): check only the matching Source0 sdist, not an unrelated wheel. |
| license | Compare SPDX expressions for identified current and candidate releases. Use PyPI release declarations or the separate crates.io project endpoint. Missing or free-form text, or a withdrawn candidate, is unknown. Not a legal assessment or a file audit. |
| security | [OSV](https://google.github.io/osv.dev/post-v1-querybatch/) groups exact release/commit queries, follows per-item pages and verifies aliases. Reviewed vendor/product rules select NVD instead. An advisory is a review lead, not proof of a vulnerable build. A patch mention is not proof of a fix. No match does not clear bundled code. |
| eol | Share product calendars. An explicit product and cycle_parts take priority over a unique PURL mapping. Evaluate the local cycle as of the UTC date, not the latest product version. |
| github | Open issues and PRs in the stream repository. Distinguish changed SPECS paths from title/label hints. Partial file coverage cannot clear existing links. A PR is not a landed fix. |
| ecosystems | [Go](https://go.dev/ref/mod#go-mod-file-retract): check exact tags and retractions, language floor and explicitly managed current components, not suggested toolchains. [CPAN](https://metacpan.org/pod/CPAN::Meta::Spec): static runtime minimums only, verify provided module versions. Dynamic or ambiguous declarations are unknown. No transitive resolver. |

For Go and CPAN, dependency checks use candidates, explicit rules or a package
sample. A bulk pass leaves a fresh current-only sample alone while its source,
release and rule still match. It retires expired samples and superseded upgrade
checks as `not_applicable`, retaining their evidence as history. Expiry of the
upstream comparison alone is not proof that an upgrade landed.
Go retractions also apply to current releases. Use `dependencies.toml`
package mappings for rust, go, perl and exceptions such as
`"cpanmodule.example.util" = "perl-Example"`. The distribution must still prove
the module. In a package policy use `monitors.<domain> = false` to disable a
finding, not the command name. Domains: yanked, toolchain, license, security,
eol, github, ecosystem_requires. Disabling upstream_requirements also disables
the Go/CPAN requirements check, not Go retractions.

## Cost and publication

HTTP probes use a read-only connection, with no open transaction while waiting
on the network. Only publication takes the collection writer. A separate probe
lock excludes competing users of the same cache (registry/license and
security/KEV share locks). An OBS tick can finish during a probe. If the
revision changes, the monitor rereads its input scope outside the writer,
checks the published HEAD and entries, then fences that revision inside
the write transaction. Extending a SPEC or candidate lease without changing
its content does not displace a result or extend its original deadline.
A shorter lease, changed input or busy writer means exit 75;
retry from a new inventory. Failed publication stores neither cache nor results.

Defaults: 100 requests, 45 seconds of request budget, 8 MiB per
response. These are not wall-clock guarantees for the entire command.
Zero requests permits cache reads and **can publish** local decisions. It is
not a dry run. An interrupted pass retains completed HTTP work. Only a
local decision (e.g. explicit disablement or a landed upgrade) can retire a
check without probing it. A missing SPEC or comparison lease makes dependent evidence
historical at read time; it does not overwrite that evidence, shorten or renew its
remote deadline, or disable GitHub. Completed work can publish on exit 1:

* Registry, license, ecosystem and EOL checks retain completed packages.
  After a budget stop they continue with cached responses only. A deferred
  package cannot prevent retirement of a different package's removed binding.
  A missing result for the deferred probe is not a negative observation.

* Ecosystem checks alternate Go and CPAN packages, preserving impact order
  within each queue. The first queue alternates every ten minutes. One package
  can need several requests; this is not an equal request allocation.
* NVD uses the first page of each CPE query to schedule due work before
  OSV and early refreshes after OSV. Early slots fall 20–60 minutes before
  expiry, without changing the hard deadline. A host whose next allowed
  request is outside the window yields to other hosts.
* Security sends registry releases and exact commits before repository tags.
  Separate batches of up to 128 keys keep slow tag lookups out of otherwise
  fast requests. Completed batches publish in one revision-checked transaction.
  An interrupted batch contributes no new verdicts. A missing KEV lookup
  leaves priority unverified. Only POST to OSV `/v1/querybatch` gets a 30 s read
  timeout. Other timeouts stay at 12 s or less. The remaining request budget
  caps both. Running out of local time does not start a provider cooldown.
* GitHub only uses a token explicitly selected by `--github-token-file`,
  on issue-list and PR-file GETs to `api.github.com`. The collector's
  `github_token_file` setting does not authorize a monitor. Authenticated
  [conditional GETs](https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api#use-conditional-requests-if-appropriate)
  still consume local slots. `github_full_scope` distinguishes samples
  from repository sweeps. `github_pages_at` records the oldest successful
  issue-list page check, not the CLI run time; interrupted scans return null.
  GitHub returns `github_complete=false` on interruption. A partial scan can
  add confirmed paths and issue hints. Only a complete PR file list without
  any SPECS paths permits title or label hints for that PR. A
  [3,000-file ceiling](https://docs.github.com/en/rest/pulls/pulls#list-pull-requests-files)
  is not proof of absence. If replacing a package's links would remove an
  earlier link, the partial result counts in `outcomes` but appears in
  `github_deferred`, not `review`. The stored links keep their original expiry.

Repeat the same selection to advance from cached pages. For independent
checks, a cooling provider blocks new requests to that host, not other
providers. A transport failure gets at most one extra GET (three-second
timeout cap, charged to the same budget and rate limits). Never retry a POST
in this path. Defer an exhausted key for ten minutes. HTTP 403, 429 or 5xx,
or three distinct failed resources without an intervening HTTP response on
that host in one pass, trigger a ten-minute host cooldown. Cache hits do not
reset this streak. Local time exhaustion is not a provider failure.

Registry and license reads prioritize new and expired keys, oldest attempt first,
with impact breaking ties. License polls rank the Cargo project document
(not the sparse index) or the first missing PyPI document in current → candidate
order. They do not spend a cold candidate's slot on an early refresh of the
current release. When both direct HTTP and exact PyPI release evidence exist, a newer
usable release can supersede an older response or retry marker. A borrowed
profile never supplies the HTTP validator for a direct request. Both direct
and borrowed six-hour registry entries become eligible
for spare requests in one of twelve deterministic five-minute slots before
expiry. Only a successful fetch or validation moves the deadline. Offline
replay does not prefetch. See /status for recent shared probe failures. A busy writer exits 75. Interruption or error/partial outcomes
exit 1. Invalid configuration or absent published inventory exits 2.

For each host, compare `requests` (attempts, including retries) with
`http_renewals` (HTTP documents written or revalidated, including 304 but
excluding cache hits, transport errors and negative status entries). This
measures HTTP throughput, not successful package decisions; compare `outcomes`
and the per-domain backlog separately.

Cache by URL and request body, not by branch or package. Revalidate supported
GETs using ETags. A fresh PyPI requirement response can supply the file list
and license fields for six hours. A cached response lacking those fields cannot
produce them from a 304. GitHub listings expire after ten minutes. PR file pages
use the activity timestamp when available, with a one-day ceiling, otherwise
ten minutes. Confirmed links may live for one hour from the original listing
check. Cache replay cannot roll this deadline forward. Over an hour without
confirmation can still make the links stale; do not hide that in soak reports.

Each signal uses the earliest of its remote evidence, applicable candidate
deadline and (for EOL) UTC midnight. A SPEC or local provider renewal does not
extend remote evidence or force an identical write. Local validity is checked
when reading actions and details. /status describes the check's own lease;
a historical finding is not actionable even if its HTTP input is fresh. A Go retraction and a compiler check can use different manifests.
GitHub activity belongs to a package name in the stream's repository, not to
an RPM release. A SPEC expiry or revision alone cannot retire its open items.
Repository changes require a new stream while packages exist. GitHub expiry,
disabled rules and incomplete-scan protections still apply.

An explicit monitor rule stamps its findings with `rule_fingerprint`. Changing
the rule marks prior results historical in detail and worklist views even when
the SPEC is unchanged. For example, changing an EOL cycle width does not
invalidate a withdrawal. Facets still show the last observation. After upgrading,
rerun checks with explicit rules before removing any: older records cannot
distinguish a removed rule from automatic discovery.

A verified, versioned [Go proxy manifest](https://go.dev/ref/mod#goproxy-protocol)
can be reused for seven days. A retraction still depends on the six-hour tag list:
a newly selected release can retract an older one. Replaying a cached manifest
does not renew that list. A mismatched module, unsupported declaration or
404/410 on a module file is cached for at most an hour, not seven days.
For a missing, unqualified v2+ module file,
the exact module identity is unresolved (see [Go module compatibility](https://go.dev/ref/mod#incompatible-versions)).
Do not append a major suffix, infer a compiler floor or treat timeouts the same way.

Toolchain and ecosystem findings record local `providers` as RPM name/version
pairs and `bindings` as the dependency keys and package mappings actually used.
A missing CPAN module mapping is recorded as null so a later override counts.
Remapping a tool retires its old action even if the old RPM is still installed.
Unrelated mappings do not. A fresh upstream manifest can be reused on recheck.
Older provider records without bindings stay historical. Rerun `registry` and
`ecosystems` after upgrading. Repeat explicit samples for current-only checks.

Security evidence includes the query triple (ecosystem, subject, version),
or (`commit`, empty string, full SHA), or (`NVD`, [part:]vendor:product,
version). A [CISA KEV](https://github.com/cisagov/kev-data) match ranks first
in the CLI review queue. One shared feed lookup checks the known CVE IDs of
the batch; `kev_ids=null` means unverified, not clear. Feed failure never
discards an advisory. A repository match is only a lead, not a finding about
every module in the repository.

### Reading a package security check

Use `security.state` on `GET /api/v1/packages/{name}?stream=creek` for the
same decision as the **Security** panel. Do not use `check_state=ok` or the
absence of an advisory as clearance.

| State | Next step |
| --- | --- |
| `not_configured` | A usable SPEC has neither an automatic security identity nor an explicit rule. Review the mapping. |
| `not_checked` / `needs_spec` | A route exists but has no current check, or the source inventory must be refreshed first. A skipped batch need not leave a record. |
| `disabled` | Check the stream's policy. Old evidence is history. |
| `failed` / `stale` / `outdated` | Retry a failed check, refresh expired evidence or check again against the current inventory and rules. |
| `unknown` | Check the identity and exact version. No definitive query result is available. |
| `no_match` | No hit for this query. Check recent upstream disclosures separately; a miss cannot distinguish reporting lag from a mapping gap. |
| `advisory` | Verify applicability, prepared sources and backports, published per-target RPMs, then the running code and configuration. |

`security.source` describes the saved `monitoring.security.query`, never a
guessed provider. It may be absent or historical. `security.checked_at` is a
local check (possibly cached), **not** an upstream synchronization timestamp.
A failed retry can update `last_attempt_at` without advancing `checked_at` or
the original `observed_at`. Times are Unix seconds. KEV here ranks matches,
not new catalog entries. Applications, containers and hosts need separate
inventory evidence; a build is not proof of deployment.

The package detail API adds `monitoring`, including historical/disabled flags.
Use `/api/v1/worklist?stream=creek&monitoring=true` for a sparse, package-keyed
map at the same revision and clock as the selection. Missing evidence is not a
negative. A disabled domain with no record appears in detail only. Without
the flag the map is empty.
List and worklist retain the existing security, license, yanked and EOL columns;
they are last observations. Verify freshness, scope and details before acting.
Use `select=yanked%3Dyanked` for the last reported withdrawals and
`action=yanked` for current evidence only. The list, dossier and worklist
derive `fresh_signals` from the same rule, identity, candidate and lease checks.
The matrix links to a case-exact name inside the current selection without
changing pagination or sort order. The `stale_domains` and `error_domains`
arrays identify checks, not findings. They can overlap; use `select=check=stale`
to see direct diagnostic links without labelling unrelated results as stale.
The other signals live in detail, not in additional matrix columns.

### Two separate daily reports

* [Coverage](/security?stream=creek) starts from the published package list.
  `GET /api/v1/security?stream=creek&state=missing` returns rows without a saved
  check. That subset overlaps the reasons in `counts` (for example, no usable
  SPEC versus no applicable rule). Filters change `selected` and `items` but
  not `total`. Only current advisory leads and checked misses count as
  `assessed`. A different SPEC attempt or a changed registry identity can
  retire a finding without changing the packaged version. Refresh automatic
  checks on upgrade: older facts have no identity origin.
* [CISA additions](/kev?stream=creek) uses the [public KEV catalog](https://github.com/cisagov/kev-data)
  even before inventory publication. `GET /api/v1/kev?stream=creek&since=2026-12-16`
  includes the specified calendar day (CISA `dateAdded`), not the local poll
  time. Events stay visible without a package. `assessed` counts current security
  results, while `cve_compared` counts only packages with a current advisory
  and a CVE ID. `kev_unverified` counts advisory packages without a CVE ID.
  These counts are null when the feed or inventory is unavailable.
  `packages: []` means no match among the compared IDs; `null` means no
  comparison was possible. Neither rules out exposure. A failed refresh can
  still show historical rows.

Refresh the global catalog independently in an initialized database:

```sh
lookout monitor --catalog-dir catalog/openruyi --overlay /config/collect.toml \
  --stream creek --check kev --max-requests 1 --max-seconds 30
```

A current feed updates priority without rewriting package evidence. Failed or
expired feeds remove current KEV priority, not the underlying advisory. If a
database has no global feed, saved package-local KEV matches can still appear
on the package side. Do not use these counts as an event feed.

See [reviewed identities](coverage-rules.md), [artifact and SBOM review](evidence-review.md)
and [pre-cutover observation](deployment.md). Neither endpoint checks a running host.

## Current maintenance queues

Use the **Current work** menu, or pass one `action` on `/`,
`/api/v1/packages` or `/api/v1/worklist`. For example,
`/api/v1/worklist?stream=creek&action=kev&sort=impact&monitoring=true`.
Search, facets and export apply to the same queue. Each response uses one
read snapshot and clock. At a later time, evidence may expire even without
a revision change. An unpublished inventory returns 503, not an empty queue.

**Clear filters** and leaving a queue are different actions. A last-reported
state can include expired evidence. Follow a package link from a report and
use the return link to recover the selected page and filters, not a frozen
snapshot. On `/status`, open a domain's stale or error count to see its packages.
Counts overlap across domains. On `/security`, only candidates with CVE IDs
can be compared by CVE; `/kev` lists upstream events even without a local match.

| action | Evidence required |
| --- | --- |
| `security`, `yanked`, `eol`, `license` | Current advisory, withdrawal, end of support or license change, respectively. |
| `open_pr`, `open_issue` | An open GitHub item of the corresponding kind. A package can appear in both. Follow the link to distinguish changed paths from title or label hints. |
| `kev` | An advisory with a verified KEV ID. No KEV data is not an all-clear. |
| `toolchain` | A blocked compiler requirement for the current upgrade candidate. |
| `ecosystem_requires` | A blocked ecosystem check. This is separate from SPEC closure and PyPI upgrade gaps. |
| `tests_disabled` | At least one configured target with a confirmed disabling directive. |

The HTML export includes supporting monitor evidence for these actions
(except `tests_disabled`, which is a SPEC check). API clients can opt in with
`monitoring=true`. These are positive selections, not a coverage denominator. Disabled, expired,
failed and displaced monitor evidence remains historical in the dossier.
A candidate must still be supported by the current version check and track.

### Reading an advisory

`monitoring.security.advisories` groups each provider record with its URL,
up to three HTTPS references and up to eight upstream fix events. These come
from the same detail responses used to resolve aliases. Inspect the full
advisory for additional entries. A missing event does not mean no fix exists.
[OSV ranges](https://ossf.github.io/osv-schema/#affectedrangesevents-fields)
are matched by package, ecosystem and release interval. Git events refer
to a repository and commits, not a release number or proof of ancestry.
An NVD range endpoint is not evidence of a fix. Rerun the security monitor
to populate old records; no database migration is needed.

### Reading a disabled test declaration

The SPEC collector can reparse a temporary variant of a single unambiguous
`%check` override or test switch on the original targets. This uses the
same sandbox and macros, not a build or test run. See [RPM scriptlet
sections](https://rpm.org/docs/latest/manual/spec.html). Only restoration of
a nonempty command with unchanged package identity yields `disabled_by`
(one-based line and option; null option means a build-system override).
The variant never supplies a package version or capability. A missing final
macro provider, parser failure, empty section or comments alone prove nothing.
Inspect `lookout explain` or the detail API's `spec.targets` for the exact
target. The first full collection with this parser revision reevaluates SPECs.
