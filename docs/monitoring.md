<!--
SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>

SPDX-License-Identifier: MulanPSL-2.0
-->

# Inspecting an inventory and checking releases

Start from an inventory published by a full collection with the same catalog and
database. The two read commands work offline. The third is a separate, opt-in
writer. Neither a full collection nor an OBS tick contacts these additional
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
* `monitor`: repeat `--package` to sample a cohort. Omit it to consider the stream.
  The JSON `review` list ranks actionable package/domain pairs by impact.
  No entry in `outcomes` means no finding was produced, not a successful check.
  Public checks disclose project identifiers, exact versions or commit IDs to
  the respective provider. Do not use them for confidential inventories.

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
sample. Go retractions also apply to current releases. Use `dependencies.toml`
package mappings for rust, go, perl and exceptions such as
`"cpanmodule.example.util" = "perl-Example"`. The distribution must still prove
the module. In a package policy use `monitors.<domain> = false` to disable a
finding, not the command name. Domains: yanked, toolchain, license, security,
eol, github, ecosystem_requires. Disabling upstream_requirements also disables
the Go/CPAN requirements check, not Go retractions.

## Cost and publication

The writer shares the collection lock. Start with a small sample outside the
OBS window. Defaults: 100 requests, 45 seconds of request budget, 8 MiB per
response. These are not wall-clock guarantees for the entire command.
Zero requests permits cache reads and **can publish** local decisions. It is
not a dry run. An interrupted pass retains completed HTTP work. It never
retires unseen rows. Two checks can also publish verified work on exit 1:

* Security sends registry releases and exact commits before repository tags.
  Separate batches of up to 128 keys keep slow tag lookups out of otherwise
  fast requests. Completed batches publish in one revision-checked transaction.
  An interrupted batch contributes no new verdicts. A missing KEV lookup
  leaves priority unverified. Only POST to OSV `/v1/querybatch` gets a 30 s read
  timeout. Other timeouts stay at 12 s or less. The remaining request budget
  caps both. Running out of local time does not start a provider cooldown.
* GitHub returns `github_complete=false` on interruption. A partial scan can
  add confirmed paths and issue hints. Only a complete PR file list without
  any SPECS paths permits title or label hints for that PR. A
  [3,000-file ceiling](https://docs.github.com/en/rest/pulls/pulls#list-pull-requests-files)
  is not proof of absence. Both queues use the entire set of links.

Repeat the same selection to advance from cached pages. Rate
limits, transport outages and HTTP 5xx stop the pass; shared failures appear
on /status. A busy writer exits 75. Interruption or error/partial outcomes
exit 1. Invalid configuration or absent published inventory exits 2.

Cache by URL and request body, not by branch or package. Revalidate supported
GETs using ETags. A fresh PyPI requirement response can supply the file list
and license fields for six hours. A cached response lacking those fields cannot
produce them from a 304. GitHub listings expire after ten minutes. PR file pages
use the activity timestamp when available, with a one-day ceiling, otherwise
ten minutes. Replaying fresh pages does not consume the request budget. Release checks are bounded
by their SPEC and, where relevant, comparison deadlines; EOL also expires at
UTC midnight. A batch shares transport and budget, not a single expiry.
Each registry, advisory or ecosystem decision expires with the first input
it used. A Go retraction and a compiler check can use different manifests.
A repository scan has one inventory. Run a new check to refresh these signals.

An explicit monitor rule stamps its findings with `rule_fingerprint`. Changing
the rule marks prior results historical in detail and worklist views even when
the SPEC is unchanged. For example, changing an EOL cycle width does not
invalidate a withdrawal. Facets still show the last observation. After upgrading,
rerun checks with explicit rules before removing any: older records cannot
distinguish a removed rule from automatic discovery.

Toolchain and ecosystem findings record the local `providers` they used as
RPM package name and version pairs. A provider change retires the old action
at read time. The next check recomputes it. Changing an unrelated package does
not invalidate the finding. After upgrading a database with older findings
that lack provider identities, rerun `registry` and `ecosystems` before relying
on either queue.

Security evidence includes the query triple (ecosystem, subject, version),
or (`commit`, empty string, full SHA), or (`NVD`, [part:]vendor:product,
version). A [CISA KEV](https://github.com/cisagov/kev-data) match ranks first
in the CLI review queue. One shared feed lookup checks the known CVE IDs of
the batch; `kev_ids=null` means unverified, not clear. Feed failure never
discards an advisory. A repository match is only a lead, not a finding about
every module in the repository.

The package detail API adds `monitoring`, including historical/disabled flags.
Use `/api/v1/worklist?stream=creek&monitoring=true` for a sparse, package-keyed
map at the same revision and clock as the selection. Missing evidence is not a
negative. A disabled domain with no record appears in detail only. Without
the flag the map is empty.
List and worklist retain the existing security, license, yanked and EOL columns;
they are last observations. Verify freshness, scope and details before acting.
Use `/api/v1/packages?stream=creek&select=yanked%3Dyanked` for withdrawn items.
The other signals live in detail, not in additional matrix columns.

## Current maintenance queues

Use the **Maintenance queues** menu, or pass one `action` on `/`,
`/api/v1/packages` or `/api/v1/worklist`. For example,
`/api/v1/worklist?stream=creek&action=kev&sort=impact&monitoring=true`.
Search, facets and export apply to the same queue. Each response uses one
read snapshot and clock. At a later time, evidence may expire even without
a revision change. An unpublished inventory returns 503, not an empty queue.

| action | Evidence required |
| --- | --- |
| `open_pr`, `open_issue` | An open GitHub item of the corresponding kind. A package can appear in both. Follow the link to distinguish changed paths from title or label hints. |
| `kev` | An advisory with a verified KEV ID. No KEV data is not an all-clear. |
| `toolchain` | A blocked compiler requirement for the current upgrade candidate. |
| `ecosystem_requires` | A blocked ecosystem check. This is separate from SPEC closure and PyPI upgrade gaps. |
| `tests_disabled` | At least one configured target with a confirmed disabling directive. |

These are positive selections, not a coverage denominator. Disabled, expired,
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
