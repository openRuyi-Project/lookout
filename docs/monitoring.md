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
providers. No timer is installed by these commands.

```sh
set -- --catalog-dir catalog/openruyi --overlay /config/collect.toml --stream creek
lookout explain "$@" rust-syn-2
lookout gaps "$@" --limit 20
lookout monitor "$@" --check registry --package rust-syn-2 --max-requests 2
lookout monitor "$@" --check registry --package rust-syn-2 --max-requests 0
```

* `explain`: effective comparison and watch rules, disabled and unrun checks,
  SPEC evaluation and %check declaration per target, origin, candidate and
  observation times. A nonempty %check is **not** proof of a passing test.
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
An upstream commit is not the commit of the packaging repository.

| --check | Evidence and interpretation |
| --- | --- |
| registry | [Cargo index](https://doc.rust-lang.org/cargo/reference/registry-index.html): look up the current tag even if yanked; compare candidate rust_version to the mapped compiler. A newer maintenance line is not itself a blocker. [PyPI](https://docs.pypi.org/api/json/): check only the matching Source0 sdist, not an unrelated wheel. |
| license | Compare SPDX expressions for identified current and candidate releases. Use PyPI release declarations or the separate crates.io project endpoint. Missing or free-form text is unknown. Not a legal assessment or a file audit. |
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
not a dry run. An interrupted pass retains completed HTTP work but publishes
no package decisions. Repeat the same selection or reduce its size. Rate
limits, transport outages and HTTP 5xx stop the pass; shared failures appear
on /status. A busy writer exits 75. Interruption or error/partial outcomes
exit 1. Invalid configuration or absent published inventory exits 2.

Cache by URL and request body, not by branch or package. Revalidate supported
GETs using ETags. A fresh PyPI requirement response can supply the file list
and license fields for six hours. A cached response lacking those fields cannot
produce them from a 304. GitHub uses ten minutes. Release checks are bounded
by their SPEC and, where relevant, comparison deadlines; EOL also expires at
UTC midnight. Run a new check to refresh these optional signals.

The package detail API adds `monitoring`, including historical/disabled flags.
List and worklist retain the existing security, license, yanked and EOL columns;
they are last observations. Verify freshness, scope and details before acting.
Use `/api/v1/packages?stream=creek&select=yanked%3Dyanked` for withdrawn items.
The other signals live in detail, not in additional matrix columns.
