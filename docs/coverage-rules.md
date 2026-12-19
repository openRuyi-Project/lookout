<!--
SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>

SPDX-License-Identifier: MulanPSL-2.0
-->

# Reviewed monitor bindings

These are upstream **leads**, not RPM applicability, publication or host status.
Refresh the inventory after catalog changes; an older observation is not proof
that the new binding has been checked.

* `linux-lts-kmhv2` shares the OS kernel CPE with `linux-lts` while retaining
  its separate SPEC inputs. `rsyslog` and `valkey` use explicit application
  CPEs. Preserve their source identities and check the current RPM version;
  do not copy a result between maintenance lines.
* A package may declare `monitors.security = { ecosystem = "GIT", name = "https://github.com/xiph/vorbis", tag_prefix = "v" }`.
  The prefix is literal, empty by default. The query uses the exact numeric
  RPM release version, not a candidate. A corroborated full commit takes
  precedence. A recognized Source0 tag must agree with the mapping; without
  Source0 the SPEC homepage must match the approved public repository exactly.
  An unresolved mirror, conflicting identity or nonrelease version does **not**
  authorize a tag guess. Inspect the package's recorded query and recheck the
  binding if upstream naming changes. A declared rule alone is not coverage.
* `perl-DateTime` opts into the regular `ecosystems` pass even when no upgrade
  is proposed. The non-empty upstream requirements policy triggers sampling;
  a later candidate is still checked. To disable use
  `monitors.upstream_requirements = false`, not a table with a false field.
* Go retractions come from `ecosystems`, not `registry`. A PyPI withdrawal
  requires `registry` and a verified Source0 file. A security query for the
  same project is not evidence of either check.
