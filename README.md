<!--
SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>

SPDX-License-Identifier: MulanPSL-2.0
-->

# openRuyi Lookout

Lookout tracks packages in [openRuyi](https://openruyi.cn) distributions.

It brings together RPM sources, upstream releases, OBS build results, dependencies and maintenance advisories to help package maintainers decide what needs attention.

## What to look for

- Which packages have an update within their maintenance line?
- Which build targets are failing or have unresolved dependencies?
- Which upstream releases have been withdrawn or reached end of life?
- Which packages need review following a security advisory?

Lookout reports collected evidence. A newer upstream release is not necessarily an upgrade candidate. A successful build does not imply publication. An advisory match does not establish vulnerability.

## Documentation

| Task | Guide |
|---|---|
| Run and maintain Lookout | [Deployment](docs/deployment.md) |
| Add or correct package tracking rules | [Configuration](docs/configuration.md) |
| Inspect coverage and run additional checks | [Monitoring](docs/monitoring.md) |
| Investigate a security advisory | [Evidence review](docs/evidence-review.md) |
| Understand the codebase | [Architecture](docs/architecture.md) |
| Run checks before submitting changes | [Development and CI](docs/ci.md) |

## Contributing

Reports of missing coverage, incorrect package identities and misleading results are welcome. Include the distribution stream, package name, expected result and supporting evidence.

[MulanPSL-2.0](LICENSES/MulanPSL-2.0.txt)
