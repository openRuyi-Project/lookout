<!--
SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>

SPDX-License-Identifier: MulanPSL-2.0
-->

# Following one advisory beyond Lookout

Run this **offline** against evidence already supplied by the release team and
fleet inventory. No host access, downloads or database writes. The script
compares identifiers; it neither validates signatures nor determines impact.

```sh
python scripts/evidence_review.py case.json --detail package.json
```

Use the saved JSON response of `GET /api/v1/packages/{name}?stream=creek`
as the optional detail. It provides the stream, package, revision and target
list only: a new advisory need not be listed to be worth investigating.
An omitted target gets unknown links, not the result of a sibling architecture.
Do not merge reports across different uses of a target ID.

Example `case.json` for one advisory, source package and binary (synthetic
digests). Repeat the review for additional subpackages or loaded copies.

```json
{
  "stream_id": "creek", "package": "demo", "advisory": "TEST-1",
  "targets": {
    "rva23": {
      "prepared": {
        "ref": "review:17", "at": "2026-01-01T10:00:00Z", "fix_review": "present",
        "prepared_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      },
      "published": {
        "ref": "creek-manifest:25", "at": "2026-01-01T11:00:00Z", "nevra": "demo-1-1.riscv64",
        "rpm_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      },
      "hosts": {
        "node-1": {
          "ref": "inventory:34", "at": "2026-01-01T12:00:00Z", "prerequisite": "unknown",
          "installed_rpm_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          "loaded_from_rpm_sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        }
      }
    }
  }
}
```

- Supply a non-secret evidence reference and a timestamp with offset for each
  record. Omit unavailable records. `fix_review` is a human review of the
  prepared source (`present`, `absent`, `unknown`), not a patch filename.
- `published` needs an actual repository artifact, not an OBS result. Add its
  optional `prepared_sha256` only when attested by build provenance using the
  same prepared-tree digest convention. In this example that link is unknown.
- Host digests identify the **whole RPM** behind installation and live use.
  Do not substitute an executable hash, version string, or module on disk.
  Here the installed RPM matches but the process uses a different artifact.
  Record deployment prerequisites as `met`, `not_met` or `unknown`; keep
  configuration and permission details in the referenced audit, not this file.
- Links are `same`, `different` or `unknown`. Check dates and applicability
  independently. Exit 0 means comparison completed, not that a fix is deployed;
  invalid input exits 2. Reports can contain internal inventory references.

## No corresponding distribution package

```sh
python scripts/evidence_review.py app.json --bom app.cdx.json --bom image.cdx.json
```

Use `{"stream_id":"creek","package":null,"advisory":"TEST-1","component_purl":"pkg:npm/demo@1.2.3"}`.
You can also add `component_purl` and BOMs to a package case. Supply local
CycloneDX JSON exports from lockfiles, containers or CI. The tool looks for
**exact strings** in the top-level component tree and metadata component
tree, reporting each input digest separately. This is not schema validation
or dependency resolution. A mention (even in an excluded component) is only
an inventory lead; a different spelling, incomplete inventory or missing
identifier cannot rule out use. Non-matches stay `unknown`.
