# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Incremental Git bare-clone sync, macro invalidation, pruning, and consensus tests."""

from dataclasses import replace
from pathlib import Path
from types import MappingProxyType

import pytest

from lookout.domains.monitoring.inventory import load_inventory
from lookout.domains.requires.collector import collect_stream_requires
from lookout.domains.rpm_spec.models import current_source_identity
from lookout.kernel import (
    EMPTY_FILTERS,
    ObservationWrite,
    commit_package_batch,
    query_packages,
    read_meta_state,
    read_published_head,
    sandbox,
)
from tests.domains.rpm_spec.conftest import SpecTestEnv, fixture_spec_bytes

_OPENSSL_DOC: dict[str, object] = {
    "by_arch": {
        "riscv64": {
            "name": "openssl",
            "version": "3.5.1",
            "release": "1.ruyi",
            "license": "Apache-2.0",
            "buildsystem": "cmake",
            "description": "{macro_head}",
            "sources": [{"number": 0, "location": "https://example.invalid/openssl-3.5.1.tar.gz"}],
            "patches": [
                {"number": 0, "location": "CVE-2026-1001.patch"},
                {"number": 1, "location": "0002-backport.patch"},
            ],
            "subpackages": ["openssl-devel", "openssl-libs"],
            "capabilities": [
                {"name": "libcrypto.so.3", "relation": "provides", "version_constraint": "= 3.5.1"},
                {"name": "cmake", "relation": "requires_build", "version_constraint": ">= 3.24"},
            ],
            "check_script": "ctest\n",
        },
        "x86_64": {
            "name": "openssl",
            "version": "3.5.1",
            "release": "1.ruyi",
            "license": "Apache-2.0",
            "buildsystem": "cmake",
            "description": "{macro_head}",
            "sources": [{"number": 0, "location": "https://example.invalid/openssl-3.5.1.tar.gz"}],
            "patches": [{"number": 0, "location": "CVE-2026-1001.patch"}],
            "subpackages": ["openssl-devel"],
            "capabilities": [
                {"name": "libcrypto.so.3", "relation": "provides", "version_constraint": "= 3.5.1"},
                {"name": "glibc", "relation": "requires_run", "version_constraint": ">= 2.34"},
            ],
            "check_script": "ctest\n",
        },
    }
}

_RIPGREP_DEFAULT: dict[str, object] = {
    "name": "ripgrep",
    "version": "14.1.1",
    "release": "1.ruyi",
    "license": "MIT",
    "buildsystem": "cargo",
    "sources": [{"number": 0, "location": "https://example.invalid/ripgrep-14.1.1.tar.gz"}],
    "subpackages": ["ripgrep"],
    "capabilities": [
        {"name": "ripgrep", "relation": "provides", "version_constraint": "= 14.1.1"},
        {
            "name": "libcrypto.so.3",
            "relation": "requires_run",
            "version_constraint": ">= 3.0",
        },
    ],
    "check_script": ": __lookout_unresolved_check__\n",
}


def _seed_creek_repo(spec_env: SpecTestEnv) -> str:
    spec_env.configure(macro_packages=("rpm-config-openruyi",), now=100)
    spec_env.write_files(
        {
            "SPECS/rpm-config-openruyi/macros.openruyi": b"%openruyi_epoch 1\n",
            "SPECS/openssl/openssl.spec": fixture_spec_bytes(_OPENSSL_DOC),
            "SPECS/openssl/0002-backport.patch": (
                b"Subject: [PATCH] Fix x509 name constraint CVE-2026-1002\n"
                b"@@ -1,2 +1,2 @@\n- /* CVE-2018-0000 ignored */\n"
            ),
            "SPECS/ripgrep/ripgrep.spec": fixture_spec_bytes({"default": _RIPGREP_DEFAULT}),
            "SPECS/ripgrep/Cargo.lock": b"# lockfile\n",
        }
    )
    return spec_env.commit("Initial creek specs")


def test_shared_bare_clone_multi_stream_capabilities_fts_and_revalidation(
    spec_env: SpecTestEnv,
) -> None:
    c1 = _seed_creek_repo(spec_env)

    # Branch 2027-lts off C1 with a distinct openssl version to verify shared bare-clone safety.
    spec_env.git("checkout", "-q", "-b", "2027-lts")
    spec_env.write_spec(
        "openssl", {"default": {"name": "openssl", "version": "3.0.16", "release": "1.lts"}}
    )
    c_lts = spec_env.commit("Pin openssl 3.0.16 on 2027-lts")
    spec_env.git("checkout", "-q", "main")

    run1 = spec_env.collect("creek", now=100, use_bare=True, fetch_remote=True)
    run_lts = spec_env.collect("2027", now=100, use_bare=True, fetch_remote=True)
    assert run1.head_commit == c1
    assert run1.authoritative_packages == 2
    assert run1.evaluated_packages == 2
    assert run1.failed_packages == 0
    assert run_lts.head_commit == c_lts
    assert spec_env.pkg_row("openssl", stream_id="2027")["packaged_version"] == "3.0.16"

    cap_targets = [
        (str(r[0]), str(r[1]), str(r[2]))
        for r in spec_env.writer.execute(
            """
            SELECT pc.target_id, pc.capability_name, pc.relation
            FROM package_capabilities AS pc
            JOIN packages AS p ON p.pkg_id = pc.pkg_id
            WHERE p.stream_id = 'creek' AND p.name = 'openssl'
            ORDER BY pc.target_id, pc.relation, pc.capability_name
            """
        )
    ]
    assert ("rva23", "cmake", "requires_build") in cap_targets
    assert ("rva20", "cmake", "requires_build") in cap_targets
    assert ("x86_64", "glibc", "requires_run") in cap_targets
    assert all(row[0] != "all" for row in cap_targets)

    openssl_fact = spec_env.fact("openssl")
    assert openssl_fact.patch_cves == ("CVE-2026-1001", "CVE-2026-1002")
    assert openssl_fact.description == "%openruyi_epoch 1"
    assert openssl_fact.changelog is not None
    assert len(openssl_fact.changelog) == 1
    assert int(spec_env.pkg_row("ripgrep")["has_bundled_vendor"]) == 1

    fts_res = query_packages(
        spec_env.writer, stream_id="creek", q="ssl-libs", filters=EMPTY_FILTERS, now=110
    )
    assert [item.name for item in fts_res.items] == ["openssl"]
    assert fts_res.items[0].reverse_dep_count == 1

    # Unchanged HEAD before next_due_at=1900 skips both packages without advancing revision.
    rev_before = read_meta_state(spec_env.writer).revision
    skip_run = spec_env.collect("creek", now=500, use_bare=True)
    assert skip_run.evaluated_packages == 0
    assert skip_run.revalidated_packages == 0
    assert skip_run.skipped_fresh_packages == 2
    assert skip_run.commit_result is None
    assert read_meta_state(spec_env.writer).revision == rev_before

    # Due poll at now=1900 revalidates preserving observed_at=100 with zero sandbox evaluations.
    reval_run = spec_env.collect("creek", now=1900, use_bare=True)
    assert reval_run.evaluated_packages == 0
    assert reval_run.revalidated_packages == 2
    obs = spec_env.obs_row("openssl")
    assert (obs["observed_at"], obs["checked_at"], obs["stale_at"]) == (100, 1900, 5500)


def test_incremental_package_update_macro_invalidation_and_authoritative_pruning(
    spec_env: SpecTestEnv,
) -> None:
    c1 = _seed_creek_repo(spec_env)
    spec_env.collect("creek", now=100, use_bare=True, fetch_remote=True)

    # 1. Updating only ripgrep before next_due_at=1900 evaluates only ripgrep, skips fresh
    #    openssl, and keeps openssl.spec_commit == c1 intact for in-flight tasks.
    spec_env.write_spec("ripgrep", {"default": {**_RIPGREP_DEFAULT, "version": "14.1.2"}})
    c2 = spec_env.commit("Bump ripgrep to 14.1.2")

    inc_run = spec_env.collect("creek", now=1500, use_bare=True, fetch_remote=True)
    assert inc_run.head_commit == c2
    assert inc_run.evaluated_packages == 1
    assert inc_run.skipped_fresh_packages == 1
    assert spec_env.pkg_row("openssl")["spec_commit"] == c1

    in_flight_ok = commit_package_batch(
        spec_env.writer,
        observations=(
            ObservationWrite.fresh(
                stream_id="creek",
                name="openssl",
                domain="security",
                fact_state="clean",
                fact_json="{}",
                input_fingerprint="sec-fp",
                stale_after_sec=3600,
                next_due_at=5100,
                expected_spec_commit=c1,
            ),
        ),
        now=1510,
    )
    assert in_flight_ok.dropped_stale_count == 0

    # 2. Editing spec_macro_packages invalidates env digest and re-evaluates all stream packages.
    spec_env.write_files({"SPECS/rpm-config-openruyi/macros.openruyi": b"%openruyi_epoch 2\n"})
    spec_env.commit("Update distro macro epoch")
    macro_run = spec_env.collect("creek", now=1600, use_bare=True, fetch_remote=True)
    assert macro_run.evaluated_packages == 2
    assert spec_env.fact("openssl").description == "%openruyi_epoch 2"

    # 3. Deleting SPECS/ripgrep prunes ripgrep and drops openssl.reverse_dep_count to 0.
    spec_env.git("rm", "-rf", "-q", "SPECS/ripgrep")
    spec_env.commit("Retire ripgrep")
    prune_run = spec_env.collect("creek", now=1700, use_bare=True, fetch_remote=True)
    assert prune_run.pruned_packages == 1
    assert prune_run.authoritative_packages == 1
    after_prune = query_packages(
        spec_env.writer, stream_id="creek", filters=EMPTY_FILTERS, now=1710
    )
    assert [item.name for item in after_prune.items] == ["openssl"]
    assert after_prune.items[0].reverse_dep_count == 0


def test_parser_update_invalidates_fresh_facts_but_cannot_split_one_run(
    spec_env: SpecTestEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec_env.write_spec("ripgrep", {"default": _RIPGREP_DEFAULT})
    spec_env.commit("Unchanged SPEC")
    cfg = replace(spec_env.pool.config, max_requests_per_worker=1)
    worker = spec_env.tmp_path / "_sandbox_worker.py"
    script = Path(sandbox.__file__).with_name(worker.name).read_bytes()
    worker.write_bytes(script)
    monkeypatch.setattr(sandbox, "__file__", str(spec_env.tmp_path / "sandbox.py"))
    with sandbox.SandboxPool(cfg) as pool:
        spec_env.pool = pool
        assert spec_env.collect(now=100).evaluated_packages == 1
        worker.write_bytes(script + b"\n# parser revision\n")
        with pytest.raises(sandbox.SandboxUnavailableError, match="parser changed"):
            spec_env.collect(now=101)

    with sandbox.SandboxPool(cfg) as pool:
        spec_env.pool = pool
        assert spec_env.collect(now=102).evaluated_packages == 1
        assert spec_env.collect(now=103).skipped_fresh_packages == 1


def test_changelog_depth_changes_the_fact_but_poll_intervals_do_not(spec_env: SpecTestEnv) -> None:
    spec_env.write_spec("ripgrep", {"default": _RIPGREP_DEFAULT})
    commit = spec_env.commit("Add ripgrep")
    spec_env.schedule = replace(spec_env.schedule, changelog_limit=0)
    spec_env.collect(now=100)
    assert spec_env.fact("ripgrep").changelog == ()

    spec_env.schedule = replace(spec_env.schedule, changelog_limit=1)
    spec_env.collect(now=101)
    history = spec_env.fact("ripgrep").changelog
    assert history and [entry.commit for entry in history] == [commit]

    spec_env.schedule = replace(spec_env.schedule, retry_base_sec=10)
    assert spec_env.collect(now=102).evaluated_packages == 0


def test_directory_owns_observation_and_binaries_own_runtime_requirements(
    spec_env: SpecTestEnv,
) -> None:
    key, rpm = "openjdk-21", "java-21-openjdk"
    deps = [
        {
            "name": "lib",
            "relation": "requires_run",
            "version_constraint": constraint,
            "owners": owners,
        }
        for constraint, owners in ((">= 2", ["gui", "tools"]), (">= 3", [rpm]))
    ]
    spec_env.write_spec(
        key,
        {
            "default": {
                "name": rpm,
                "version": "21",
                "subpackages": ["gui", "tools"],
                "capabilities": deps,
            }
        },
    )
    head = spec_env.commit("Package key differs from RPM Name")
    spec_env.collect(now=100)
    fact = spec_env.fact(key)
    assert (fact.name, fact.rpm_name) == (key, rpm)
    for target in fact.targets.values():
        assert target.requires_run_count == 2
        assert target.owners_for("lib", ">= 2") == ("gui", "tools")
        assert target.owners_for("lib", ">= 3") == (rpm,)
        assert not target.owners_for("lib", None)
    assert len(spec_env.capability_targets(key)) == 2 * len(fact.targets)

    raw = spec_env.obs_row(key)["fact_json"]
    for name, commit in ((key, head), (rpm, head), (key, "f" * 40)):
        source = current_source_identity(raw, name=name, spec_commit=commit, packaged_version="21")
        assert (source is not None) == (name == key and commit == head)
    inventory = load_inventory(spec_env.writer, spec_env.catalog, "creek", now=101)
    assert inventory.entries[key].subject.rpm_version == "21"
    report = collect_stream_requires(spec_env.writer, spec_env.catalog, "creek", now=101)
    assert report.unmet_packages == 1  # Seen and evaluated, not an orphaned SPEC.


def test_disagreeing_target_versions_are_order_independent(spec_env: SpecTestEnv) -> None:
    fwd_creek = replace(spec_env.shipped_catalog.streams["creek"], spec_macro_packages=())
    rev_targets = MappingProxyType(dict(reversed(list(fwd_creek.targets.items()))))
    rev_stream = replace(fwd_creek, stream_id="2027", targets=rev_targets)
    spec_env.configure(streams={"creek": fwd_creek, "2027": rev_stream}, now=100)

    spec_env.write_spec(
        "splitver",
        {
            "by_arch": {
                "riscv64": {"name": "splitver", "version": "3.5.1", "release": "1"},
                "x86_64": {"name": "splitver-native", "version": "3.4.9", "release": "1"},
            }
        },
    )
    spec_env.commit("Seed architecture-divergent splitver")

    spec_env.collect("creek", now=100)
    spec_env.collect("2027", now=100)

    for sid in ("creek", "2027"):
        assert spec_env.pkg_row("splitver", stream_id=sid)["packaged_version"] is None
        fact = spec_env.fact("splitver", stream_id=sid)
        assert fact.version is None
        assert fact.name == "splitver" and fact.rpm_name is None
        assert fact.targets["x86_64"].rpm_name == "splitver-native"
        assert fact.targets["rva23"].version == "3.5.1"
        assert fact.targets["x86_64"].version == "3.4.9"


def test_non_ascii_patch_commits_survive_git_quotepath_true(spec_env: SpecTestEnv) -> None:
    from lookout.domains.rpm_spec.collector._git import query_git_changelogs

    spec_env.git("config", "core.quotePath", "true")
    spec_env.write_spec("pkg0", {"default": {"name": "pkg0", "version": "1.0", "release": "1"}})
    c1 = spec_env.commit("init pkg0")
    spec_env.write_files({"SPECS/pkg0/修复.patch": b"--- a/f\n+++ b/f\n"})
    c2 = spec_env.commit("add non-ascii patch")

    logs = query_git_changelogs(spec_env.origin, c2, 10, names=["pkg0"])
    assert [entry.commit for entry in logs["pkg0"]] == [c2, c1]


def test_patch_evidence_follows_declared_paths_not_shared_git_blobs(spec_env: SpecTestEnv) -> None:
    shared = b"Subject: Fix CVE-2026-1234\n"
    spec_env.write_files(
        {
            "SPECS/a/CVE-2026-2001.patch": shared,
            "SPECS/b/fix.patch": shared,
            "SPECS/b/inactive.patch": b"Subject: CVE-2026-3001\n",
        }
    )
    for name, location in (("a", "CVE-2026-2001.patch"), ("b", "fix.patch")):
        spec_env.write_spec(
            name,
            {
                "default": {
                    "name": name,
                    "version": "1.0",
                    "release": "1",
                    "patches": [{"number": 0, "location": location}],
                }
            },
        )
    spec_env.commit("Share a patch body under distinct filenames")
    spec_env.collect(now=100)

    assert spec_env.fact("a").patch_cves == ("CVE-2026-1234", "CVE-2026-2001")
    assert spec_env.fact("b").patch_cves == ("CVE-2026-1234",)


def test_same_head_requires_publication_not_reparsing(spec_env: SpecTestEnv) -> None:
    spec_env.write_spec("ripgrep", {"default": _RIPGREP_DEFAULT})
    head = spec_env.commit("Main history")
    spec_env.collect(now=101)
    creek = spec_env.catalog.streams["creek"]
    spec_env.configure(streams={"creek": replace(creek, display_name="Renamed")}, now=102)
    assert read_published_head(spec_env.writer, spec_env.catalog, "creek") is None
    result = spec_env.collect(now=103)
    assert result.previous_head_commit == head
    assert result.evaluated_packages == 0
    assert result.skipped_fresh_packages == 1
    assert read_published_head(spec_env.writer, spec_env.catalog, "creek") == head
    assert spec_env.collect(now=104).commit_result is None


def test_all_failed_inventory_is_not_a_publication(spec_env: SpecTestEnv) -> None:
    spec_env.write_spec("ripgrep", {"default": _RIPGREP_DEFAULT})
    spec_env.commit("Main")
    spec_env.collect(now=101)
    assert spec_env.capability_targets("ripgrep")
    spec_env.write_files({"SPECS/ripgrep/ripgrep.spec": b"broken"})
    spec_env.commit("Unparseable replacement")
    assert spec_env.collect(now=103).failed_packages == 1
    assert read_published_head(spec_env.writer, spec_env.catalog, "creek") is None
    assert spec_env.collect(now=104).retry_pending_packages == 1
    assert read_published_head(spec_env.writer, spec_env.catalog, "creek") is None
