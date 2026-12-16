# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Tests for atomic file replacement and fault-tolerant CatalogManager hot reload."""

import logging
import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from lookout.config import CatalogManager, ConfigError, atomic_write_bytes, load_catalog_dir

_STREAMS_TOML = """
[creek]
display_name = "Creek"
git_repo_url = "https://example.invalid/openruyi.git"
git_branch = "main"
obs_api_url = "https://build.example.invalid/public"
obs_project = "openruyi"

[creek.targets.rva23]
label = "RVA23"
repository = "riscv64"
architecture = "riscv64"
"""

_VERSIONS_V1 = (
    'glibc = { source = "anitya_stable", anitya_id = 5401 }\n'
    '"glibc@commits" = { source = "gitea", gitea = "glibc/glibc", branch = "master" }\n'
    'openssl = { source = "github", github = "openssl/openssl", prefix = "v" }\n'
    'msgspec = { source = "pypi", pypi = "msgspec" }\n'
)

_PACKAGES_V1 = (
    'glibc = { compare = "glibc@commits", watch = ["glibc"] }\nopenssl = { notes = "v1 note" }\n'
)


def _write_catalog_dir(
    root: Path,
    *,
    streams: str = _STREAMS_TOML,
    versions: str = _VERSIONS_V1,
    packages: str = _PACKAGES_V1,
) -> Path:
    atomic_write_bytes(root / "streams.toml", streams.encode("utf-8"))
    atomic_write_bytes(root / "versions.toml", versions.encode("utf-8"))
    atomic_write_bytes(root / "packages.toml", packages.encode("utf-8"))
    return root


def test_atomic_write_bytes_replaces_content_sets_mode_and_cleans_tempfiles(
    tmp_path: Path,
) -> None:
    target = tmp_path / "nested" / "secret.token"
    atomic_write_bytes(target, b"initial-secret\n", mode=0o600)

    assert target.read_bytes() == b"initial-secret\n"
    first_stat = target.stat()
    if os.name == "posix":
        assert stat.S_IMODE(first_stat.st_mode) == 0o600

    atomic_write_bytes(target, b"updated-public\n", mode=0o644)
    second_stat = target.stat()
    assert target.read_bytes() == b"updated-public\n"
    if os.name == "posix":
        assert second_stat.st_ino != first_stat.st_ino
        assert stat.S_IMODE(second_stat.st_mode) == 0o644
    assert list(target.parent.glob(".*.tmp")) == []

    # Replacing an existing directory fails in os.replace and must clean up the tempfile.
    existing_dir = tmp_path / "dir_collision"
    existing_dir.mkdir()
    with pytest.raises(OSError):
        atomic_write_bytes(existing_dir, b"cannot-replace-dir")
    assert list(tmp_path.glob(".*.tmp")) == []


def test_catalog_manager_hot_reloads_tracks_policies_and_retains_snapshot_on_errors(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    builtin_dir = _write_catalog_dir(tmp_path / "builtin")
    hot_dir = tmp_path / "hot"

    token_file = tmp_path / "gh.token"
    canary_v1 = "ghp_ROTATION_V1_SECRET_111"
    canary_v2 = "ghp_ROTATION_V2_SECRET_222"
    atomic_write_bytes(token_file, f"{canary_v1}\n".encode(), mode=0o600)

    overlay_path = tmp_path / "lookout.toml"
    atomic_write_bytes(
        overlay_path,
        f'[runtime]\nhot_catalog_dir = "{hot_dir}"\ngithub_token_file = "{token_file}"\n'.encode(),
    )

    # Unprovisioned hot_catalog_dir boots cleanly from builtin_dir.
    manager = CatalogManager(builtin_dir, overlay_path)
    assert manager.current.tracks["openssl"].options["prefix"] == "v"
    assert manager.reload_if_changed() == (False, set())

    # Provisioning hot_catalog_dir with a modified openssl prefix reloads only {"openssl"}.
    versions_v2 = _VERSIONS_V1.replace('prefix = "v"', 'prefix = "openssl-"')
    _write_catalog_dir(hot_dir, versions=versions_v2)
    assert manager.reload_if_changed() == (True, {"openssl"})
    assert manager.current.tracks["openssl"].options["prefix"] == "openssl-"

    # Modifying aliased track glibc@commits reports owning package {"glibc"}.
    versions_v3 = versions_v2.replace('branch = "master"', 'branch = "release/2.41"')
    atomic_write_bytes(hot_dir / "versions.toml", versions_v3.encode("utf-8"))
    assert manager.reload_if_changed() == (True, {"glibc"})

    # Modifying unclaimed default-policy track msgspec reports {"msgspec"}.
    versions_v4 = versions_v3.replace('pypi = "msgspec"', 'pypi = "msgspec-fork"')
    atomic_write_bytes(hot_dir / "versions.toml", versions_v4.encode("utf-8"))
    assert manager.reload_if_changed() == (True, {"msgspec"})

    # Dropping glibc's compare binding leaves glibc@commits unreferenced; editing an
    # unreferenced '@'-qualified auxiliary track updates the digest without inventing a package.
    packages_unlinked = 'glibc = { watch = ["glibc"] }\nopenssl = { notes = "v1 note" }\n'
    atomic_write_bytes(hot_dir / "packages.toml", packages_unlinked.encode("utf-8"))
    assert manager.reload_if_changed() == (True, {"glibc"})

    versions_v5 = versions_v4.replace('branch = "release/2.41"', 'branch = "release/2.42"')
    atomic_write_bytes(hot_dir / "versions.toml", versions_v5.encode("utf-8"))
    assert manager.reload_if_changed() == (True, set())

    # Editing human notes refreshes current.packages without signalling a rule change.
    packages_note = packages_unlinked.replace('"v1 note"', '"operator updated note"')
    atomic_write_bytes(hot_dir / "packages.toml", packages_note.encode("utf-8"))
    assert manager.reload_if_changed() == (False, set())
    assert manager.current.policy_for("openssl").notes == "operator updated note"

    # Overlay-only policy edits reload cleanly while base files stay untouched.
    atomic_write_bytes(
        overlay_path,
        (
            f'[runtime]\nhot_catalog_dir = "{hot_dir}"\ngithub_token_file = "{token_file}"\n\n'
            '[packages.openssl]\ncompare = false\nwatch = ["glibc@commits"]\n'
        ).encode(),
    )
    assert manager.reload_if_changed() == (True, {"openssl"})
    assert manager.current.policy_for("openssl").comparison_track is None
    assert manager.current.policy_for("openssl").watch == ("glibc@commits",)

    # Editing the primary track when comparison is disabled does not wake comparison,
    # whereas editing its explicit watch track still wakes {"openssl"}.
    versions_v6 = versions_v5.replace('prefix = "openssl-"', 'prefix = "openssl-exempt-"')
    atomic_write_bytes(hot_dir / "versions.toml", versions_v6.encode("utf-8"))
    assert manager.reload_if_changed() == (True, set())

    versions_v7 = versions_v6.replace('branch = "release/2.42"', 'branch = "release/2.43"')
    atomic_write_bytes(hot_dir / "versions.toml", versions_v7.encode("utf-8"))
    assert manager.reload_if_changed() == (True, {"openssl"})

    # Rotating the 0600 secret file refreshes settings even when lookout.toml bytes do not change.
    catalog_before_rotation = manager.current
    atomic_write_bytes(token_file, f"{canary_v2}\n".encode(), mode=0o600)
    assert manager.reload_if_changed() == (False, set())
    assert manager.current is catalog_before_rotation
    assert manager.settings.github_token is not None
    assert manager.settings.github_token.reveal() == canary_v2

    # Corrupting hot_catalog_dir logs a warning and falls back to builtin_dir (prefix = "v"),
    # while preserving active host overlay settings and policies.
    caplog.clear()
    atomic_write_bytes(hot_dir / "versions.toml", b"[[bad\n")
    with caplog.at_level(logging.WARNING):
        changed, affected = manager.reload_if_changed()
    assert changed is True
    assert {"glibc", "msgspec", "openssl"} <= affected
    assert "falling back to built-in catalog" in caplog.text
    assert manager.current.tracks["openssl"].options["prefix"] == "v"
    assert manager.current.policy_for("openssl").comparison_track is None
    assert manager.settings.github_token.reveal() == canary_v2

    # Malformed IPv6 URL with embedded secret in hot streams.toml also falls back without leaking.
    url_canary = "ghp_URL_CANARY_SECRET_999"
    caplog.clear()
    atomic_write_bytes(hot_dir / "versions.toml", versions_v7.encode("utf-8"))
    atomic_write_bytes(
        hot_dir / "streams.toml",
        _STREAMS_TOML.replace(
            "https://build.example.invalid/public",
            f"https://user:{url_canary}@[",
        ).encode("utf-8"),
    )
    with caplog.at_level(logging.WARNING):
        assert manager.reload_if_changed() == (False, set())
    assert "falling back to built-in catalog" in caplog.text
    assert url_canary not in caplog.text
    atomic_write_bytes(hot_dir / "streams.toml", _STREAMS_TOML.encode("utf-8"))

    # Repairing hot_catalog_dir switches back to hot rules; weakening secret permissions
    # (a host runtime fault, not a hot catalog fault) still retains last known-good snapshot.
    atomic_write_bytes(hot_dir / "versions.toml", versions_v7.encode("utf-8"))
    changed_back, _ = manager.reload_if_changed()
    assert changed_back is True
    assert manager.current.tracks["openssl"].options["prefix"] == "openssl-exempt-"
    good_settings = manager.settings
    if os.name == "posix":
        caplog.clear()
        os.chmod(token_file, 0o644)
        with caplog.at_level(logging.WARNING):
            assert manager.reload_if_changed() == (False, set())
        assert canary_v2 not in caplog.text
        assert manager.settings is good_settings


def test_catalog_manager_fails_fast_on_broken_builtin_or_overlay_while_partial_hot_falls_back(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    corrupt_builtin = tmp_path / "corrupt_builtin"
    corrupt_builtin.mkdir()
    atomic_write_bytes(corrupt_builtin / "streams.toml", b"[[broken")
    with pytest.raises(ConfigError):
        CatalogManager(corrupt_builtin)

    valid_builtin = _write_catalog_dir(tmp_path / "valid_builtin")
    partial_hot = tmp_path / "partial_hot"
    atomic_write_bytes(partial_hot / "streams.toml", _STREAMS_TOML.encode("utf-8"))
    overlay_path = tmp_path / "lookout.toml"
    atomic_write_bytes(
        overlay_path,
        f'[runtime]\nhot_catalog_dir = "{partial_hot}"\n'.encode(),
    )
    with caplog.at_level(logging.WARNING):
        manager = CatalogManager(valid_builtin, overlay_path)
    assert "falling back to built-in catalog" in caplog.text
    assert manager.current.tracks["openssl"].options["prefix"] == "v"

    bad_overlay = tmp_path / "bad_overlay.toml"
    atomic_write_bytes(bad_overlay, b"[runtime]\nlisten_port = 99999\n")
    with pytest.raises(ConfigError):
        CatalogManager(valid_builtin, bad_overlay)


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink semantics required")
def test_hot_dir_symlink_errors_fall_back_to_builtin_and_traverse_only_loads(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    builtin_dir = _write_catalog_dir(tmp_path / "builtin")
    hot_real = _write_catalog_dir(
        tmp_path / "hot_v1",
        versions=_VERSIONS_V1.replace('prefix = "v"', 'prefix = "hot-"'),
    )
    hot_link = tmp_path / "hot_active"
    hot_link.symlink_to(hot_real)

    overlay_path = tmp_path / "lookout.toml"
    atomic_write_bytes(overlay_path, f'[runtime]\nhot_catalog_dir = "{hot_link}"\n'.encode())

    manager = CatalogManager(builtin_dir, overlay_path)
    assert manager.current.tracks["openssl"].options["prefix"] == "hot-"

    # Replace hot_catalog_dir with a self-referential symlink loop (ELOOP): warns and uses builtin.
    caplog.clear()
    hot_link.unlink()
    hot_link.symlink_to(hot_link)
    with caplog.at_level(logging.WARNING):
        assert manager.reload_if_changed() == (True, {"openssl"})
    assert "falling back to built-in catalog" in caplog.text
    assert manager.current.tracks["openssl"].options["prefix"] == "v"

    # A traverse-only (0o111) hot directory without read/list permission still loads known files.
    hot_link.unlink()
    os.chmod(hot_real, 0o111)
    try:
        hot_link.symlink_to(hot_real)
        assert manager.reload_if_changed() == (True, {"openssl"})
        assert manager.current.tracks["openssl"].options["prefix"] == "hot-"
    finally:
        os.chmod(hot_real, 0o700)

    # Replace with a dangling symlink: warns and falls back to builtin_dir.
    caplog.clear()
    hot_link.unlink()
    hot_link.symlink_to(tmp_path / "nonexistent_release")
    with caplog.at_level(logging.WARNING):
        assert manager.reload_if_changed() == (True, {"openssl"})
    assert "falling back to built-in catalog" in caplog.text
    assert manager.current.tracks["openssl"].options["prefix"] == "v"

    # Removing hot_catalog_dir altogether silently stays on builtin_dir without warnings.
    caplog.clear()
    hot_link.unlink()
    with caplog.at_level(logging.WARNING):
        assert manager.reload_if_changed() == (False, set())
    assert caplog.text == ""
    assert manager.current.tracks["openssl"].options["prefix"] == "v"


def test_removing_overlay_restores_cached_base_and_rejects_masked_base_corruption(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    packages_base = (
        "openssl = { monitors = { "
        'security = { vendor = "openssl", product = "openssl" }, '
        'eol = { product = "openssl", cycle_parts = 2 } } }\n'
    )
    base_dir = _write_catalog_dir(tmp_path / "base", packages=packages_base)
    pure_base = load_catalog_dir(base_dir)

    overlay_path = tmp_path / "lookout.toml"
    atomic_write_bytes(
        overlay_path,
        b'[streams.creek.targets.rva23]\nlabel = "RVA23 Mirror"\n\n'
        b"[packages.openssl]\ncompare = false\n\n"
        b'[packages.openssl.monitors.security]\nvendor = "quictls"\nproduct = "quictls"\n',
    )

    manager = CatalogManager(base_dir, overlay_path)
    assert manager.current.streams["creek"].targets["rva23"].label == "RVA23 Mirror"
    assert manager.current.policy_for("openssl").comparison_track is None
    assert dict(manager.current.policy_for("openssl").monitors["security"]) == {
        "vendor": "quictls",
        "product": "quictls",
    }
    assert dict(manager.current.policy_for("openssl").monitors["eol"]) == {
        "product": "openssl",
        "cycle_parts": 2,
    }
    overlaid_snapshot = manager.current

    # Corrupting a base field overridden by lookout.toml must still fail reload and keep snapshot.
    atomic_write_bytes(base_dir / "packages.toml", b"openssl = { compare = 123 }\n")
    with caplog.at_level(logging.WARNING):
        assert manager.reload_if_changed() == (False, set())
    assert manager.current is overlaid_snapshot

    # Restore valid base bytes so BaseCatalog is cached, then drop nested target/monitor overrides
    # while still keeping [streams] and [packages] active (forcing raw_streams/raw_packages reads),
    # and finally remove all overrides to verify pure_base is restored without cache pollution.
    atomic_write_bytes(base_dir / "packages.toml", packages_base.encode("utf-8"))
    assert manager.reload_if_changed() == (False, set())
    atomic_write_bytes(
        overlay_path,
        b'[streams.creek]\nobs_web_url = "https://obs.example.invalid"\n\n'
        b'[packages.openssl]\nnotes = "dropped monitor override"\n',
    )
    assert manager.reload_if_changed() == (True, {"openssl"})
    assert manager.current.streams["creek"].targets["rva23"].label == "RVA23"
    assert manager.current.policy_for("openssl").comparison_track == "openssl"
    assert manager.current.policy_for("openssl").monitors["security"]["product"] == "openssl"

    atomic_write_bytes(overlay_path, b"[runtime]\nlisten_port = 9000\n")
    assert manager.reload_if_changed() == (True, set())
    assert manager.current == pure_base
    assert manager.current.catalog_digest == pure_base.catalog_digest


def test_reload_tracks_branch_specific_bindings_only_on_active_streams(tmp_path: Path) -> None:
    streams = (
        _STREAMS_TOML
        + '\n["2027"]\ndisplay_name = "2027 LTS"\n'
        + 'git_repo_url = "https://example.invalid/openruyi.git"\ngit_branch = "2027-lts"\n'
        + 'obs_api_url = "https://build.example.invalid/public"\nobs_project = "openruyi:2027"\n\n'
        + '["2027".targets.x86_64]\nlabel = "x86_64"\n'
        + 'repository = "x86_64"\narchitecture = "x86_64"\n'
    )
    versions_v1 = (
        'glibc = { source = "anitya_stable", anitya_id = 5401 }\n'
        'openssl = { source = "github", github = "openssl/openssl", prefix = "v" }\n'
        '"openssl@3.0" = { source = "github", github = "openssl/openssl", prefix = "3.0-" }\n'
    )
    packages = (
        '[glibc]\ntrack_label = "2.41"\n\n'
        '[openssl]\ntrack_label = "3.x"\n\n[openssl.branches."2027"]\ncompare = "openssl@3.0"\n'
    )
    base_dir = _write_catalog_dir(
        tmp_path / "base",
        streams=streams,
        versions=versions_v1,
        packages=packages,
    )
    overlay_path = tmp_path / "lookout.toml"
    atomic_write_bytes(overlay_path, b"[runtime]\nlisten_port = 8080\n")

    manager = CatalogManager(base_dir, overlay_path)
    versions_v2 = versions_v1.replace('prefix = "3.0-"', 'prefix = "openssl-3.0-"')
    atomic_write_bytes(base_dir / "versions.toml", versions_v2.encode("utf-8"))
    assert manager.reload_if_changed() == (True, {"openssl"})

    # Simultaneous policy + track edit on openssl and track edit on branchless glibc wakes both.
    atomic_write_bytes(
        base_dir / "packages.toml",
        packages.replace('"3.x"', '"3.5"').encode("utf-8"),
    )
    versions_v2b = versions_v2.replace("anitya_id = 5401", "anitya_id = 5402").replace(
        'prefix = "v"', 'prefix = "openssl-main-"'
    )
    atomic_write_bytes(base_dir / "versions.toml", versions_v2b.encode("utf-8"))
    assert manager.reload_if_changed() == (True, {"glibc", "openssl"})

    # Once runtime.enabled_streams disables 2027, changes to 2027-only track openssl@3.0
    # update the track catalog digest without waking openssl on creek.
    atomic_write_bytes(overlay_path, b'[runtime]\nenabled_streams = ["creek"]\n')
    assert manager.reload_if_changed() == (True, set())

    versions_v3 = versions_v2b.replace('prefix = "openssl-3.0-"', 'prefix = "openssl-3.0-r2-"')
    atomic_write_bytes(base_dir / "versions.toml", versions_v3.encode("utf-8"))
    assert manager.reload_if_changed() == (True, set())


def test_reader_reuses_unchanged_files_but_not_an_identical_timestamp(tmp_path: Path) -> None:
    root = _write_catalog_dir(tmp_path)
    manager = CatalogManager(root)
    snapshot = manager.current
    with patch.object(Path, "read_bytes", side_effect=AssertionError("reread catalog")):
        assert manager.reload_snapshot()[0] is snapshot

    path = root / "versions.toml"
    before = path.stat()
    atomic_write_bytes(path, _VERSIONS_V1.replace("5401", "5402").encode())
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    updated, _ = manager.reload_snapshot()
    assert updated.tracks["glibc"].options["anitya_id"] == 5402
    assert snapshot.tracks["glibc"].options["anitya_id"] == 5401
