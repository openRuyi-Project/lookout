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

import pytest

from lookout.config import CatalogManager, ConfigError, atomic_write_bytes, load_catalog_dir

_STREAMS_TOML = """
[creek]
display_name = "Creek"
version_policy = "latest"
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
    'glibc = { compare = "glibc@commits", watch = ["glibc"] }\n'
    'openssl = { comparable = true, notes = "v1 note" }\n'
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
    packages_unlinked = (
        'glibc = { watch = ["glibc"] }\nopenssl = { comparable = true, notes = "v1 note" }\n'
    )
    atomic_write_bytes(hot_dir / "packages.toml", packages_unlinked.encode("utf-8"))
    assert manager.reload_if_changed() == (True, {"glibc"})

    versions_v5 = versions_v4.replace('branch = "release/2.41"', 'branch = "release/2.42"')
    atomic_write_bytes(hot_dir / "versions.toml", versions_v5.encode("utf-8"))
    assert manager.reload_if_changed() == (True, set())

    # Editing human notes refreshes current.packages without signalling a rule change.
    packages_note = packages_unlinked.replace('"v1 note"', '"operator updated note"')
    atomic_write_bytes(hot_dir / "packages.toml", packages_note.encode("utf-8"))
    assert manager.reload_if_changed() == (False, set())
    assert manager.current.packages["openssl"].notes == "operator updated note"

    # Overlay-only policy edits reload cleanly while base files stay untouched.
    atomic_write_bytes(
        overlay_path,
        (
            f'[runtime]\nhot_catalog_dir = "{hot_dir}"\ngithub_token_file = "{token_file}"\n\n'
            "[packages.openssl]\ncomparable = false\ndisabled = true\n"
        ).encode(),
    )
    assert manager.reload_if_changed() == (True, {"openssl"})
    assert manager.current.packages["openssl"].comparable is False
    assert manager.current.packages["openssl"].disabled is True

    # Editing a track in versions.toml for a disabled package must not wake that package.
    versions_v6 = versions_v5.replace('prefix = "openssl-"', 'prefix = "openssl-disabled-"')
    atomic_write_bytes(hot_dir / "versions.toml", versions_v6.encode("utf-8"))
    assert manager.reload_if_changed() == (True, set())

    # Rotating the 0600 secret file refreshes settings even when lookout.toml bytes do not change.
    catalog_before_rotation = manager.current
    atomic_write_bytes(token_file, f"{canary_v2}\n".encode(), mode=0o600)
    assert manager.reload_if_changed() == (False, set())
    assert manager.current is catalog_before_rotation
    assert manager.settings.github_token is not None
    assert manager.settings.github_token.reveal() == canary_v2

    # Corrupting hot_catalog_dir logs a warning and retains the last known-good hot snapshot
    # (never reverting back to builtin_dir's prefix = "v").
    good_catalog = manager.current
    good_settings = manager.settings
    atomic_write_bytes(hot_dir / "versions.toml", b"[[bad\n")
    with caplog.at_level(logging.WARNING):
        assert manager.reload_if_changed() == (False, set())
    assert manager.current is good_catalog
    assert manager.current.tracks["openssl"].options["prefix"] == "openssl-disabled-"
    assert manager.settings is good_settings

    # Repair versions.toml, then weaken secret permissions: reload must reject without leaking.
    atomic_write_bytes(hot_dir / "versions.toml", versions_v6.encode("utf-8"))
    if os.name == "posix":
        caplog.clear()
        os.chmod(token_file, 0o644)
        with caplog.at_level(logging.WARNING):
            assert manager.reload_if_changed() == (False, set())
        assert canary_v2 not in caplog.text
        assert manager.settings is good_settings


def test_catalog_manager_fails_fast_on_broken_startup_or_partial_hot_dir(tmp_path: Path) -> None:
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
    with pytest.raises(ConfigError):
        CatalogManager(valid_builtin, overlay_path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink semantics required")
def test_hot_dir_symlink_errors_retain_snapshot_while_removal_falls_back(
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
    good_hot_snapshot = manager.current

    # Replace hot_catalog_dir with a self-referential symlink loop (ELOOP): must retain hot-.
    hot_link.unlink()
    hot_link.symlink_to(hot_link)
    with caplog.at_level(logging.WARNING):
        assert manager.reload_if_changed() == (False, set())
    assert manager.current is good_hot_snapshot
    assert manager.current.tracks["openssl"].options["prefix"] == "hot-"

    # Replace with a dangling symlink: still an error, must retain hot-.
    hot_link.unlink()
    hot_link.symlink_to(tmp_path / "nonexistent_release")
    with caplog.at_level(logging.WARNING):
        assert manager.reload_if_changed() == (False, set())
    assert manager.current is good_hot_snapshot

    # Removing hot_catalog_dir altogether legitimately falls back to builtin_dir.
    hot_link.unlink()
    assert manager.reload_if_changed() == (True, {"openssl"})
    assert manager.current.tracks["openssl"].options["prefix"] == "v"


def test_removing_overlay_restores_cached_base_and_rejects_masked_base_corruption(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    packages_base = (
        "openssl = { comparable = true, monitors = { "
        'security = { vendor = "openssl", product = "openssl" }, '
        'eol = { product = "openssl", cycle_parts = 2 } } }\n'
    )
    base_dir = _write_catalog_dir(tmp_path / "base", packages=packages_base)
    pure_base = load_catalog_dir(base_dir)

    overlay_path = tmp_path / "lookout.toml"
    atomic_write_bytes(
        overlay_path,
        b'[streams.creek.targets.rva23]\nlabel = "RVA23 Mirror"\n\n'
        b"[packages.openssl]\ncomparable = false\n\n"
        b'[packages.openssl.monitors.security]\nvendor = "quictls"\nproduct = "quictls"\n',
    )

    manager = CatalogManager(base_dir, overlay_path)
    assert manager.current.streams["creek"].targets["rva23"].label == "RVA23 Mirror"
    assert manager.current.packages["openssl"].comparable is False
    assert dict(manager.current.packages["openssl"].monitors["security"]) == {
        "vendor": "quictls",
        "product": "quictls",
    }
    assert dict(manager.current.packages["openssl"].monitors["eol"]) == {
        "product": "openssl",
        "cycle_parts": 2,
    }
    overlaid_snapshot = manager.current

    # Corrupting a base field overridden by lookout.toml must still fail reload and keep snapshot.
    atomic_write_bytes(base_dir / "packages.toml", b'openssl = { comparable = "broken" }\n')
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
    assert manager.current.packages["openssl"].comparable is True
    assert manager.current.packages["openssl"].monitors["security"]["product"] == "openssl"

    atomic_write_bytes(overlay_path, b"[runtime]\nlisten_port = 9000\n")
    assert manager.reload_if_changed() == (True, set())
    assert manager.current == pure_base
    assert manager.current.catalog_digest == pure_base.catalog_digest
