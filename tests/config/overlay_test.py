# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Raw-table overlay assembly, independent base validation, and Hypothesis isolation tests."""

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from lookout.config import CatalogManager, ConfigError, ResolvedCatalog, RuntimeSettings
from lookout.config.catalog import BaseCatalog, apply_overlay, decode_base_catalog
from lookout.config.overlay import validate_overlay_sections
from lookout.config.runtime import parse_runtime_section


def _build_base_bundle(
    packages_raw: Mapping[str, Mapping[str, Any]],
    *,
    extra_tracks: Mapping[str, Mapping[str, Any]] | None = None,
) -> BaseCatalog:
    raw_streams: dict[str, Any] = {
        "creek": {
            "display_name": "Creek",
            "version_policy": "latest",
            "git_repo_url": "https://example.invalid/openruyi.git",
            "git_branch": "main",
            "obs_api_url": "https://build.example.invalid/public",
            "obs_project": "openruyi",
            "targets": {
                "rva23": {
                    "label": "RVA23",
                    "repository": "riscv64",
                    "architecture": "riscv64",
                }
            },
        },
        "2027": {
            "display_name": "2027 LTS",
            "version_policy": "same_minor",
            "git_repo_url": "https://example.invalid/openruyi.git",
            "git_branch": "2027-lts",
            "obs_api_url": "https://build.example.invalid/public",
            "obs_project": "openruyi:2027",
            "targets": {
                "x86_64": {
                    "label": "x86_64",
                    "repository": "x86_64",
                    "architecture": "x86_64",
                }
            },
        },
    }
    raw_tracks: dict[str, Any] = {
        "openssl": {"source": "github", "github": "openssl/openssl", "prefix": "v"},
    }
    if extra_tracks is not None:
        raw_tracks.update(extra_tracks)
    return decode_base_catalog(raw_streams, raw_tracks, packages_raw)


def _apply_host_overlay(
    base: BaseCatalog,
    overlay_raw: Mapping[str, Any],
) -> tuple[ResolvedCatalog, RuntimeSettings]:
    validate_overlay_sections(overlay_raw, "<overlay>")
    runtime = parse_runtime_section(overlay_raw, "<overlay>")
    catalog = apply_overlay(
        base,
        overlay_raw,
        enabled_streams=runtime.enabled_streams,
        source="<overlay>",
    )
    return catalog, runtime


def test_overlay_merges_partial_streams_and_replaces_monitor_identities_atomically() -> None:
    base = _build_base_bundle(
        {
            "openssl": {
                "comparable": True,
                "track_label": "3.x",
                "monitors": {
                    "security": {"vendor": "openssl", "product": "openssl"},
                    "eol": {"product": "openssl", "cycle_parts": 2},
                },
            },
            "glibc": {"comparable": True},
        },
        extra_tracks={"glibc": {"source": "anitya_stable", "anitya_id": 5401}},
    )
    merged, runtime = _apply_host_overlay(
        base,
        {
            "runtime": {
                "db_path": "/srv/lookout/db.sqlite3",
                "data_dir": "/srv/lookout",
                "listen_port": 9090,
                "enabled_streams": ["creek"],
            },
            "streams": {
                "creek": {
                    "git_repo_url": "https://mirror.example.invalid/openruyi.git",
                    "targets": {"rva23": {"label": "RVA23 Mirror"}},
                }
            },
            "packages": {
                "openssl": {
                    "comparable": False,
                    "monitors": {
                        "security": {
                            "ecosystem": "GIT",
                            "name": "https://mirror.example.invalid/openssl",
                        }
                    },
                },
                "glibc": {
                    "monitors": {"eol": {"product": "glibc"}},
                },
            },
        },
    )

    assert set(base.catalog.streams) == {"creek", "2027"}
    assert base.catalog.packages["openssl"].comparable is True
    assert dict(base.raw_packages["openssl"]["monitors"]["security"]) == {
        "vendor": "openssl",
        "product": "openssl",
    }
    assert "monitors" not in base.raw_packages["glibc"]

    assert runtime.listen_port == 9090
    assert list(merged.streams) == ["creek"]
    assert merged.streams["creek"].git_repo_url == "https://mirror.example.invalid/openruyi.git"
    assert merged.streams["creek"].targets["rva23"].label == "RVA23 Mirror"
    assert merged.streams["creek"].targets["rva23"].repository == "riscv64"

    merged_openssl = merged.packages["openssl"]
    assert merged_openssl.comparable is False
    assert merged_openssl.track_label == "3.x"
    assert dict(merged_openssl.monitors["security"]) == {
        "ecosystem": "GIT",
        "name": "https://mirror.example.invalid/openssl",
    }
    assert dict(merged_openssl.monitors["eol"]) == {
        "product": "openssl",
        "cycle_parts": 2,
    }
    assert dict(merged.packages["glibc"].monitors["eol"]) == {"product": "glibc"}
    assert merged.tracks is base.catalog.tracks
    with pytest.raises(TypeError):
        merged_openssl.monitors["security"]["name"] = "tampered"  # type: ignore[index]

    # Overriding one field inside a monitor replaces that monitor table rather than
    # synthesizing a hybrid identity with inherited fields from the base catalog.
    vendor_only, _ = _apply_host_overlay(
        base,
        {"packages": {"openssl": {"monitors": {"security": {"vendor": "new"}}}}},
    )
    assert dict(vendor_only.packages["openssl"].monitors["security"]) == {"vendor": "new"}
    assert dict(vendor_only.packages["openssl"].monitors["eol"]) == {
        "product": "openssl",
        "cycle_parts": 2,
    }

    packages_only, _ = _apply_host_overlay(base, {"packages": {"glibc": {"comparable": False}}})
    assert packages_only.streams is base.catalog.streams
    assert packages_only.tracks is base.catalog.tracks

    streams_only, _ = _apply_host_overlay(base, {"runtime": {"enabled_streams": ["creek"]}})
    assert streams_only.packages is base.catalog.packages
    assert streams_only.tracks is base.catalog.tracks


def test_empty_overlay_patch_preserves_all_non_default_fields() -> None:
    base = decode_base_catalog(
        {
            "creek": {
                "display_name": "Creek",
                "version_policy": "same_minor",
                "git_repo_url": "https://example.invalid/openruyi.git",
                "git_branch": "main",
                "obs_api_url": "https://build.example.invalid/public",
                "obs_web_url": "https://build.example.invalid",
                "obs_project": "openruyi",
                "spec_macro_packages": ["openruyi-rpm-config"],
                "targets": {
                    "rva23": {
                        "label": "RVA23",
                        "repository": "riscv64",
                        "architecture": "riscv64",
                    }
                },
            }
        },
        {
            "openssl": {"source": "github", "github": "openssl/openssl"},
            "openssl_watch": {"source": "github", "github": "openssl/openssl"},
        },
        {
            "openssl": {
                "comparable": False,
                "disabled": True,
                "compare": "openssl",
                "watch": ["openssl_watch"],
                "track_label": "3.x-lts",
                "monitors": {"security": {"vendor": "openssl", "strict": True}},
                "notes": "operator remark",
            }
        },
    )
    merged, settings_absent = _apply_host_overlay(
        base,
        {"streams": {"creek": {}}, "packages": {"openssl": {}}},
    )
    runtime_only_cat, settings_empty = _apply_host_overlay(base, {"runtime": {}})
    empty_sections_cat, _ = _apply_host_overlay(base, {"streams": {}, "packages": {}})

    assert runtime_only_cat is base.catalog
    assert empty_sections_cat is base.catalog
    assert settings_absent == settings_empty == RuntimeSettings()
    assert merged.streams["creek"] == base.catalog.streams["creek"]
    assert merged.packages["openssl"] == base.catalog.packages["openssl"]
    assert merged.catalog_digest == base.catalog.catalog_digest


def test_overlay_never_masks_corrupt_base_catalog(tmp_path: Path) -> None:
    base_dir = tmp_path / "base"
    base_dir.mkdir()
    (base_dir / "streams.toml").write_text(
        '[creek]\ndisplay_name = "Creek"\nversion_policy = "broken"\n'
        'git_repo_url = "https://example.invalid/openruyi.git"\ngit_branch = "main"\n'
        'obs_api_url = "https://build.example.invalid/public"\nobs_project = "openruyi"\n'
        '[creek.targets.rva23]\nlabel = "RVA23"\nrepository = "riscv64"\n'
        'architecture = "riscv64"\n',
        encoding="utf-8",
    )
    (base_dir / "versions.toml").write_text("", encoding="utf-8")
    (base_dir / "packages.toml").write_text("openssl = { comparable = 123 }\n", encoding="utf-8")

    overlay_path = tmp_path / "lookout.toml"
    overlay_path.write_text(
        '[streams.creek]\nversion_policy = "latest"\n\n[packages.openssl]\ncomparable = true\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError) as exc_info:
        CatalogManager(base_dir, overlay_path)
    assert str(base_dir / "streams.toml") in str(exc_info.value)


@pytest.mark.parametrize(
    ("overlay_raw", "match"),
    [
        pytest.param({"bogus": {}}, "unknown configuration keys", id="unknown-top-section"),
        pytest.param(
            {"runtime": {"enabled_streams": ["missing"]}},
            "unknown enabled stream",
            id="unknown-enabled-stream",
        ),
        pytest.param(
            {"packages": {"openssl": {"compare": "nonexistent_track"}}},
            "unknown track",
            id="overlay-dangling-track",
        ),
        pytest.param(
            {"streams": {"creek": "not-a-table"}},
            "expected a TOML table",
            id="non-table-stream-patch",
        ),
        pytest.param(
            {"streams": {"creek": {"unknown_stream_key": "x"}}},
            "unknown configuration keys",
            id="unknown-stream-override-key",
        ),
        pytest.param(
            {
                "runtime": {"enabled_streams": ["creek"]},
                "streams": {"2027": {"version_policy": "broken"}},
            },
            "expected version policy",
            id="disabled-stream-still-validated",
        ),
        pytest.param(
            {
                "streams": {
                    "creek": {
                        "targets": {
                            "rva20": {
                                "label": "Duplicate Coord",
                                "repository": "riscv64",
                                "architecture": "riscv64",
                            }
                        }
                    }
                }
            },
            "duplicate OBS coordinate",
            id="overlay-duplicate-obs-coordinate",
        ),
        pytest.param(
            {"packages": {"openssl": {"unknown_policy_key": "x"}}},
            "unknown configuration keys",
            id="unknown-package-override-key",
        ),
        pytest.param(
            {"packages": {"glibc@commits": {"comparable": False}}},
            "invalid package name",
            id="at-sign-in-overlay-package-name",
        ),
    ],
)
def test_invalid_overlays_are_rejected(overlay_raw: dict[str, Any], match: str) -> None:
    base = _build_base_bundle({"openssl": {"comparable": True}})
    with pytest.raises(ConfigError, match=match):
        _apply_host_overlay(base, overlay_raw)


_PKG_ID_STRATEGY = st.from_regex(r"^[a-z][a-z0-9_-]{1,12}$", fullmatch=True)
_POLICY_STRATEGY = st.fixed_dictionaries(
    {
        "comparable": st.booleans(),
        "disabled": st.booleans(),
        "notes": st.text(alphabet="abcdef012345 ", max_size=20),
    }
)


@settings(max_examples=50)
@given(
    base_policies=st.dictionaries(_PKG_ID_STRATEGY, _POLICY_STRATEGY, min_size=2, max_size=8),
    new_notes=st.text(alphabet="xyz987 ", max_size=20),
    flip_comparable=st.booleans(),
)
def test_single_package_overlay_never_perturbs_sibling_packages(
    base_policies: dict[str, dict[str, Any]],
    new_notes: str,
    flip_comparable: bool,
) -> None:
    base = _build_base_bundle(base_policies)
    target_pkg = next(iter(base_policies))
    base_target = base.catalog.packages[target_pkg]

    next_comparable = (not base_target.comparable) if flip_comparable else base_target.comparable
    merged, _ = _apply_host_overlay(
        base,
        {"packages": {target_pkg: {"comparable": next_comparable, "notes": new_notes}}},
    )

    for pkg_name, base_policy in base.catalog.packages.items():
        if pkg_name != target_pkg:
            assert merged.packages[pkg_name] == base_policy
            assert merged.packages[pkg_name].fingerprint == base_policy.fingerprint

    if flip_comparable:
        assert merged.packages[target_pkg].fingerprint != base_target.fingerprint
        assert merged.catalog_digest != base.catalog.catalog_digest
    else:
        assert merged.packages[target_pkg].fingerprint == base_target.fingerprint
        assert merged.catalog_digest == base.catalog.catalog_digest
