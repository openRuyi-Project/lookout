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
        "__config__": {"max_concurrency": 16, "http_timeout": 300},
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
            "avahi": {"compare": False},
            "openssl": {
                "track_label": "3.x",
                "monitors": {
                    "security": {"vendor": "openssl", "product": "openssl"},
                    "eol": {"product": "openssl", "cycle_parts": 2},
                },
            },
            "glibc": {},
        },
        extra_tracks={
            "avahi": {"source": "github", "github": "avahi/avahi", "prefix": "v"},
            "glibc": {"source": "anitya_stable", "anitya_id": 5401},
        },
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
                "avahi": {"compare": "avahi"},
                "openssl": {
                    "compare": False,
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
    assert base.catalog.policy_for("avahi").comparison_track is None
    assert base.catalog.policy_for("openssl").comparison_track == "openssl"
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
    assert merged.policy_for("avahi").comparison_track == "avahi"

    merged_openssl = merged.policy_for("openssl")
    assert merged_openssl.comparison_track is None
    assert merged_openssl.track_label == "3.x"
    assert dict(merged_openssl.monitors["security"]) == {
        "ecosystem": "GIT",
        "name": "https://mirror.example.invalid/openssl",
    }
    assert dict(merged_openssl.monitors["eol"]) == {
        "product": "openssl",
        "cycle_parts": 2,
    }
    assert dict(merged.policy_for("glibc").monitors["eol"]) == {"product": "glibc"}
    assert merged.tracks is base.catalog.tracks
    with pytest.raises(TypeError):
        merged_openssl.monitors["security"]["name"] = "tampered"  # type: ignore[index]

    # Overriding one field inside a monitor replaces that monitor table rather than
    # synthesizing a hybrid identity with inherited fields from the base catalog.
    vendor_only, _ = _apply_host_overlay(
        base,
        {
            "packages": {
                "openssl": {"monitors": {"security": {"vendor": "new"}, "eol": False}},
            },
            "versions": {
                "__config__": {"http_timeout": 600},
                "glibc": False,
                "openssl": {"source": "github", "github": "quictls/openssl", "prefix": "q-"},
            },
        },
    )
    assert dict(vendor_only.policy_for("openssl").monitors["security"]) == {"vendor": "new"}
    assert "eol" not in vendor_only.policy_for("openssl").monitors
    assert vendor_only.policy_for("openssl").disabled_monitors == frozenset({"eol"})
    assert dict(vendor_only.track_options) == {"max_concurrency": 16, "http_timeout": 600}
    assert "glibc" not in vendor_only.tracks
    assert vendor_only.tracks["openssl"].options["github"] == "quictls/openssl"

    packages_only, _ = _apply_host_overlay(base, {"packages": {"glibc": {"compare": False}}})
    assert packages_only.streams is base.catalog.streams
    assert packages_only.tracks is base.catalog.tracks

    streams_only, _ = _apply_host_overlay(base, {"runtime": {"enabled_streams": ["creek"]}})
    assert streams_only.packages is base.catalog.packages
    assert streams_only.tracks is base.catalog.tracks


def test_overlay_merges_branch_exceptions_and_tolerates_disabled_streams() -> None:
    base = _build_base_bundle(
        {
            "openssl": {
                "track_label": "3.x",
                "monitors": {
                    "security": {"vendor": "openssl", "product": "openssl"},
                    "eol": {"product": "openssl", "cycle_parts": 2},
                },
                "branches": {
                    "2027": {
                        "compare": "openssl@3.0",
                        "monitors": {"eol": False},
                    }
                },
            }
        },
        extra_tracks={
            "openssl@3.0": {"source": "github", "github": "openssl/openssl", "prefix": "3.0-"}
        },
    )
    merged, _ = _apply_host_overlay(
        base,
        {
            "packages": {
                "openssl": {
                    "branches": {
                        "2027": {
                            "notes": "host 2027 override",
                            "monitors": {"security": {"vendor": "openruyi", "product": "openssl"}},
                        }
                    }
                }
            }
        },
    )

    lts = merged.policy_for("openssl", "2027")
    assert lts.comparison_track == "openssl@3.0"
    assert lts.track_label == "3.x"
    assert lts.notes == "host 2027 override"
    assert lts.disabled_monitors == frozenset({"eol"})
    assert dict(lts.monitors["security"]) == {"vendor": "openruyi", "product": "openssl"}
    assert dict(merged.policy_for("openssl", "creek").monitors["security"]) == {
        "vendor": "openssl",
        "product": "openssl",
    }

    # Enabling only creek keeps packages zero-copy while rejecting policy_for on disabled 2027.
    creek_only, _ = _apply_host_overlay(base, {"runtime": {"enabled_streams": ["creek"]}})
    assert creek_only.packages is base.catalog.packages
    assert creek_only.policy_for("openssl", "creek").comparison_track == "openssl"
    with pytest.raises(ConfigError, match="unknown active stream '2027'"):
        creek_only.policy_for("openssl", "2027")


def test_explicit_track_removal_allows_inherited_package_binding_to_go_untracked() -> None:
    base = _build_base_bundle(
        {
            "openssl": {"compare": "openssl", "watch": ["openssl@fips"]},
        },
        extra_tracks={
            "openssl@fips": {"source": "github", "github": "openssl/openssl", "prefix": "fips-"}
        },
    )
    removed_cat, _ = _apply_host_overlay(
        base,
        {
            "packages": {"openssl": {"notes": "temporarily pausing upstream track"}},
            "versions": {"openssl": False},
        },
    )
    assert "openssl" not in removed_cat.tracks
    assert removed_cat.policy_for("openssl").comparison_track == "openssl"
    assert removed_cat.policy_for("openssl").watch == ("openssl@fips",)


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
            "__config__": {"max_concurrency": 16},
            "openssl": {"source": "github", "github": "openssl/openssl"},
            "openssl_watch": {"source": "github", "github": "openssl/openssl"},
        },
        {
            "openssl": {
                "compare": False,
                "watch": ["openssl_watch"],
                "track_label": "3.x-lts",
                "monitors": {
                    "security": {"vendor": "openssl", "strict": True},
                    "eol": False,
                },
                "notes": "operator remark",
            }
        },
    )
    merged, settings_absent = _apply_host_overlay(
        base,
        {"streams": {"creek": {}}, "packages": {"openssl": {}}},
    )
    runtime_only_cat, settings_empty = _apply_host_overlay(base, {"runtime": {}})
    empty_sections_cat, _ = _apply_host_overlay(
        base, {"streams": {}, "packages": {}, "versions": {}}
    )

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
    (base_dir / "packages.toml").write_text("openssl = { compare = 123 }\n", encoding="utf-8")

    overlay_path = tmp_path / "lookout.toml"
    overlay_path.write_text(
        '[streams.creek]\nversion_policy = "latest"\n\n[packages.openssl]\ncompare = false\n',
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
            {"packages": {"glibc@commits": {"compare": False}}},
            "invalid package name",
            id="at-sign-in-overlay-package-name",
        ),
        pytest.param(
            {
                "packages": {"openssl": {"compare": "openssl"}},
                "versions": {"openssl": False},
            },
            "unknown track 'openssl'",
            id="newly-declared-compare-cannot-target-removed-track",
        ),
        pytest.param(
            {
                "packages": {"openssl": {"compare": "opennssl"}},
                "versions": {"opennssl": False},
            },
            "unknown track 'opennssl'",
            id="removing-nonexistent-typo-cannot-launder-bad-compare",
        ),
        pytest.param(
            {
                "runtime": {"enabled_streams": ["creek"]},
                "packages": {"openssl": {"branches": {"2077": {"compare": False}}}},
            },
            "unknown branch stream '2077'",
            id="unknown-branch-stream-rejected-even-with-enabled-streams-filter",
        ),
        pytest.param(
            {
                "packages": {"openssl": {"branches": {"2027": {"compare": "nonexistent_track"}}}},
            },
            "unknown track 'nonexistent_track'",
            id="overlay-branch-dangling-track",
        ),
    ],
)
def test_invalid_overlays_are_rejected(overlay_raw: dict[str, Any], match: str) -> None:
    base = _build_base_bundle({"openssl": {}})
    with pytest.raises(ConfigError, match=match):
        _apply_host_overlay(base, overlay_raw)


_PKG_ID_STRATEGY = st.from_regex(r"^[a-z][a-z0-9_-]{1,12}$", fullmatch=True)


@settings(max_examples=50)
@given(
    pkg_names=st.lists(_PKG_ID_STRATEGY, min_size=2, max_size=8, unique=True),
    disabled_flags=st.lists(st.booleans(), min_size=8, max_size=8),
    notes_list=st.lists(st.text(alphabet="abcdef012345 ", max_size=20), min_size=8, max_size=8),
    new_notes=st.text(alphabet="xyz987 ", max_size=20),
    flip_compare=st.booleans(),
)
def test_single_package_overlay_never_perturbs_sibling_packages(
    pkg_names: list[str],
    disabled_flags: list[bool],
    notes_list: list[str],
    new_notes: str,
    flip_compare: bool,
) -> None:
    base_policies: dict[str, dict[str, Any]] = {}
    extra_tracks: dict[str, dict[str, Any]] = {}
    for idx, pkg in enumerate(pkg_names):
        extra_tracks[pkg] = {"source": "pypi", "pypi": pkg}
        entry: dict[str, Any] = {"notes": notes_list[idx]}
        if disabled_flags[idx]:
            entry["compare"] = False
        base_policies[pkg] = entry

    base = _build_base_bundle(base_policies, extra_tracks=extra_tracks)
    target_pkg = pkg_names[0]
    base_target = base.catalog.packages[target_pkg]

    was_comparing = base_target.shared.comparison_track is not None
    should_compare = (not was_comparing) if flip_compare else was_comparing
    next_compare: str | bool = target_pkg if should_compare else False
    merged, _ = _apply_host_overlay(
        base,
        {"packages": {target_pkg: {"compare": next_compare, "notes": new_notes}}},
    )

    for pkg_name, base_policy in base.catalog.packages.items():
        if pkg_name != target_pkg:
            assert merged.packages[pkg_name] == base_policy
            assert merged.packages[pkg_name].fingerprint == base_policy.fingerprint

    if flip_compare:
        assert merged.packages[target_pkg].fingerprint != base_target.fingerprint
        assert merged.catalog_digest != base.catalog.catalog_digest
    else:
        assert merged.packages[target_pkg].fingerprint == base_target.fingerprint
        assert merged.catalog_digest == base.catalog.catalog_digest
