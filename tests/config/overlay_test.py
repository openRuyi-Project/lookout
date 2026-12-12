# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Security redaction, overlay merge, and Hypothesis isolation tests."""

import os
import traceback
from dataclasses import is_dataclass
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from lookout.config import (
    ConfigError,
    ResolvedCatalog,
    RuntimeSettings,
    SecretToken,
    load_catalog_with_overlay,
    merge_catalog_with_overlay,
)
from lookout.config.catalog import assemble_resolved_catalog
from lookout.config.packages import parse_packages
from lookout.config.streams import parse_streams
from lookout.config.versions import parse_versions

_FAKE_SECRET = "ghp_CANARY_SECRET_DO_NOT_LEAK_987654"


def _build_base_catalog(packages_raw: dict[str, dict[str, Any]]) -> ResolvedCatalog:
    streams = parse_streams(
        {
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
        },
        Path("streams.toml"),
    )
    tracks = parse_versions(
        {"openssl": {"source": "github", "github": "openssl/openssl", "prefix": "v"}},
        Path("versions.toml"),
    )
    packages = parse_packages(packages_raw, Path("packages.toml"))
    return assemble_resolved_catalog(streams, packages, tracks)


def _assert_no_secret_leak(exc: BaseException, canary: str) -> None:
    assert canary not in str(exc)
    assert canary not in repr(exc)
    assert canary not in "".join(traceback.format_exception(exc))
    if exc.__cause__ is not None:
        _assert_no_secret_leak(exc.__cause__, canary)
    if exc.__context__ is not None:
        _assert_no_secret_leak(exc.__context__, canary)


def test_secret_token_redacts_representations_and_blocks_mutation() -> None:
    token = SecretToken(f"  {_FAKE_SECRET}\n")

    assert token.reveal() == _FAKE_SECRET
    assert str(token) == "***REDACTED***"
    assert repr(token) == "SecretToken('***REDACTED***')"
    assert _FAKE_SECRET not in str(token)
    assert _FAKE_SECRET not in repr(token)
    assert not is_dataclass(token)
    assert token == SecretToken(_FAKE_SECRET)
    assert hash(token) == hash(SecretToken(_FAKE_SECRET))
    assert SecretToken("示例密钥") == SecretToken("示例密钥")
    assert SecretToken("示例密钥") != SecretToken("其他密钥")

    with pytest.raises(AttributeError):
        token._value = "tampered"  # type: ignore[misc]

    with pytest.raises(ConfigError):
        SecretToken("   \n")


def test_secret_file_permissions_and_exception_chains_never_leak_secrets(
    repo_catalog_dir: Path,
    shipped_catalog: ResolvedCatalog,
    tmp_path: Path,
) -> None:
    good_secret = tmp_path / "gh.token"
    good_secret.write_text(f"{_FAKE_SECRET}\n", encoding="utf-8")
    os.chmod(good_secret, 0o600)

    overlay_file = tmp_path / "lookout.toml"
    overlay_file.write_text(
        f'[runtime]\ngithub_token_file = "{good_secret}"\n',
        encoding="utf-8",
    )
    _, settings_ok = load_catalog_with_overlay(repo_catalog_dir, overlay_file)
    assert settings_ok.github_token is not None
    assert settings_ok.github_token.reveal() == _FAKE_SECRET
    assert _FAKE_SECRET not in repr(settings_ok)

    if os.name == "posix":
        os.chmod(good_secret, 0o644)
        # Passing a nonexistent base catalog dir also proves overlay validation fails fast
        # before load_catalog_dir() is ever invoked.
        with pytest.raises(ConfigError, match="0o644") as perm_exc:
            load_catalog_with_overlay(tmp_path / "unopened_base_dir", overlay_file)
        _assert_no_secret_leak(perm_exc.value, _FAKE_SECRET)

    corrupt_secret = tmp_path / "corrupt.token"
    corrupt_secret.write_bytes(_FAKE_SECRET.encode("utf-8") + b"\xff")
    os.chmod(corrupt_secret, 0o600)
    with pytest.raises(ConfigError, match="not valid UTF-8") as utf8_exc:
        merge_catalog_with_overlay(
            shipped_catalog,
            {"runtime": {"github_token_file": str(corrupt_secret)}},
        )
    assert utf8_exc.value.__cause__ is None
    assert utf8_exc.value.__context__ is None
    _assert_no_secret_leak(utf8_exc.value, _FAKE_SECRET)

    with pytest.raises(ConfigError, match="github_token_file") as inline_exc:
        merge_catalog_with_overlay(
            shipped_catalog,
            {"runtime": {"github_token": _FAKE_SECRET}},
        )
    _assert_no_secret_leak(inline_exc.value, _FAKE_SECRET)


def test_overlay_merges_partial_streams_and_policies_without_mutating_base() -> None:
    base = _build_base_catalog(
        {
            "openssl": {
                "comparable": True,
                "track_label": "3.x",
                "monitors": {"security": {"vendor": "openssl", "product": "openssl"}},
            }
        }
    )
    merged, runtime = merge_catalog_with_overlay(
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
                    "monitors": {"security": {"product": "quictls"}},
                }
            },
        },
    )

    assert set(base.streams) == {"creek", "2027"}
    assert base.packages["openssl"].comparable is True

    assert runtime.listen_port == 9090
    assert list(merged.streams) == ["creek"]
    assert merged.streams["creek"].git_repo_url == "https://mirror.example.invalid/openruyi.git"
    assert merged.streams["creek"].targets["rva23"].label == "RVA23 Mirror"
    assert merged.streams["creek"].targets["rva23"].repository == "riscv64"

    merged_openssl = merged.packages["openssl"]
    assert merged_openssl.comparable is False
    assert merged_openssl.track_label == "3.x"
    assert dict(merged_openssl.monitors["security"]) == {
        "vendor": "openssl",
        "product": "quictls",
    }
    with pytest.raises(TypeError):
        merged_openssl.monitors["security"]["vendor"] = "tampered"  # type: ignore[index]


def test_empty_overlay_patch_preserves_all_non_default_fields() -> None:
    streams = parse_streams(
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
        Path("streams.toml"),
    )
    tracks = parse_versions(
        {
            "openssl": {"source": "github", "github": "openssl/openssl"},
            "openssl_watch": {"source": "github", "github": "openssl/openssl"},
        },
        Path("versions.toml"),
    )
    packages = parse_packages(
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
        Path("packages.toml"),
    )
    base = assemble_resolved_catalog(streams, packages, tracks)
    merged, settings_absent = merge_catalog_with_overlay(
        base,
        {"streams": {"creek": {}}, "packages": {"openssl": {}}},
    )
    _, settings_empty = merge_catalog_with_overlay(base, {"runtime": {}})

    assert settings_absent == settings_empty == RuntimeSettings()
    assert merged.streams["creek"] == base.streams["creek"]
    assert merged.packages["openssl"] == base.packages["openssl"]
    assert merged.catalog_digest == base.catalog_digest


@pytest.mark.parametrize(
    ("overlay_raw", "match"),
    [
        pytest.param({"bogus": {}}, "unknown configuration keys", id="unknown-top-section"),
        pytest.param({"runtime": {"listen_port": True}}, "integer port", id="bool-as-port"),
        pytest.param({"runtime": {"listen_port": 70000}}, "1..65535", id="port-out-of-range"),
        pytest.param(
            {"runtime": {"enabled_streams": []}},
            "at least one stream",
            id="empty-enabled-streams",
        ),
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
            {"runtime": {"db_path": "/tmp/bad\x00db"}},
            "null characters",
            id="null-byte-in-db-path",
        ),
        pytest.param(
            {"runtime": {"github_token_file": "/tmp/bad\x00token"}},
            "null characters",
            id="null-byte-in-secret-path",
        ),
        pytest.param(
            {"streams": {"creek": {"unknown_stream_key": "x"}}},
            "unknown configuration keys",
            id="unknown-stream-override-key",
        ),
        pytest.param(
            {"packages": {"openssl": {"unknown_policy_key": "x"}}},
            "unknown configuration keys",
            id="unknown-package-override-key",
        ),
    ],
)
def test_invalid_overlays_are_rejected(overlay_raw: dict[str, Any], match: str) -> None:
    base = _build_base_catalog({"openssl": {"comparable": True}})
    with pytest.raises(ConfigError, match=match):
        merge_catalog_with_overlay(base, overlay_raw)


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
    base = _build_base_catalog(base_policies)
    target_pkg = next(iter(base_policies))
    base_target = base.packages[target_pkg]

    next_comparable = (not base_target.comparable) if flip_comparable else base_target.comparable
    merged, _ = merge_catalog_with_overlay(
        base,
        {"packages": {target_pkg: {"comparable": next_comparable, "notes": new_notes}}},
    )

    for pkg_name, base_policy in base.packages.items():
        if pkg_name != target_pkg:
            assert merged.packages[pkg_name] == base_policy
            assert merged.packages[pkg_name].fingerprint == base_policy.fingerprint

    if flip_comparable:
        assert merged.packages[target_pkg].fingerprint != base_target.fingerprint
        assert merged.catalog_digest != base.catalog_digest
    else:
        assert merged.packages[target_pkg].fingerprint == base_target.fingerprint
        assert merged.catalog_digest == base.catalog_digest
