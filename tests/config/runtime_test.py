# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Tests for host RuntimeSettings parsing, secret permissions, and SecretToken redaction."""

import os
import traceback
from dataclasses import is_dataclass
from pathlib import Path
from typing import Any

import pytest

from lookout.config import CatalogManager, ConfigError, RuntimeSettings, SecretToken
from lookout.config.runtime import DEFAULT_RUNTIME, parse_runtime_section

_FAKE_SECRET = "ghp_CANARY_SECRET_DO_NOT_LEAK_987654"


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

    with pytest.raises(AttributeError):
        del token._value  # type: ignore[misc]

    with pytest.raises(ConfigError):
        SecretToken("   \n")


def test_runtime_defaults_have_single_source_of_truth() -> None:
    assert parse_runtime_section({}, "<overlay>") is DEFAULT_RUNTIME
    assert parse_runtime_section({"runtime": {}}, "<overlay>") == RuntimeSettings()
    parsed = parse_runtime_section(
        {
            "runtime": {
                "enabled_streams": ["creek", "2027", "creek"],
                "rule_repo_url": "https://forge.example.org/openruyi/lookout.git/",
            }
        },
        "<overlay>",
    )
    assert parsed.enabled_streams == ("creek", "2027")
    assert parsed.rule_repo_url == "https://forge.example.org/openruyi/lookout"
    disabled = parse_runtime_section({"runtime": {"rule_repo_url": False}}, "<overlay>")
    assert disabled.rule_repo_url is None


def test_secret_file_permissions_and_exception_chains_never_leak_secrets(
    tmp_path: Path,
) -> None:
    good_secret = tmp_path / "gh.token"
    good_secret.write_text(f"{_FAKE_SECRET}\n", encoding="utf-8")
    os.chmod(good_secret, 0o600)

    settings_ok = parse_runtime_section(
        {"runtime": {"github_token_file": str(good_secret)}},
        "<overlay>",
    )
    assert settings_ok.github_token is not None
    assert settings_ok.github_token.reveal() == _FAKE_SECRET
    assert _FAKE_SECRET not in repr(settings_ok)

    if os.name == "posix":
        os.chmod(good_secret, 0o400)
        settings_ro = parse_runtime_section(
            {"runtime": {"github_token_file": str(good_secret)}},
            "<overlay>",
        )
        assert settings_ro.github_token == settings_ok.github_token

        os.chmod(good_secret, 0o700)
        with pytest.raises(ConfigError, match="0o700") as exec_exc:
            parse_runtime_section(
                {"runtime": {"github_token_file": str(good_secret)}},
                "<overlay>",
            )
        _assert_no_secret_leak(exec_exc.value, _FAKE_SECRET)

        os.chmod(good_secret, 0o644)
        overlay_file = tmp_path / "lookout.toml"
        overlay_file.write_text(
            f'[runtime]\ngithub_token_file = "{good_secret}"\n',
            encoding="utf-8",
        )
        # Passing a nonexistent base catalog dir proves CatalogManager rejects invalid
        # runtime settings before touching base catalog files.
        with pytest.raises(ConfigError, match="0o644") as perm_exc:
            CatalogManager(tmp_path / "unopened_base_dir", overlay_file)
        _assert_no_secret_leak(perm_exc.value, _FAKE_SECRET)

    corrupt_secret = tmp_path / "corrupt.token"
    corrupt_secret.write_bytes(_FAKE_SECRET.encode("utf-8") + b"\xff")
    os.chmod(corrupt_secret, 0o600)
    with pytest.raises(ConfigError, match="not valid UTF-8") as utf8_exc:
        parse_runtime_section(
            {"runtime": {"github_token_file": str(corrupt_secret)}},
            "<overlay>",
        )
    assert utf8_exc.value.__cause__ is None
    assert utf8_exc.value.__context__ is None
    _assert_no_secret_leak(utf8_exc.value, _FAKE_SECRET)

    with pytest.raises(ConfigError, match="github_token_file") as inline_exc:
        parse_runtime_section(
            {"runtime": {"github_token": _FAKE_SECRET}},
            "<overlay>",
        )
    _assert_no_secret_leak(inline_exc.value, _FAKE_SECRET)


@pytest.mark.parametrize(
    ("runtime_raw", "match"),
    [
        pytest.param({"listen_port": True}, "integer port", id="bool-as-port"),
        pytest.param({"listen_port": 0}, "1..65535", id="zero-port"),
        pytest.param({"listen_port": 70000}, "1..65535", id="port-out-of-range"),
        pytest.param({"enabled_streams": []}, "at least one stream", id="empty-enabled-streams"),
        pytest.param({"db_path": "/tmp/bad\x00db"}, "null characters", id="null-byte-in-db-path"),
        pytest.param(
            {"github_token_file": "/tmp/bad\x00token"},
            "null characters",
            id="null-byte-in-secret-path",
        ),
        pytest.param({"rule_repo_url": "https://forge.test"}, "repository path", id="bare-host"),
        pytest.param({"rule_repo_url": "https://@forge.test/a/b"}, "credentials", id="no-user"),
        pytest.param({"rule_repo_url": "https://forge.test/a\nb/c"}, "base URL", id="newline"),
        pytest.param({"rule_repo_url": "https://forge.test/a/b?"}, "base URL", id="empty-query"),
        pytest.param(
            {"rule_repo_url": True},
            "URL string or false",
            id="bool-true-rule-repo-url",
        ),
        pytest.param(
            {"rule_repo_url": "https://user:secret@example.org/repo"},
            "credentials",
            id="credentials-in-rule-repo-url",
        ),
        pytest.param(
            {"rule_repo_url": "https://["},
            "invalid URL",
            id="malformed-ipv6-rule-repo-url",
        ),
        pytest.param(
            {"unknown_runtime_opt": "x"},
            "unknown configuration keys",
            id="unknown-runtime-key",
        ),
    ],
)
def test_invalid_runtime_settings_are_rejected(
    runtime_raw: dict[str, Any],
    match: str,
) -> None:
    with pytest.raises(ConfigError, match=match):
        parse_runtime_section({"runtime": runtime_raw}, "<overlay>")
