# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract tests for v0.6 catalog conversion, conflict auditing, and track identity."""

import json
from pathlib import Path

import pytest

from lookout.config import ConfigError, load_catalog_dir
from lookout.domains.upstream_version.models import TrackProbeEvidence
from scripts.convert_v06_catalog import convert_v06_catalog, main


def _seed_v06_and_target(
    tmp_path: Path,
    fixture_catalog_dir: Path,
) -> tuple[Path, Path]:
    v06_dir = tmp_path / "v06"
    (v06_dir / "versions").mkdir(parents=True)
    (v06_dir / "versions" / "nvchecker.toml").write_text(
        "__config__ = { max_concurrency = 16, http_timeout = 300 }\n"
        'avahi = { source = "github", github = "avahi/avahi", '
        'use_latest_release = true, prefix = "v" }\n'
        'openssl = { source = "jq", '
        'url = "https://release-monitoring.org/api/v2/versions/?project_id=2566", '
        'filter = ".stable_versions[0]", prefix = "v" }\n'
        'rapidjson = { source = "github", github = "tencent/rapidjson", '
        "use_latest_release = true }\n",
        encoding="utf-8",
    )
    (v06_dir / "packages.toml").write_text(
        "avahi = { comparable = false }\n"
        "rapidjson = { comparable = false }\n"
        "orphan_uncomparable = { comparable = false }\n"
        'openssl = { track_label = "3.x", '
        'monitors = { eol = { product = "openssl", cycle_parts = 2 } } }\n',
        encoding="utf-8",
    )

    target_dir = tmp_path / "target"
    target_dir.mkdir()
    (target_dir / "streams.toml").write_bytes((fixture_catalog_dir / "streams.toml").read_bytes())
    (target_dir / "versions.toml").write_text(
        'avahi = { source = "github", github = "avahi/avahi", '
        'use_latest_release = true, prefix = "v" }\n'
        'openssl = { source = "github", github = "openssl/openssl", '
        'use_max_tag = true, prefix = "openssl-" }\n'
        '"openssl@3.0" = { source = "github", github = "openssl/openssl", '
        'include_regex = "^3\\\\.0" }\n',
        encoding="utf-8",
    )
    (target_dir / "packages.toml").write_text(
        'avahi = { compare = false, watch = ["avahi"], notes = "Keep upstream release watch." }\n'
        "[openssl]\n"
        'track_label = "3.x"\n'
        'monitors = { eol = { product = "openssl", cycle_parts = 2 } }\n'
        '[openssl.branches."2027"]\n'
        'compare = "openssl@3.0"\n'
        'track_label = "3.0-lts"\n',
        encoding="utf-8",
    )
    return v06_dir, target_dir


def test_converter_reports_conflicts_and_refuses_silent_overwrite(
    tmp_path: Path,
    fixture_catalog_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    v06_dir, target_dir = _seed_v06_and_target(tmp_path, fixture_catalog_dir)
    before_versions = (target_dir / "versions.toml").read_bytes()

    code = main(["--v06-config-dir", str(v06_dir), "--target-dir", str(target_dir)])
    out = json.loads(capsys.readouterr().out)
    assert code == 1
    assert out["written"] is False
    assert [c["key"] for c in out["conflicts"]] == ["openssl"]
    assert "url" in out["conflicts"][0]["changed_fields"]
    assert "release-monitoring.org" not in str(out)
    assert out["target_only_tracks"] == ["openssl@3.0"]
    assert (target_dir / "versions.toml").read_bytes() == before_versions


def test_converter_preserves_extensions_and_only_watches_legacy_namesakes(
    tmp_path: Path,
    fixture_catalog_dir: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    v06_dir, target_dir = _seed_v06_and_target(tmp_path, fixture_catalog_dir)
    with (target_dir / "versions.toml").open("a", encoding="utf-8") as handle:
        handle.write('orphan_uncomparable = { source = "pypi", pypi = "added-later" }\n')

    ok_code = main(
        [
            "--v06-config-dir",
            str(v06_dir),
            "--target-dir",
            str(target_dir),
            "--on-conflict",
            "prefer-v06",
        ]
    )
    written_out = json.loads(capsys.readouterr().out)
    assert ok_code == 0 and written_out["written"] is True

    catalog = load_catalog_dir(target_dir)
    assert catalog.tracks["openssl"].source == "jq"
    assert "openssl@3.0" in catalog.tracks
    assert catalog.policy_for("openssl", "2027").comparison_track == "openssl@3.0"
    assert catalog.policy_for("avahi", "creek").notes == "Keep upstream release watch."
    assert catalog.policy_for("rapidjson", "creek").comparison_track is None
    assert catalog.policy_for("rapidjson", "creek").watch == ("rapidjson",)
    # A namesake present only at the destination never creates an upstream watch.
    assert catalog.policy_for("orphan_uncomparable", "creek").comparison_track is None
    assert catalog.policy_for("orphan_uncomparable", "creek").watch == ()

    packages = target_dir / "packages.toml"
    annotated = b"# Local rationale.\n" + packages.read_bytes()
    packages.write_bytes(annotated)
    recheck = convert_v06_catalog(v06_dir, target_dir)
    assert recheck.conflicts == () and not recheck.written
    assert packages.read_bytes() == annotated


@pytest.mark.parametrize("bad", ["compare = 3", 'compare = "openssl@3.0"', "watch = [9]"])
def test_converter_validates_original_bindings_before_translating(
    tmp_path: Path, fixture_catalog_dir: Path, bad: str
) -> None:
    source, target = _seed_v06_and_target(tmp_path, fixture_catalog_dir)
    with (source / "versions" / "nvchecker.toml").open("a", encoding="utf-8") as handle:
        handle.write('9 = { source = "pypi", pypi = "nine" }\n')
    (source / "packages.toml").write_text(
        f"avahi = {{ comparable = false, {bad} }}\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError, match="packages.toml"):
        convert_v06_catalog(source, target, on_conflict="prefer-target")


def test_converter_never_rewrites_the_input_catalog(
    tmp_path: Path, fixture_catalog_dir: Path
) -> None:
    source, target = _seed_v06_and_target(tmp_path, fixture_catalog_dir)
    with pytest.raises(ConfigError, match="distinct"):
        convert_v06_catalog(source, source)
    packages = target / "packages.toml"
    packages.unlink()
    packages.symlink_to(source / "packages.toml")
    with pytest.raises(ConfigError, match="symbolic link"):
        convert_v06_catalog(source, target)


def test_converter_prefer_target_and_rejects_unpermitted_tracks(
    tmp_path: Path,
    fixture_catalog_dir: Path,
) -> None:
    v06_dir, target_dir = _seed_v06_and_target(tmp_path, fixture_catalog_dir)
    report = convert_v06_catalog(v06_dir, target_dir, on_conflict="prefer-target")
    assert report.written is True
    assert load_catalog_dir(target_dir).tracks["openssl"].source == "github"

    (v06_dir / "versions" / "nvchecker.toml").write_text(
        'evil = { source = "cmd", cmd = "id" }\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="unpermitted"):
        convert_v06_catalog(v06_dir, target_dir, on_conflict="prefer-v06")


def test_converter_preserves_evidence_identity_only_for_matching_track(
    tmp_path: Path,
    fixture_catalog_dir: Path,
) -> None:
    v06_dir, target_dir = _seed_v06_and_target(tmp_path, fixture_catalog_dir)
    # tracker.config.track_fingerprint of the v0.6 jq fixture, before conversion.
    legacy_fp = "2f608b6947cf1e401d0c6d794a9739d3caecbd5914b9599a7c2e76852ceae90f"
    evidence = TrackProbeEvidence("openssl", "jq", legacy_fp[:32], "3.4.0")
    assert not evidence.matches(load_catalog_dir(target_dir).tracks["openssl"])

    convert_v06_catalog(v06_dir, target_dir, on_conflict="prefer-v06")
    tracks = load_catalog_dir(target_dir).tracks
    assert evidence.matches(tracks["openssl"])
    assert not evidence.matches(tracks["openssl@3.0"])
