# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract and invariant tests for base catalog loading."""

import os
import re
import tomllib
from dataclasses import FrozenInstanceError, replace
from itertools import permutations, product
from pathlib import Path
from types import MappingProxyType

import pytest

from lookout.config import ConfigError, ResolvedCatalog, VersionTrack, load_catalog_dir
from lookout.config.streams import parse_streams
from lookout.config.versions import parse_versions

_MINIMAL_STREAMS = """
[creek]
display_name = "openRuyi Creek"
git_repo_url = "https://example.invalid/openruyi.git"
git_branch = "main"
obs_api_url = "https://build.example.invalid/public"
obs_project = "openruyi"

[creek.targets.rva23]
label = "RVA23"
repository = "riscv64"
architecture = "riscv64"
"""


def _write_catalog(
    root: Path,
    *,
    streams: str = _MINIMAL_STREAMS,
    versions: str = 'openssl = { source = "github", github = "openssl/openssl", prefix = "v" }\n',
    packages: str = 'openssl = { notes = "initial note" }\n',
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "streams.toml").write_text(streams, encoding="utf-8")
    (root / "versions.toml").write_text(versions, encoding="utf-8")
    (root / "packages.toml").write_text(packages, encoding="utf-8")
    return root


def test_shipped_openruyi_catalog_loads_and_cross_validates(
    shipped_catalog: ResolvedCatalog,
) -> None:
    from lookout.domains.upstream_version.collector._nvchecker import is_permitted_track

    assert {"creek", "2027"} <= set(shipped_catalog.streams.keys())
    assert all(stream.targets for stream in shipped_catalog.streams.values())
    profile = shipped_catalog.streams["creek"].spec_macros
    assert profile["__python"] == "/usr/bin/python3" and profile["dist"] == ".or"
    assert "__config__" not in shipped_catalog.tracks
    assert len(shipped_catalog.tracks) >= 5715
    # The packaged release series itself is beta-only. Probe it once, not
    # alongside an empty stable channel that would mask the actual update.
    otel = "python-opentelemetry-semantic-conventions"
    policy = shipped_catalog.policy_for(otel, "creek")
    assert policy.comparison_track == otel + "@prerelease" and not policy.watch
    assert shipped_catalog.tracks[policy.comparison_track].options["use_pre_release"] is True
    assert len(shipped_catalog.packages) >= 184
    assert all(is_permitted_track(t) for t in shipped_catalog.tracks.values())
    assert shipped_catalog.track_options["max_concurrency"] == 16
    for non_comparable in ("avahi", "go-github-minio-kms-go-kms", "rapidjson"):
        policy = shipped_catalog.policy_for(non_comparable, "creek")
        assert policy.comparison_track is None
        assert policy.watch == (non_comparable,)
    assert shipped_catalog.policy_for("openssl", "creek").comparison_track == "openssl"
    lts = shipped_catalog.policy_for("openssl", "2027")
    assert (lts.comparison_track, lts.track_label) == ("openssl@3.0", "3.0-lts")
    assert shipped_catalog.tracks["python-msgspec"].source == "anitya_stable"
    assert shipped_catalog.policy_for("python-msgspec", "creek").comparison_track == (
        "python-msgspec"
    )
    assert len(shipped_catalog.catalog_digest) == 64


def test_creek_release_watches_do_not_change_other_streams_or_spec_inputs(
    shipped_catalog: ResolvedCatalog,
) -> None:
    catalog = shipped_catalog
    for name in ("pam", "llvm23", "python-torch-ruyiai"):
        assert catalog.tracking_mode(name, "creek") == "watching"
        assert catalog.tracking_mode(name, "2027") == "untracked"
    assert catalog.policy_for("pam", "creek").monitors["rpm_spec"]["local_sources"] == (
        "macros.pam",
    )
    assert catalog.tracks["python-torch-ruyiai@commits"].options["branch"] == "riscv"


def test_creek_rules_separate_implementation_watches_and_release_series(
    shipped_catalog: ResolvedCatalog,
) -> None:
    cat = shipped_catalog
    for name, track in (("gcc", "gcc16"), ("llvm-defaults", "llvm23@release")):
        assert cat.tracking_mode(name, "creek") == "watching"
        assert cat.policy_for(name, "creek").watch == (track,)
        assert cat.tracking_mode(name, "2027") == "untracked"
    for package, expected in (("openssl", "4.1.0"), ("openssl-3", "3.6.5")):
        policy = cat.policy_for(package, "creek")
        assert policy.track_label == expected.split(".", 1)[0] + ".x"
        assert policy.comparison_track
        pattern = str(cat.tracks[policy.comparison_track].options["include_regex"])
        for version in ("4.1.0", "3.6.5", "4.1.0-beta1", "3.6.5-rc1"):
            assert bool(re.fullmatch(pattern, "openssl-" + version)) == (version == expected)
    assert cat.tracking_mode("openssl-3", "2027") == "untracked"
    for major in (17, 21, 25):
        name = f"openjdk-{major}"
        assert cat.tracking_mode(name, "creek") == "watching"
        (watch,) = cat.active_watches(cat.policy_for(name, "creek"))
        pattern = str(watch.options["include_regex"])
        assert re.fullmatch(pattern, f"jdk-{major}.0.8.1-ga")
        assert not re.fullmatch(pattern, f"jdk-{major}.0.9+1")
        assert not re.fullmatch(pattern, f"jdk-{major + 1}.0.1-ga")


def test_track_owns_the_options_it_fingerprints() -> None:
    options = {"cratesio": "syn", "series": "2"}
    track = VersionTrack("syn", "crates_index", MappingProxyType(options))
    options["cratesio"] = "other"
    assert track.options["cratesio"] == "syn"
    assert replace(track).fingerprint == track.fingerprint
    assert track == VersionTrack("syn", "crates_index", {"cratesio": "syn"}, series="2")
    assert not track.accepts_version("3.0.0")
    with pytest.raises(ConfigError):
        VersionTrack("a", "pypi", {"pypi": "a"}, series="1")


def test_crate_series_does_not_borrow_a_custom_selectors_verdict() -> None:
    tracks, _ = parse_versions({
        "short": {"source": "crates_index", "cratesio": "syn", "series": "2"},
        "long": {
            "source": "crates_index", "cratesio": "syn",
            "include_regex": r"^2\.[0-9]+\.[0-9]+(?:\+[^ ]+)?$",
            "from_pattern": "[+].*$", "to_pattern": "",
        },
    }, "versions")
    assert tracks["short"].series == "2" and tracks["long"].series is None
    assert tracks["short"].fingerprint != tracks["long"].fingerprint


@pytest.mark.parametrize("change", [
    {"source": "git"}, {"cratesio": "../x"}, {"include_regex": ".*"},
    {"series": 1}, {"series": "0"}, {"series": "0.0"}, {"series": "01"},
    {"series": "1.2"}, {"series": "0.7.*"}, {"series": "0.7.0-rc.1"}, {"cratesio": "a" * 65},
])
def test_ambiguous_crate_series_is_a_config_error(change: dict[str, object]) -> None:
    rule = {"source": "crates_index", "cratesio": "widget", "series": "0.7"}
    with pytest.raises(ConfigError, match="tracks.widget"):
        parse_versions({"widget": {**rule, **change}}, "versions")


def test_parser_models_targets_bindings_and_golden_track_fingerprint(tmp_path: Path) -> None:
    streams = """
[creek]
display_name = "openRuyi Creek"
git_repo_url = "https://example.invalid/openruyi.git"
git_branch = "main"
obs_api_url = "https://build.example.invalid/public"
obs_project = "openruyi"

[creek.targets.rva23]
label = "RISC-V RVA23"
repository = "riscv64"
architecture = "riscv64"

[creek.targets.rva20]
label = "RISC-V RVA20"
repository = "rva20"
architecture = "riscv64"

[creek.targets.x86_64]
label = "x86_64"
repository = "x86_64"
architecture = "x86_64"

["2027"]
display_name = "openRuyi 2027 LTS"
git_repo_url = "https://example.invalid/openruyi.git"
git_branch = "2027-lts"
obs_api_url = "https://build.example.invalid/public"
obs_project = "openruyi:2027"

["2027".targets.x86_64]
label = "x86_64"
repository = "x86_64"
architecture = "x86_64"
"""
    versions = (
        "__config__ = { max_concurrency = 16 }\n"
        'glibc = { source = "anitya_stable", anitya_id = 5401 }\n'
        '"glibc@commits" = { source = "gitea", gitea = "glibc/glibc-mirror", branch = "master" }\n'
        'openssl = { source = "github", github = "openssl/openssl", '
        'use_max_tag = true, prefix = "openssl-" }\n'
    )
    packages = (
        'avahi = { compare = false, watch = ["openssl"] }\n'
        "openruyi-release = { compare = false, monitors = { eol = false } }\n"
        'glibc = { compare = "glibc@commits", watch = ["glibc"] }\n'
        'openssl = { notes = "implicit same-name comparison track" }\n'
    )
    catalog = load_catalog_dir(
        _write_catalog(tmp_path / "fixture", streams=streams, versions=versions, packages=packages)
    )

    creek = catalog.streams["creek"]
    assert tuple(creek.targets.keys()) == ("rva23", "rva20", "x86_64")
    assert creek.targets["rva23"].target_id == "rva23"
    assert creek.targets["rva23"].repository == "riscv64"
    assert creek.targets["rva20"].repository == "rva20"
    assert creek.targets["rva23"].architecture == creek.targets["rva20"].architecture == "riscv64"
    assert len(creek.fingerprint) == 32
    assert catalog.streams["2027"].git_branch == "2027-lts"

    assert "__config__" not in catalog.tracks
    assert dict(catalog.track_options) == {"max_concurrency": 16}
    assert catalog.tracks["openssl"].source == "github"
    assert catalog.tracks["openssl"].options["prefix"] == "openssl-"
    assert catalog.tracks["openssl"].fingerprint == "9d337ecdbaf8da6423853c441262d9bd"

    assert catalog.policy_for("avahi").comparison_track is None
    assert catalog.policy_for("avahi").watch == ("openssl",)
    assert catalog.policy_for("openruyi-release").comparison_track is None
    assert catalog.policy_for("openruyi-release").watch == ()
    assert catalog.policy_for("openruyi-release").disabled_monitors == frozenset({"eol"})
    assert "eol" not in catalog.policy_for("openruyi-release").monitors
    assert catalog.policy_for("glibc").comparison_track == "glibc@commits"
    assert catalog.policy_for("glibc").watch == ("glibc",)
    assert catalog.policy_for("openssl").comparison_track == "openssl"
    assert catalog.policy_for("openssl").watch == ()


def test_resolved_catalog_enforces_deep_immutability(tmp_path: Path) -> None:
    catalog = load_catalog_dir(
        _write_catalog(
            tmp_path / "immutable",
            versions=(
                "__config__ = { max_concurrency = 8 }\n"
                'openssl = { source = "github", github = "openssl/openssl", prefix = "v" }\n'
            ),
            packages=(
                'openssl = { monitors = { security = { vendor = "openssl", '
                'product = "openssl" }, upstream_requirements = { go = { include = [ '
                '{ module = "example.com/a", from_module = "example.com/b", path = "sub" } '
                '] } } } }\n'
            ),
        )
    )
    openssl_rules = catalog.packages["openssl"]
    openssl_policy = catalog.policy_for("openssl")
    openssl_track = catalog.tracks["openssl"]

    with pytest.raises(FrozenInstanceError):
        catalog.catalog_digest = "tampered"  # type: ignore[misc]

    with pytest.raises(TypeError):
        catalog.streams["creek"].targets["injected"] = catalog.streams["creek"].targets["rva23"]  # type: ignore[index]

    with pytest.raises(TypeError):
        catalog.packages["injected"] = openssl_rules  # type: ignore[index]

    with pytest.raises(TypeError):
        openssl_rules.branches["injected"] = openssl_policy  # type: ignore[index]

    with pytest.raises(TypeError):
        openssl_track.options["prefix"] = "tampered-"  # type: ignore[index]
    assert openssl_track.options["prefix"] == "v"

    with pytest.raises(TypeError):
        catalog.track_options["max_concurrency"] = 32  # type: ignore[index]

    with pytest.raises(TypeError):
        openssl_policy.monitors["security"]["vendor"] = "tampered"  # type: ignore[index]
    assert openssl_policy.monitors["security"]["vendor"] == "openssl"

    nested_go = openssl_policy.monitors["upstream_requirements"]["go"]
    assert isinstance(nested_go, dict) is False
    include_items = nested_go["include"]  # type: ignore[index]
    assert isinstance(include_items, tuple)
    with pytest.raises(TypeError):
        include_items[0]["path"] = "tampered"  # type: ignore[index]


@pytest.mark.parametrize(
    "entry",
    [
        "securtiy = false", "registry = false", "upstream_version = false", "rpm_spec = false",
        "requires = { enabled = true }", "eol = { product = 'go', cycle_parts = true }",
        "upstream_requirements = { current = false }",
        "upstream_requirements = { current = 1 }",
        "upstream_requirements = { curent = true }",
        "upstream_requirements = { go.include = [{ module = 'a', path = 'b' }] }",
        "security = { ecosystem = 'Go', name = 'example.com/a', tag_prefix = 'v' }",
    ],
)
def test_unsupported_monitor_declarations_fail_at_load(tmp_path: Path, entry: str) -> None:
    packages = f"[openssl.branches.creek.monitors]\n{entry}\n"
    with pytest.raises(ConfigError, match=r"packages\.openssl\.branches\.creek\.monitors\."):
        load_catalog_dir(_write_catalog(tmp_path / "invalid", packages=packages))


def test_fingerprints_ignore_comments_key_order_and_notes(tmp_path: Path) -> None:
    cat_a = load_catalog_dir(
        _write_catalog(
            tmp_path / "a",
            versions='openssl = { source = "github", github = "openssl/openssl", prefix = "v" }\n',
            packages='openssl = { track_label = "3.x", notes = "first note" }\n',
        )
    )
    cat_b = load_catalog_dir(
        _write_catalog(
            tmp_path / "b",
            versions=(
                "# Extra comment that must not alter track hashes\n"
                'openssl = { prefix = "v", github = "openssl/openssl", source = "github" }\n'
            ),
            packages=(
                "# Reordered keys and updated human commentary\n"
                'openssl = { notes = "updated maintainer note", track_label = "3.x" }\n'
            ),
        )
    )

    assert cat_a.tracks["openssl"].fingerprint == cat_b.tracks["openssl"].fingerprint
    assert cat_a.packages["openssl"].fingerprint == cat_b.packages["openssl"].fingerprint
    assert cat_a.catalog_digest == cat_b.catalog_digest

    cat_changed_policy = load_catalog_dir(
        _write_catalog(
            tmp_path / "c",
            packages='openssl = { compare = false, track_label = "3.x" }\n',
        )
    )
    assert (
        cat_changed_policy.packages["openssl"].fingerprint != cat_a.packages["openssl"].fingerprint
    )
    assert cat_changed_policy.catalog_digest != cat_a.catalog_digest

    cat_changed_track = load_catalog_dir(
        _write_catalog(
            tmp_path / "d",
            versions=(
                'openssl = { source = "github", github = "openssl/openssl", prefix = "openssl-" }\n'
            ),
            packages='openssl = { track_label = "3.x" }\n',
        )
    )
    assert cat_changed_track.tracks["openssl"].fingerprint != cat_a.tracks["openssl"].fingerprint
    assert cat_changed_track.catalog_digest != cat_a.catalog_digest


def test_target_columns_but_not_field_order_affect_stream_identity(tmp_path: Path) -> None:
    streams = (
        _MINIMAL_STREAMS
        + """
[creek.targets.rva20]
label = "RVA20"
repository = "rva20"
architecture = "riscv64"

[creek.targets.x86_64]
label = "X86"
repository = "standard"
architecture = "x86_64"
"""
    )
    loaded = load_catalog_dir(_write_catalog(tmp_path, streams=streams)).streams["creek"]
    assert tuple(loaded.targets) == ("rva23", "rva20", "x86_64")

    # Exhaust all 6 column orders and 6³ field permutations without repeating file I/O.
    creek = tomllib.loads(streams)["creek"]
    targets = creek.pop("targets")
    signatures: dict[tuple[str, ...], str] = {}
    for order in permutations(targets):
        variants = (permutations(targets[name].items()) for name in order)
        for fields in product(*variants):
            columns = dict(zip(order, map(dict, fields), strict=True))
            raw = {"creek": {**creek, "targets": columns}}
            stream = parse_streams(raw, "streams.toml")["creek"]
            assert tuple(stream.targets) == order
            reference = signatures.setdefault(order, stream.fingerprint)
            assert stream.fingerprint == reference

    assert signatures[tuple(loaded.targets)] == loaded.fingerprint
    assert len(set(signatures.values())) == 6


def test_dataclass_replace_recomputes_self_derived_fingerprints(
    shipped_catalog: ResolvedCatalog,
) -> None:
    stream = shipped_catalog.streams["creek"]
    assert replace(stream, git_branch="next").fingerprint != stream.fingerprint
    assert replace(stream, stream_id="creek_alias").fingerprint == stream.fingerprint

    track = shipped_catalog.tracks["openssl"]
    assert replace(track, source="gitlab").fingerprint != track.fingerprint
    assert replace(track, track_id="openssl_alias").fingerprint == track.fingerprint

    policy = shipped_catalog.policy_for("openssl", "creek")
    updated_policy = replace(policy, comparison_track=None)
    assert updated_policy.fingerprint != policy.fingerprint
    assert replace(policy, notes="commentary only").fingerprint == policy.fingerprint

    rules = shipped_catalog.packages["openssl"]
    assert replace(rules, shared=updated_policy).fingerprint != rules.fingerprint


def test_toml_errors_and_missing_files_chain_underlying_causes(tmp_path: Path) -> None:
    corrupt_dir = _write_catalog(tmp_path / "corrupt", packages="[[unclosed_header\n")
    with pytest.raises(ConfigError) as syntax_exc:
        load_catalog_dir(corrupt_dir)
    assert str(corrupt_dir / "packages.toml") in str(syntax_exc.value)
    assert isinstance(syntax_exc.value.__cause__, tomllib.TOMLDecodeError)

    duplicate_dir = _write_catalog(
        tmp_path / "dup_key",
        versions='openssl = { source = "github" }\nopenssl = { source = "pypi" }\n',
    )
    with pytest.raises(ConfigError) as dup_exc:
        load_catalog_dir(duplicate_dir)
    assert str(duplicate_dir / "versions.toml") in str(dup_exc.value)
    assert isinstance(dup_exc.value.__cause__, tomllib.TOMLDecodeError)

    missing_file_dir = _write_catalog(tmp_path / "missing")
    (missing_file_dir / "versions.toml").unlink()
    with pytest.raises(ConfigError) as io_exc:
        load_catalog_dir(missing_file_dir)
    assert str(missing_file_dir / "versions.toml") in str(io_exc.value)
    assert isinstance(io_exc.value.__cause__, FileNotFoundError)

    file_as_dir = tmp_path / "not_a_dir.toml"
    file_as_dir.write_text("", encoding="utf-8")
    with pytest.raises(ConfigError) as not_dir_exc:
        load_catalog_dir(file_as_dir)
    assert isinstance(not_dir_exc.value.__cause__, NotADirectoryError)


def test_non_utf8_bytes_and_non_regular_files_raise_config_error(tmp_path: Path) -> None:
    non_utf8_dir = _write_catalog(tmp_path / "non_utf8")
    bad_packages = non_utf8_dir / "packages.toml"
    bad_packages.write_bytes(b"\xff")
    with pytest.raises(ConfigError) as utf8_exc:
        load_catalog_dir(non_utf8_dir)
    assert str(bad_packages) in str(utf8_exc.value)
    assert isinstance(utf8_exc.value.__cause__, UnicodeDecodeError)

    if hasattr(os, "mkfifo"):
        fifo_dir = _write_catalog(tmp_path / "fifo")
        fifo_versions = fifo_dir / "versions.toml"
        fifo_versions.unlink()
        os.mkfifo(fifo_versions)
        with pytest.raises(ConfigError) as fifo_exc:
            load_catalog_dir(fifo_dir)
        assert str(fifo_versions) in str(fifo_exc.value)


@pytest.mark.parametrize(
    ("filename", "content", "match"),
    [
        pytest.param(
            "packages.toml",
            "openssl = { comparable = false }\n",
            "comparable",
            id="unknown-policy-key",
        ),
        pytest.param(
            "packages.toml",
            "openssl = { compare = true }\n",
            "expected a track ID string or false",
            id="compare-true-forbidden",
        ),
        pytest.param(
            "versions.toml",
            'openssl = { source = "github", weight = 1.5 }\n',
            "weight",
            id="non-scalar-track-option",
        ),
        pytest.param(
            "packages.toml",
            '"bad\\u007fkey" = { compare = false }\n',
            "invalid package name",
            id="control-char-package-name",
        ),
        pytest.param(
            "packages.toml",
            '"glibc@commits" = { compare = false }\n',
            "invalid package name",
            id="at-sign-in-package-name",
        ),
        pytest.param(
            "versions.toml",
            '"@commits" = { source = "github", github = "a/b" }\n',
            "invalid track ID",
            id="empty-track-base-before-at",
        ),
        pytest.param(
            "versions.toml",
            '"glibc@@commits" = { source = "github", github = "a/b" }\n',
            "invalid track ID",
            id="double-at-in-track-id",
        ),
        pytest.param(
            "versions.toml",
            'openssl = { github = "openssl/openssl" }\n',
            "missing required key",
            id="missing-track-source",
        ),
        pytest.param(
            "packages.toml",
            'openssl = { monitors = { security = { "vendor name" = "openssl" } } }\n',
            "unknown configuration keys: vendor name",
            id="invalid-monitor-param-key",
        ),
        pytest.param(
            "versions.toml",
            'openssl = { source = "github", "BAD_OPT" = "openssl/openssl" }\n',
            "invalid identifier",
            id="invalid-track-option-key",
        ),
        pytest.param(
            "packages.toml",
            'openssl = { compare = "nonexistent@track" }\n',
            "nonexistent@track",
            id="dangling-compare-track",
        ),
        pytest.param(
            "packages.toml",
            'openssl = { watch = ["missing_watch"] }\n',
            "missing_watch",
            id="dangling-watch-track",
        ),
        pytest.param(
            "packages.toml",
            'openssl = { watch = ["glibc@@bad"] }\n',
            "invalid track ID",
            id="malformed-watch-track-id",
        ),
        pytest.param(
            "streams.toml",
            _MINIMAL_STREAMS.replace(
                'obs_project = "openruyi"',
                'obs_project = "openruyi"\nspec_macro_packages = ["bad@macro"]',
            ),
            "invalid package name",
            id="at-sign-in-spec-macro-package",
        ),
        pytest.param(
            "streams.toml",
            (
                _MINIMAL_STREAMS
                + '\n[creek.targets.rva20]\nlabel = "RVA20 Copy Typo"\n'
                + 'repository = "riscv64"\narchitecture = "riscv64"\n'
            ),
            "duplicate OBS coordinate",
            id="duplicate-obs-coordinate",
        ),
        pytest.param(
            "packages.toml",
            "openssl = { monitors = { security = {} } }\n",
            "non-empty TOML table or false",
            id="empty-monitor-table",
        ),
        pytest.param(
            "packages.toml",
            "openssl = { monitors = { security = true } }\n",
            "non-empty TOML table or false",
            id="monitor-true-forbidden",
        ),
        pytest.param(
            "streams.toml",
            _MINIMAL_STREAMS.replace('git_branch = "main"', 'git_branch = "--upload-pack=evil"'),
            "must not start with '-'",
            id="git-branch-leading-dash",
        ),
        pytest.param(
            "streams.toml",
            _MINIMAL_STREAMS.replace(
                "https://build.example.invalid/public",
                "https://user:secret@build.example.invalid/public",
            ),
            "must not embed credentials",
            id="obs-url-with-credentials",
        ),
        pytest.param(
            "streams.toml",
            _MINIMAL_STREAMS.replace("https://build.example.invalid/public", "https://["),
            "invalid URL",
            id="obs-malformed-ipv6-url",
        ),
        pytest.param(
            "streams.toml",
            _MINIMAL_STREAMS.replace(
                "https://build.example.invalid/public",
                "https://example.org:bad",
            ),
            "invalid URL",
            id="obs-malformed-port-url",
        ),
        pytest.param(
            "streams.toml",
            _MINIMAL_STREAMS.replace(
                '[creek.targets.rva23]\nlabel = "RVA23"\n'
                'repository = "riscv64"\narchitecture = "riscv64"',
                "[creek.targets]",
            ),
            "at least one target",
            id="empty-stream-targets",
        ),
        pytest.param(
            "packages.toml",
            '[openssl]\ntrack_label = "3.x"\n\n[openssl.branches."2077"]\ncompare = false\n',
            "unknown branch stream '2077'",
            id="unknown-branch-stream",
        ),
        pytest.param(
            "packages.toml",
            "[openssl.branches.creek.branches.creek]\ncompare = false\n",
            "unknown configuration keys: branches",
            id="nested-branches-forbidden",
        ),
        pytest.param(
            "packages.toml",
            '[openssl]\nbranches = "not-a-table"\n',
            "expected a TOML table",
            id="non-table-branches",
        ),
        pytest.param(
            "packages.toml",
            '[openssl.branches.creek]\ncompare = "missing_track"\n',
            "unknown track 'missing_track'",
            id="branch-dangling-compare-track",
        ),
        pytest.param(
            "streams.toml",
            _MINIMAL_STREAMS.replace(
                'display_name = "openRuyi Creek"\n',
                'display_name = "openRuyi Creek"\nversion_policy = "latest"\n',
            ),
            "unknown configuration keys: version_policy",
            id="obsolete-stream-version-policy",
        ),
    ],
)
def test_invalid_catalog_entries_are_rejected(
    tmp_path: Path,
    filename: str,
    content: str,
    match: str,
) -> None:
    catalog_dir = _write_catalog(tmp_path / "invalid")
    (catalog_dir / filename).write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError, match=match):
        load_catalog_dir(catalog_dir)


def test_branch_exceptions_and_centralized_policy_resolution_cover_four_states(
    tmp_path: Path,
) -> None:
    streams = (
        _MINIMAL_STREAMS
        + '\n["2027"]\ndisplay_name = "2027 LTS"\n'
        + 'git_repo_url = "https://example.invalid/openruyi.git"\ngit_branch = "2027-lts"\n'
        + 'obs_api_url = "https://build.example.invalid/public"\nobs_project = "openruyi:2027"\n\n'
        + '["2027".targets.x86_64]\nlabel = "x86_64"\n'
        + 'repository = "x86_64"\narchitecture = "x86_64"\n'
    )
    versions = (
        'avahi = { source = "github", github = "avahi/avahi", prefix = "v" }\n'
        'openssl = { source = "github", github = "openssl/openssl", prefix = "openssl-" }\n'
        '"openssl@3.0" = { source = "github", github = "openssl/openssl", '
        'include_regex = "^openssl-3\\\\.0\\\\." }\n'
    )
    packages = (
        "[avahi]\n"
        "compare = false\n"
        'watch = ["avahi"]\n\n'
        "[openssl]\n"
        'track_label = "3.x"\n'
        'monitors = { security = { vendor = "openssl", product = "openssl" }, '
        'eol = { product = "openssl", cycle_parts = 2 } }\n\n'
        '[openssl.branches."2027"]\n'
        'compare = "openssl@3.0"\n'
        'track_label = "3.0-lts"\n'
        "monitors = { eol = false }\n"
    )
    cat = load_catalog_dir(
        _write_catalog(
            tmp_path / "two_branches", streams=streams, versions=versions, packages=packages
        )
    )

    creek_openssl = cat.policy_for("openssl", "creek")
    lts_openssl = cat.policy_for("openssl", "2027")
    creek_avahi = cat.policy_for("avahi", "creek")
    implicit_pkg = cat.policy_for("msgspec", "creek")

    # Shared policy applies to creek directly (same instance, zero rebuild, no branches field).
    assert creek_openssl is cat.policy_for("openssl", "creek")
    assert creek_openssl is cat.packages["openssl"].shared
    assert not hasattr(creek_openssl, "branches")
    assert creek_openssl.comparison_track == "openssl"
    assert creek_openssl.track_label == "3.x"
    assert dict(creek_openssl.monitors["security"]) == {"vendor": "openssl", "product": "openssl"}
    assert dict(creek_openssl.monitors["eol"]) == {"product": "openssl", "cycle_parts": 2}
    assert creek_openssl.disabled_monitors == frozenset()
    assert "license" not in creek_openssl.monitors
    assert "license" not in creek_openssl.disabled_monitors

    # 2027 inherits security, switches compare track, and disables eol explicitly.
    assert lts_openssl is cat.policy_for("openssl", "2027")
    assert lts_openssl.comparison_track == "openssl@3.0"
    assert lts_openssl.track_label == "3.0-lts"
    assert dict(lts_openssl.monitors["security"]) == {"vendor": "openssl", "product": "openssl"}
    assert "eol" not in lts_openssl.monitors
    assert lts_openssl.disabled_monitors == frozenset({"eol"})

    # Comparison-exempt avahi keeps watch, and unconfigured msgspec gets default same-name track.
    assert creek_avahi.comparison_track is None
    assert creek_avahi.watch == ("avahi",)
    assert implicit_pkg.comparison_track == "msgspec"
    assert implicit_pkg.watch == ()

    # Changing 2027's eol config to an active parameter table does not alter creek's fingerprint,
    # and a notes-only branch block does not alter package or catalog digests.
    packages_custom_eol = packages.replace(
        "monitors = { eol = false }",
        'monitors = { eol = { product = "openssl", cycle_parts = 3 } }',
    )
    cat_eol = load_catalog_dir(
        _write_catalog(
            tmp_path / "custom_eol",
            streams=streams,
            versions=versions,
            packages=packages_custom_eol,
        )
    )
    assert cat_eol.policy_for("openssl", "creek").fingerprint == creek_openssl.fingerprint
    assert cat_eol.policy_for("openssl", "2027").fingerprint != lts_openssl.fingerprint
    assert dict(cat_eol.policy_for("openssl", "2027").monitors["eol"]) == {
        "product": "openssl",
        "cycle_parts": 3,
    }

    cat_notes_branch = load_catalog_dir(
        _write_catalog(
            tmp_path / "notes_branch",
            streams=streams,
            versions=versions,
            packages=(packages + '\n[avahi.branches."2027"]\nnotes = "LTS commentary only"\n'),
        )
    )
    assert cat_notes_branch.policy_for("avahi", "2027").notes == "LTS commentary only"
    assert cat_notes_branch.packages["avahi"].fingerprint == cat.packages["avahi"].fingerprint
    assert cat_notes_branch.catalog_digest == cat.catalog_digest

    with pytest.raises(ConfigError, match="invalid package name"):
        cat.policy_for("openssl@3.0", "creek")
    with pytest.raises(ConfigError, match="unknown active stream"):
        cat.policy_for("creek", "openssl")


def test_spec_profile_is_literal_stream_local_and_fingerprinted() -> None:
    raw = tomllib.loads(_MINIMAL_STREAMS)
    original = parse_streams(raw, "streams.toml")["creek"]
    values = {"dist": ".or", "__python": "/usr/bin/python3"}
    raw["creek"]["spec_macros"] = values
    stream = parse_streams(raw, "streams.toml")["creek"]
    assert stream.fingerprint != original.fingerprint
    values.clear()
    assert stream.spec_macros["dist"] == ".or"
    for invalid in ({"dist": "%{?vendor}"}, {"__python": "python"}, {"_target_cpu": "i686"}):
        raw["creek"]["spec_macros"] = invalid
        with pytest.raises(ConfigError, match="spec_macros"):
            parse_streams(raw, "streams.toml")
