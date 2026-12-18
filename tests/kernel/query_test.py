# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract, Hypothesis property, and WAL snapshot tests for lookout.kernel.query."""

from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from lookout.config import ResolvedCatalog
from lookout.kernel import (
    EMPTY_FILTERS,
    MAX_PER_PAGE,
    MAX_QUERY_NODES,
    MAX_SEARCH_LEN,
    MAX_TARGET_FACETS,
    CapabilitySpec,
    FilterQuery,
    ObservationWrite,
    PackageBuildWrite,
    PackageSourceWrite,
    QueryError,
    commit_package_batch,
    normalize_facet_name,
    open_reader,
    open_writer,
    query_packages,
    read_meta_state,
    read_tx,
    sync_catalog_streams,
)


def _seed_diverse_fixture(db_path: Path, catalog: ResolvedCatalog) -> None:
    writer = open_writer(db_path, now=100)
    try:
        sync_catalog_streams(writer, catalog, now=110)
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(
                    stream_id="creek",
                    name="OpenSSL",
                    buildsystem="cmake",
                    packaged_version="3.5.1",
                    capabilities=(CapabilitySpec("libcrypto.so.3", "provides", "rva23"),),
                ),
                PackageSourceWrite(
                    stream_id="creek",
                    name="rust-openssl",
                    buildsystem="cargo",
                    packaged_version="0.10.70",
                    capabilities=(CapabilitySpec("libcrypto.so.3", "requires_run", "rva23"),),
                ),
                PackageSourceWrite(
                    stream_id="creek",
                    name="golang",
                    buildsystem="custom",
                    packaged_version="1.24.1",
                    capabilities=(
                        CapabilitySpec("go-compiler", "provides", "rva23"),
                        CapabilitySpec("libcrypto.so.3", "requires_build", "rva23"),
                    ),
                ),
                PackageSourceWrite(
                    stream_id="creek",
                    name="jq",
                    buildsystem="autotools",
                    packaged_version="1.7.1",
                    capabilities=(CapabilitySpec("go-compiler", "requires_build", "rva23"),),
                ),
                PackageSourceWrite(
                    stream_id="creek",
                    name="%percent-pkg",
                    buildsystem="meson",
                    packaged_version="0.1.0",
                ),
                PackageSourceWrite(
                    stream_id="creek",
                    name="\ud7ff-boundary",
                    buildsystem="meson",
                    packaged_version="0.1.0",
                ),
                PackageSourceWrite(
                    stream_id="2027",
                    name="OpenSSL",
                    buildsystem="cmake",
                    packaged_version="3.0.16",
                ),
            ),
            builds=(
                PackageBuildWrite(
                    stream_id="creek",
                    name="OpenSSL",
                    target_builds={"rva23": "succeeded", "rva20": "failed"},
                ),
                PackageBuildWrite(
                    stream_id="creek",
                    name="rust-openssl",
                    target_builds={"rva23": "failed", "rva20": "failed"},
                ),
                PackageBuildWrite(
                    stream_id="creek",
                    name="golang",
                    target_builds={"rva23": "succeeded", "rva20": "succeeded"},
                ),
                PackageBuildWrite(
                    stream_id="creek",
                    name="jq",
                    target_builds={"rva23": "succeeded"},
                ),
                PackageBuildWrite(
                    stream_id="2027",
                    name="OpenSSL",
                    target_builds={"rva23": "failed"},
                ),
            ),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="OpenSSL",
                    domain="rpm_spec",
                    fact_state="ok",
                    fact_json='{"subpackages":["openssl-devel","openssl-libs"]}',
                    input_fingerprint="spec-1",
                    stale_after_sec=1000,
                    next_due_at=1200,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="OpenSSL",
                    domain="security",
                    fact_state="vulnerable",
                    fact_json='{"advisory_ids":["CVE-2026-4242"]}',
                    input_fingerprint="sec-1",
                    stale_after_sec=400,
                    next_due_at=600,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="OpenSSL",
                    domain="upstream_version",
                    fact_state="outdated",
                    fact_json='{"latest_version":"3.5.2","upstream_id":"github:openssl/openssl"}',
                    input_fingerprint="ver-1",
                    stale_after_sec=900,
                    next_due_at=1100,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="rust-openssl",
                    domain="security",
                    fact_state="vulnerable",
                    fact_json='{"advisory_ids":["RUSTSEC-2026-0009"]}',
                    input_fingerprint="sec-2",
                    stale_after_sec=800,
                    next_due_at=1000,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="golang",
                    domain="security",
                    fact_state="patched_in_spec",
                    fact_json='{"advisory_ids":[]}',
                    input_fingerprint="sec-3",
                    stale_after_sec=1200,
                    next_due_at=1400,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="golang",
                    domain="upstream_version",
                    fact_state="up_to_date",
                    fact_json='{"latest_version":"1.24.1","upstream_id":"go:golang"}',
                    input_fingerprint="ver-3",
                    stale_after_sec=1200,
                    next_due_at=1400,
                ),
                ObservationWrite.failed(
                    stream_id="creek",
                    name="jq",
                    domain="upstream_version",
                    input_fingerprint="ver-jq",
                    stale_after_sec=600,
                    next_due_at=500,
                    error="upstream_timeout",
                ),
                ObservationWrite.inactive(
                    stream_id="creek",
                    name="%percent-pkg",
                    domain="eol",
                    state="not_applicable",
                    input_fingerprint="eol-na",
                    next_due_at=9000,
                ),
                ObservationWrite.inactive(
                    stream_id="creek",
                    name="%percent-pkg",
                    domain="upstream_version",
                    state="untracked",
                    input_fingerprint="ver-untracked",
                    next_due_at=9000,
                ),
            ),
            now=200,
        )
        # Degrade OpenSSL security check at t=250 while retaining its t=200 evidence (stale_at=600).
        commit_package_batch(
            writer,
            observations=(
                ObservationWrite.failed(
                    stream_id="creek",
                    name="OpenSSL",
                    domain="security",
                    input_fingerprint="sec-1",
                    stale_after_sec=400,
                    next_due_at=350,
                    error="osv_503",
                ),
            ),
            now=250,
        )
    finally:
        writer.close()


def test_filter_query_normalizes_aliases_enforces_128_node_bound_and_freezes_mappings() -> None:
    assert EMPTY_FILTERS.selections == {}
    parsed = FilterQuery.from_select_params(
        [
            "check:stale",
            "rpm_spec=ok",
            "obs_build=failed",
            "upstream_version=outdated",
            "security=vulnerable",
            "security=patched_in_spec",
            "security=vulnerable",
            "build:rva23=failed",
        ]
    )
    assert parsed.selections == {
        "build": ("failed",),
        "build:rva23": ("failed",),
        "check": ("stale",),
        "security": ("patched_in_spec", "vulnerable"),
        "source": ("ok",),
        "version": ("outdated",),
    }
    assert parsed.selected("rpm_spec", "ok") is True
    assert parsed.selected("security", "clean") is False
    assert FilterQuery.from_select_params(parsed.to_select_params()) == parsed

    toggled_off = parsed.toggle("check", "stale")
    assert "check" not in toggled_off.selections
    toggled_on = toggled_off.toggle("check", "error")
    assert toggled_on.selections["check"] == ("error",)

    with pytest.raises(TypeError):
        parsed.selections["security"] = ("clean",)  # type: ignore[index]

    # 128 raw select= entries succeed; 129 fail even when values are identical duplicates.
    exact_128 = FilterQuery.from_select_params(["security=clean"] * MAX_QUERY_NODES)
    assert exact_128.selections == {"security": ("clean",)}
    with pytest.raises(QueryError, match=str(MAX_QUERY_NODES)):
        FilterQuery.from_select_params(["security=clean"] * (MAX_QUERY_NODES + 1))
    with pytest.raises(QueryError, match=str(MAX_QUERY_NODES)):
        FilterQuery({"security": tuple(f"s-{i}" for i in range(MAX_QUERY_NODES + 1))})

    exact_targets = FilterQuery.from_select_params(
        [f"build:t{i:02d}=succeeded" for i in range(MAX_TARGET_FACETS)]
    )
    assert len(exact_targets.selections) == MAX_TARGET_FACETS
    with pytest.raises(QueryError, match=str(MAX_TARGET_FACETS)):
        FilterQuery.from_select_params(
            [f"build:t{i:02d}=succeeded" for i in range(MAX_TARGET_FACETS + 1)]
        )

    for bad_select in ("", "security=", "=clean", "unknown=val", "build:=failed", "check=bogus"):
        with pytest.raises(QueryError):
            FilterQuery.from_select_params([bad_select])

    for bad_facet in ("", "a=b", "bad facet", "unknown_dim", "build:", "sec\x00urity"):
        with pytest.raises(QueryError):
            normalize_facet_name(bad_facet)


def test_trigram_search_short_prefix_ranges_and_literal_injection_safety(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    db_path = tmp_path / "search.sqlite3"
    _seed_diverse_fixture(db_path, shipped_catalog)
    reader = open_reader(db_path)
    try:
        # len >= 3 uses FTS5 trigram case-insensitive substring matching across all indexed fields.
        ssl_res = query_packages(reader, stream_id="creek", q="SSL", now=300)
        assert [item.name for item in ssl_res.items] == ["OpenSSL", "rust-openssl"]

        subpkg_res = query_packages(reader, stream_id="creek", q="openssl-devel", now=300)
        assert [item.name for item in subpkg_res.items] == ["OpenSSL"]

        cve_res = query_packages(reader, stream_id="creek", q="4242", now=300)
        assert [item.name for item in cve_res.items] == ["OpenSSL"]

        # len 1..2 uses idx_proj_stream_sort casefolded prefix range without matching 'cargo'.
        go_res = query_packages(reader, stream_id="creek", q="GO", now=300)
        assert [item.name for item in go_res.items] == ["golang"]

        jq_res = query_packages(reader, stream_id="creek", q="jq", now=300)
        assert [item.name for item in jq_res.items] == ["jq"]

        # SQL LIKE wildcards, UTF-16 surrogate boundary U+D7FF, quotes, and SQL injection strings
        # act strictly as literal queries without wildcard expansion or syntax errors.
        pct_res = query_packages(reader, stream_id="creek", q="%", now=300)
        assert [item.name for item in pct_res.items] == ["%percent-pkg"]

        underscore_res = query_packages(reader, stream_id="creek", q="_", now=300)
        assert underscore_res.total == 0

        d7ff_res = query_packages(reader, stream_id="creek", q="\ud7ff", now=300)
        assert [item.name for item in d7ff_res.items] == ["\ud7ff-boundary"]

        for adversarial_q in ('"""', 'foo"bar', "ssl*", "'; DROP TABLE packages; --"):
            res = query_packages(reader, stream_id="creek", q=adversarial_q, now=300)
            assert res.total == 0

        # Stream 2027 remains strictly isolated from creek.
        lts_res = query_packages(reader, stream_id="2027", q="ssl", now=300)
        assert [item.name for item in lts_res.items] == ["OpenSSL"]
        assert lts_res.facet_counts["build:rva23"] == {"failed": 1}
        assert "build:rva20" not in lts_res.facet_counts
    finally:
        reader.close()


def test_max_target_filters_preserve_alternative_counts_and_search(
    tmp_path: Path, shipped_catalog: ResolvedCatalog
) -> None:
    db_path = tmp_path / "targets.sqlite3"
    _seed_diverse_fixture(db_path, shipped_catalog)
    extra = {f"t{i}": "succeeded" for i in range(MAX_TARGET_FACETS - 2)}
    writer = open_writer(db_path, now=300)
    try:
        commit_package_batch(
            writer,
            builds=(
                PackageBuildWrite("creek", "OpenSSL", extra),
                PackageBuildWrite("creek", "rust-openssl", {**extra, "t0": "failed"}),
            ),
            now=300,
        )
        filters = FilterQuery.from_select_params([
            *(f"build:{tid}=succeeded" for tid in extra),
            "build:t0=failed", "build:rva20=failed", "build:rva23=failed",
        ])
        for search in ("", "ssl"):
            result = query_packages(writer, stream_id="creek", filters=filters, q=search, now=300)
            assert [item.name for item in result.items] == ["rust-openssl"]
            assert result.total == 1
            assert result.facet_counts["build:rva23"] == {"succeeded": 1, "failed": 1}
            assert result.facet_counts["build:t0"] == {"succeeded": 0, "failed": 1}
    finally:
        writer.close()


def test_zero_write_dynamic_staleness_impact_sort_pagination_and_wal_snapshot(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    db_path = tmp_path / "stale_wal.sqlite3"
    _seed_diverse_fixture(db_path, shipped_catalog)
    reader = open_reader(db_path)
    writer = open_writer(db_path, now=300)
    try:
        # At t=300, only golang and rust-openssl hold active healthy observations;
        # unobserved and all-inactive packages never enter check:ok.
        ok_at_300 = query_packages(
            reader,
            stream_id="creek",
            filters=FilterQuery.from_select_params(["check:ok"]),
            now=300,
        )
        assert [item.name for item in ok_at_300.items] == ["golang", "rust-openssl"]
        assert all(item.has_active_observation for item in ok_at_300.items)

        unfiltered_300 = query_packages(reader, stream_id="creek", now=300)
        by_name = {item.name: item for item in unfiltered_300.items}
        assert by_name["%percent-pkg"].has_active_observation is False
        assert by_name["\ud7ff-boundary"].has_active_observation is False
        assert unfiltered_300.facet_counts["check"] == {"error": 2, "ok": 2, "stale": 0}

        # Data-driven IN (...) target counting handles 500 explicit target facets on both
        # unfiltered homepage and search without hitting SQLite's compound-SELECT limit.
        many_target_facets = ("build:rva23", *(f"build:extra-{i:03d}" for i in range(499)))
        many_home = query_packages(reader, stream_id="creek", facets=many_target_facets, now=300)
        assert len(many_home.facet_counts) == 500
        assert many_home.facet_counts["build:rva23"] == {"failed": 1, "succeeded": 3}
        many_ssl = query_packages(
            reader, stream_id="creek", q="ssl", facets=many_target_facets, now=300
        )
        assert len(many_ssl.facet_counts) == 500
        assert many_ssl.facet_counts["build:rva23"] == {"failed": 1, "succeeded": 1}

        # At t=300, no observation has reached stale_at (earliest OpenSSL security stale_at=600).
        fresh_check = query_packages(
            reader,
            stream_id="creek",
            filters=FilterQuery.from_select_params(["check:stale"]),
            now=300,
        )
        assert fresh_check.total == 0
        assert fresh_check.items == ()
        assert fresh_check.facet_counts["check"] == {"error": 2, "ok": 2, "stale": 0}

        # Advance clock to t=600 with ZERO database writes: OpenSSL becomes simultaneously
        # stale (min_stale_at=600 <= 600) AND error (degraded osv_503).
        at_600 = query_packages(
            reader,
            stream_id="creek",
            filters=FilterQuery.from_select_params(["check:stale"]),
            now=600,
        )
        assert [item.name for item in at_600.items] == ["OpenSSL"]
        assert at_600.items[0].is_stale is True
        assert at_600.items[0].has_check_error is True
        assert at_600.facet_counts["check"] == {"error": 2, "ok": 2, "stale": 1}

        # Advance clock to t=1050: rust-openssl (min_stale_at=1000) also crosses into stale.
        at_1050 = query_packages(
            reader,
            stream_id="creek",
            filters=FilterQuery.from_select_params(["check:stale"]),
            now=1050,
        )
        assert [item.name for item in at_1050.items] == ["OpenSSL", "rust-openssl"]
        assert at_1050.facet_counts["check"] == {"error": 2, "ok": 1, "stale": 2}

        # Impact sorting orders by reverse_dep_count DESC, then casefolded name.
        impact = query_packages(
            reader, stream_id="creek", sort="impact", page=9, per_page=2, facets=(), now=300
        )
        # Total is 6 -> pages=3 -> page=9 clamps cleanly to page=3.
        assert (impact.total, impact.pages, impact.page) == (6, 3, 3)
        assert impact.facet_counts == {}

        first_impact = query_packages(
            reader,
            stream_id="creek",
            sort="impact",
            per_page=3,
            facets=("security", "build:rva23"),
            now=300,
        )
        assert [(r.name, r.reverse_dep_count) for r in first_impact.items] == [
            ("OpenSSL", 2),
            ("golang", 1),
            ("%percent-pkg", 0),
        ]
        assert set(first_impact.facet_counts.keys()) == {"build:rva23", "security"}

        # WAL point-in-time snapshot isolation across concurrent writer commit.
        with read_tx(reader):
            pinned_before = query_packages(reader, stream_id="creek", now=300)
            commit_package_batch(
                writer,
                sources=(PackageSourceWrite(stream_id="creek", name="zlib", buildsystem="cmake"),),
                now=310,
            )
            pinned_during = query_packages(reader, stream_id="creek", now=300)
            assert pinned_during.revision == pinned_before.revision
            assert pinned_during.total == 6

        after_release = query_packages(reader, stream_id="creek", now=300)
        assert after_release.revision == pinned_before.revision + 1
        assert after_release.total == 7

        # Input validation guards.
        for bad_kwargs in (
            {"stream_id": ""},
            {"stream_id": "creek", "q": "x" * (MAX_SEARCH_LEN + 1)},
            {"stream_id": "creek", "q": "bad\x00q"},
            {"stream_id": "creek", "page": 0},
            {"stream_id": "creek", "page": True},
            {"stream_id": "creek", "per_page": 0},
            {"stream_id": "creek", "per_page": MAX_PER_PAGE + 1},
            {"stream_id": "creek", "per_page": False},
            {"stream_id": "creek", "sort": "bogus"},  # type: ignore[dict-item]
        ):
            with pytest.raises(QueryError):
                query_packages(reader, **bad_kwargs)  # type: ignore[arg-type]
    finally:
        reader.close()
        writer.close()


_FACET_POOL: dict[str, tuple[str, ...]] = {
    "security": ("clean", "patched_in_spec", "vulnerable", "untracked"),
    "version": ("up_to_date", "outdated", "untracked"),
    "buildsystem": ("cmake", "cargo", "autotools", "meson", "custom"),
    "check": ("ok", "stale", "error"),
    "build:rva23": ("succeeded", "failed"),
    "build:rva20": ("succeeded", "failed"),
}


@st.composite
def _filter_queries(draw: st.DrawFn) -> FilterQuery:
    chosen_dims = draw(
        st.lists(st.sampled_from(tuple(_FACET_POOL.keys())), max_size=5, unique=True)
    )
    selections: dict[str, tuple[str, ...]] = {}
    for dim in chosen_dims:
        vals = draw(
            st.lists(st.sampled_from(_FACET_POOL[dim]), min_size=1, max_size=2, unique=True)
        )
        selections[dim] = tuple(vals)
    return FilterQuery(selections)


@pytest.fixture(scope="module")
def seeded_query_db(
    tmp_path_factory: pytest.TempPathFactory,
    shipped_catalog: ResolvedCatalog,
) -> Path:
    db_path = tmp_path_factory.mktemp("prop_query") / "prop.sqlite3"
    _seed_diverse_fixture(db_path, shipped_catalog)
    return db_path


@settings(max_examples=40, deadline=None)
@given(
    filters=_filter_queries(),
    q=st.sampled_from(("", "go", "jq", "ssl", "openssl", "4242", "nonexistent")),
    now_ts=st.sampled_from((300, 600, 1050, 2000)),
)
def test_property_disjunctive_facet_counts_match_exact_single_value_substitution(
    seeded_query_db: Path,
    filters: FilterQuery,
    q: str,
    now_ts: int,
) -> None:
    reader = open_reader(seeded_query_db)
    try:
        res = query_packages(reader, stream_id="creek", q=q, filters=filters, now=now_ts)
        assert res.total == len(res.items)

        # Universal disjunctive facet invariant:
        # For every reported (facet, value -> count), replacing facet's selection with (val,)
        # while keeping q, now_ts, and all OTHER selected facets intact yields total == count.
        for facet, value_counts in res.facet_counts.items():
            for val, reported_count in value_counts.items():
                probed = query_packages(
                    reader,
                    stream_id="creek",
                    q=q,
                    filters=filters.with_facet(facet, (val,)),
                    facets=(),
                    now=now_ts,
                )
                assert probed.total == reported_count, (
                    f"mismatch for facet={facet!r}, val={val!r}, q={q!r}, "
                    f"filters={filters.selections}, now={now_ts}"
                )
    finally:
        reader.close()


def test_disjunctive_facet_counts_match_closed_form_arithmetic(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    db_path = tmp_path / "arithmetic.sqlite3"
    writer = open_writer(db_path, now=100)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=100)
        # 300 packages (i = 1..300):
        # - 'ssl' in name iff i % 5 == 0 -> 60 packages
        # - obs_build='failed' iff i % 3 == 0 else 'succeeded' -> 100 failed, 200 succeeded
        # - security='vulnerable' iff i % 4 == 0 else 'clean' -> 75 vulnerable, 225 clean
        # - stale_at = 200 iff i % 10 == 0 else 900 -> 30 stale at now=300, 270 ok
        sources = tuple(
            PackageSourceWrite(
                stream_id="creek",
                name=f"libssl-{i:03d}" if i % 5 == 0 else f"pkg-{i:03d}",
                buildsystem="cmake",
            )
            for i in range(1, 301)
        )
        obs: list[ObservationWrite] = []
        for i in range(1, 301):
            pkg_name = f"libssl-{i:03d}" if i % 5 == 0 else f"pkg-{i:03d}"
            obs.append(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name=pkg_name,
                    domain="obs_build",
                    fact_state="failed" if i % 3 == 0 else "succeeded",
                    fact_json="{}",
                    input_fingerprint="b",
                    stale_after_sec=100 if i % 10 == 0 else 800,
                    next_due_at=1000,
                )
            )
            obs.append(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name=pkg_name,
                    domain="security",
                    fact_state="vulnerable" if i % 4 == 0 else "clean",
                    fact_json="{}",
                    input_fingerprint="s",
                    stale_after_sec=800,
                    next_due_at=1000,
                )
            )
        commit_package_batch(writer, sources=sources, observations=obs, now=100)
    finally:
        writer.close()

    reader = open_reader(db_path)
    try:
        # 1. Unfiltered homepage (3B direct covering-index path) against closed-form counts.
        home = query_packages(reader, stream_id="creek", now=300)
        assert home.total == 300
        assert home.facet_counts["build"] == {"failed": 100, "succeeded": 200}
        assert home.facet_counts["security"] == {"clean": 225, "vulnerable": 75}
        assert home.facet_counts["check"] == {"error": 0, "ok": 270, "stale": 30}

        # 2. q='ssl' (60) & build=failed (divisible by lcm(5,3)=15 -> 20):
        #    Among those 20, divisible by lcm(15,4)=60 -> 5 vulnerable and 15 clean.
        filtered = query_packages(
            reader,
            stream_id="creek",
            q="ssl",
            filters=FilterQuery.from_select_params(["build=failed", "security=clean"]),
            now=300,
        )
        assert filtered.total == 15
        assert filtered.facet_counts["security"] == {"clean": 15, "vulnerable": 5}
        assert filtered.facet_counts["build"] == {"failed": 15, "succeeded": 30}
    finally:
        reader.close()


def test_successive_staleness_transitions_advance_dynamically_without_writes(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    db_path = tmp_path / "stale_steps.sqlite3"
    writer = open_writer(db_path, now=80)
    try:
        sync_catalog_streams(writer, shipped_catalog, now=80)
        commit_package_batch(
            writer,
            sources=(
                PackageSourceWrite(stream_id="creek", name="pkg-early"),
                PackageSourceWrite(stream_id="creek", name="pkg-late"),
            ),
            observations=(
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="pkg-early",
                    domain="security",
                    fact_state="clean",
                    fact_json="{}",
                    input_fingerprint="fp-1",
                    stale_after_sec=20,
                    next_due_at=999,
                ),
                ObservationWrite.fresh(
                    stream_id="creek",
                    name="pkg-late",
                    domain="security",
                    fact_state="clean",
                    fact_json="{}",
                    input_fingerprint="fp-2",
                    stale_after_sec=30,
                    next_due_at=999,
                ),
            ),
            now=90,
        )
    finally:
        writer.close()

    reader = open_reader(db_path)
    try:
        base_meta = read_meta_state(reader)
        assert base_meta.next_stale_at == 110
        expected_steps: tuple[tuple[int, dict[str, int], set[str]], ...] = (
            (109, {"error": 0, "ok": 2, "stale": 0}, set()),
            (110, {"error": 0, "ok": 1, "stale": 1}, {"pkg-early"}),
            (115, {"error": 0, "ok": 1, "stale": 1}, {"pkg-early"}),
            (120, {"error": 0, "ok": 0, "stale": 2}, {"pkg-early", "pkg-late"}),
        )
        for ts, expected_check_bucket, expected_stale_names in expected_steps:
            assert read_meta_state(reader).revision == base_meta.revision
            page = query_packages(reader, stream_id="creek", facets=("check",), now=ts)
            assert page.facet_counts["check"] == expected_check_bucket
            assert {item.name for item in page.items if item.is_stale} == expected_stale_names

            only_stale = query_packages(
                reader,
                stream_id="creek",
                filters=FilterQuery.from_select_params(["check:stale"]),
                facets=(),
                now=ts,
            )
            assert {item.name for item in only_stale.items} == expected_stale_names
    finally:
        reader.close()
