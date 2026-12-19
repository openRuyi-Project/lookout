# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Contract, Hypothesis property, and WAL snapshot tests for lookout.kernel.query."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path

import pytest
from hypothesis import example, given, settings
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


def _fact(
    name: str, domain: str, state: str, payload: str, fp: str, ttl: int, *, due: int | None = None
) -> ObservationWrite:
    return ObservationWrite.fresh(
        stream_id="creek",
        name=name,
        domain=domain,
        fact_state=state,
        fact_json=payload,
        input_fingerprint=fp,
        stale_after_sec=ttl,
        next_due_at=200 + ttl if due is None else due,
    )


def _seed_diverse_fixture(db_path: Path, catalog: ResolvedCatalog) -> None:
    crypto = CapabilitySpec("libcrypto.so.3", "provides", "rva23")
    go = CapabilitySpec("go-compiler", "provides", "rva23")
    sources = [
        PackageSourceWrite(
            "creek",
            "OpenSSL",
            buildsystem="cmake",
            packaged_version="3.5.1",
            capabilities=(crypto,),
        ),
        PackageSourceWrite(
            "creek",
            "rust-openssl",
            buildsystem="cargo",
            packaged_version="0.10.70",
            capabilities=(CapabilitySpec(crypto.capability_name, "requires_run", "rva23"),),
        ),
        PackageSourceWrite(
            "creek",
            "golang",
            buildsystem="custom",
            packaged_version="1.24.1",
            capabilities=(go, CapabilitySpec(crypto.capability_name, "requires_build", "rva23")),
        ),
        PackageSourceWrite(
            "creek",
            "jq",
            buildsystem="autotools",
            packaged_version="1.7.1",
            capabilities=(CapabilitySpec(go.capability_name, "requires_build", "rva23"),),
        ),
        PackageSourceWrite("creek", "%percent-pkg", buildsystem="meson", packaged_version="0.1.0"),
        PackageSourceWrite(
            "creek", "\ud7ff-boundary", buildsystem="meson", packaged_version="0.1.0"
        ),
        PackageSourceWrite("2027", "OpenSSL", buildsystem="cmake", packaged_version="3.0.16"),
    ]
    builds = [
        PackageBuildWrite("creek", "OpenSSL", {"rva23": "succeeded", "rva20": "failed"}),
        PackageBuildWrite("creek", "rust-openssl", {"rva23": "failed", "rva20": "failed"}),
        PackageBuildWrite("creek", "golang", {"rva23": "succeeded", "rva20": "succeeded"}),
        PackageBuildWrite("creek", "jq", {"rva23": "succeeded"}),
        PackageBuildWrite("2027", "OpenSSL", {"rva23": "failed"}),
    ]
    facts = [
        _fact(
            "OpenSSL",
            "rpm_spec",
            "ok",
            '{"subpackages":["openssl-devel","openssl-libs"]}',
            "spec-1",
            1000,
        ),
        _fact(
            "OpenSSL", "security", "vulnerable", '{"advisory_ids":["CVE-2026-4242"]}', "sec-1", 400
        ),
        _fact(
            "OpenSSL",
            "upstream_version",
            "outdated",
            '{"latest_version":"3.5.2","upstream_id":"github:openssl/openssl"}',
            "ver-1",
            900,
        ),
        _fact(
            "rust-openssl",
            "security",
            "vulnerable",
            '{"advisory_ids":["RUSTSEC-2026-0009"]}',
            "sec-2",
            800,
        ),
        _fact("golang", "security", "patched_in_spec", '{"advisory_ids":[]}', "sec-3", 1200),
        _fact(
            "golang",
            "upstream_version",
            "up_to_date",
            '{"latest_version":"1.24.1","upstream_id":"go:golang"}',
            "ver-3",
            1200,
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
    ]
    with closing(open_writer(db_path, now=100)) as db:
        sync_catalog_streams(db, catalog, now=110)
        commit_package_batch(db, sources=sources, builds=builds, observations=facts, now=200)
        # OpenSSL is degraded at 250 but keeps its original expiry at 600.
        failure = ObservationWrite.failed(
            stream_id="creek",
            name="OpenSSL",
            domain="security",
            input_fingerprint="sec-1",
            stale_after_sec=400,
            next_due_at=350,
            error="osv_503",
        )
        commit_package_batch(db, observations=[failure], now=250)


@pytest.fixture(scope="module")
def query_db(
    tmp_path_factory: pytest.TempPathFactory, shipped_catalog: ResolvedCatalog
) -> Iterator[sqlite3.Connection]:
    path = tmp_path_factory.mktemp("matrix") / "test.db"
    _seed_diverse_fixture(path, shipped_catalog)
    with closing(open_reader(path)) as db:
        yield db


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


_NAMES = ("%percent-pkg", "golang", "jq", "OpenSSL", "rust-openssl", "\ud7ff-boundary")
# Prefix below three characters, otherwise literal substring across indexed fields.
_SEARCH = {
    "": _NAMES,
    "GO": ("golang",),
    "jq": ("jq",),
    "SSL": ("OpenSSL", "rust-openssl"),
    "openssl": ("OpenSSL", "rust-openssl"),
    "openssl-devel": ("OpenSSL",),
    "4242": ("OpenSSL",),
    "%": ("%percent-pkg",),
    "_": (),
    "\ud7ff": ("\ud7ff-boundary",),
    "nonexistent": (),
    '"""': (),
    'foo"bar': (),
    "ssl*": (),
    "'; DROP TABLE packages; --": (),
}


@pytest.mark.parametrize("query, names", _SEARCH.items())
def test_literal_search(query_db: sqlite3.Connection, query: str, names: tuple[str, ...]) -> None:
    result = query_packages(query_db, stream_id="creek", q=query, now=300)
    assert result.total == len(names)
    assert tuple(item.name for item in result.items) == names


def test_search_isolated_by_stream(query_db: sqlite3.Connection) -> None:
    lts = query_packages(query_db, stream_id="2027", q="ssl", now=300)
    assert [item.name for item in lts.items] == ["OpenSSL"]
    assert lts.facet_counts["build:rva23"] == {"failed": 1}
    assert "build:rva20" not in lts.facet_counts


def test_max_target_filters_preserve_alternative_counts_and_search(
    tmp_path: Path, shipped_catalog: ResolvedCatalog
) -> None:
    db_path = tmp_path / "targets.sqlite3"
    _seed_diverse_fixture(db_path, shipped_catalog)
    extra = {f"t{i}": "succeeded" for i in range(MAX_TARGET_FACETS - 2)}
    with closing(open_writer(db_path, now=300)) as writer:
        commit_package_batch(
            writer,
            builds=(
                PackageBuildWrite("creek", "OpenSSL", extra),
                PackageBuildWrite("creek", "rust-openssl", {**extra, "t0": "failed"}),
            ),
            now=300,
        )
        filters = FilterQuery.from_select_params(
            [
                *(f"build:{tid}=succeeded" for tid in extra),
                "build:t0=failed",
                "build:rva20=failed",
                "build:rva23=failed",
            ]
        )
        for search in ("", "ssl"):
            result = query_packages(writer, stream_id="creek", filters=filters, q=search, now=300)
            assert [item.name for item in result.items] == ["rust-openssl"]
            assert result.total == 1
            assert result.facet_counts["build:rva23"] == {"succeeded": 1, "failed": 1}
            assert result.facet_counts["build:t0"] == {"succeeded": 0, "failed": 1}


def test_only_active_healthy_packages_are_ok(query_db: sqlite3.Connection) -> None:
    # At t=300, only golang and rust-openssl hold active healthy observations;
    # unobserved and all-inactive packages never enter check:ok.
    ok_at_300 = query_packages(
        query_db,
        stream_id="creek",
        filters=FilterQuery.from_select_params(["check:ok"]),
        now=300,
    )
    assert [item.name for item in ok_at_300.items] == ["golang", "rust-openssl"]
    assert all(item.has_active_observation for item in ok_at_300.items)

    unfiltered_300 = query_packages(query_db, stream_id="creek", now=300)
    by_name = {item.name: item for item in unfiltered_300.items}
    assert by_name["%percent-pkg"].has_active_observation is False
    assert by_name["\ud7ff-boundary"].has_active_observation is False
    assert unfiltered_300.facet_counts["check"] == {"error": 2, "ok": 2, "stale": 0}


def test_500_target_facets_with_and_without_search(query_db: sqlite3.Connection) -> None:
    many_target_facets = ("build:rva23", *(f"build:extra-{i:03d}" for i in range(499)))
    many_home = query_packages(query_db, stream_id="creek", facets=many_target_facets, now=300)
    assert len(many_home.facet_counts) == 500
    assert many_home.facet_counts["build:rva23"] == {"failed": 1, "succeeded": 3}
    many_ssl = query_packages(
        query_db, stream_id="creek", q="ssl", facets=many_target_facets, now=300
    )
    assert len(many_ssl.facet_counts) == 500
    assert many_ssl.facet_counts["build:rva23"] == {"failed": 1, "succeeded": 1}


@pytest.mark.parametrize(
    ("now", "names", "ok"),
    [
        (300, [], 2),
        (600, ["OpenSSL"], 2),
        (1050, ["OpenSSL", "rust-openssl"], 1),
    ],
)
def test_error_and_stale_can_overlap_without_writes(
    query_db: sqlite3.Connection, now: int, names: list[str], ok: int
) -> None:
    before = read_meta_state(query_db)
    result = query_packages(
        query_db,
        stream_id="creek",
        filters=FilterQuery.from_select_params(["check:stale"]),
        now=now,
    )
    assert result.total == len(names)
    assert [item.name for item in result.items] == names
    assert all(item.is_stale for item in result.items)
    assert [item.name for item in result.items if item.has_check_error] == names[:1]
    assert result.facet_counts["check"] == {"error": 2, "ok": ok, "stale": len(names)}
    assert read_meta_state(query_db) == before


def test_impact_paging_and_facet_subset(query_db: sqlite3.Connection) -> None:
    # Impact sorting orders by reverse_dep_count DESC, then casefolded name.
    impact = query_packages(
        query_db, stream_id="creek", sort="impact", page=9, per_page=2, facets=(), now=300
    )
    # Total is 6 -> pages=3 -> page=9 clamps cleanly to page=3.
    assert (impact.total, impact.pages, impact.page) == (6, 3, 3)
    assert impact.facet_counts == {}

    first_impact = query_packages(
        query_db,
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


def test_listing_pinned_until_wal_reader_releases(
    tmp_path: Path, shipped_catalog: ResolvedCatalog
) -> None:
    db_path = tmp_path / "wal.db"
    _seed_diverse_fixture(db_path, shipped_catalog)
    with closing(open_reader(db_path)) as reader, closing(open_writer(db_path, now=300)) as writer:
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


def test_reject_invalid_queries(query_db: sqlite3.Connection) -> None:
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
            query_packages(query_db, **bad_kwargs)  # type: ignore[arg-type]


def _members(now: int) -> dict[str, dict[str, set[str]]]:
    # Independent sets, not a second SQL query. An errored check can also be stale.
    deadlines = {"OpenSSL": 600, "rust-openssl": 1000, "golang": 1400}
    errors = {"OpenSSL", "jq"}
    stale = {name for name, deadline in deadlines.items() if deadline <= now}
    return {
        "security": {
            "vulnerable": {"OpenSSL", "rust-openssl"},
            "patched_in_spec": {"golang"},
            "untracked": {"%percent-pkg", "\ud7ff-boundary", "jq"},
        },
        "version": {
            "outdated": {"OpenSSL"},
            "up_to_date": {"golang"},
            "unknown": {"jq"},
            "untracked": {"rust-openssl", "%percent-pkg", "\ud7ff-boundary"},
        },
        "buildsystem": {
            "cmake": {"OpenSSL"},
            "cargo": {"rust-openssl"},
            "custom": {"golang"},
            "autotools": {"jq"},
            "meson": {"%percent-pkg", "\ud7ff-boundary"},
        },
        "check": {"error": errors, "stale": stale, "ok": set(deadlines) - errors - stale},
        "build:rva23": {"succeeded": {"OpenSSL", "golang", "jq"}, "failed": {"rust-openssl"}},
        "build:rva20": {"succeeded": {"golang"}, "failed": {"OpenSSL", "rust-openssl"}},
    }


@st.composite
def _filter_queries(draw: st.DrawFn) -> FilterQuery:
    # Include a legal option missing from the sample. A selected zero must not disappear.
    pool = _members(300)
    pool["security"]["clean"] = set()
    chosen = draw(st.lists(st.sampled_from(tuple(pool)), unique=True))
    return FilterQuery(
        {
            dim: tuple(
                draw(
                    st.lists(st.sampled_from(tuple(pool[dim])), min_size=1, max_size=2, unique=True)
                )
            )
            for dim in chosen
        }
    )


@settings(max_examples=40, deadline=None)
@example(filters=EMPTY_FILTERS, q="", now=600)
@example(filters=FilterQuery({"security": ("clean",)}), q="nonexistent", now=300)
@given(
    filters=_filter_queries(),
    q=st.sampled_from(tuple(_SEARCH)),
    now=st.sampled_from((300, 599, 600, 1000, 1050, 1400, 2000)),
)
def test_facets_match_independent_sets_and_value_substitution(
    query_db: sqlite3.Connection,
    filters: FilterQuery,
    q: str,
    now: int,
) -> None:
    members = _members(now)
    selected = filters.selections

    def matches(except_facet: str = "") -> set[str]:
        names = set(_SEARCH[q])
        for facet, values in selected.items():
            if facet != except_facet:
                names &= {name for v in values for name in members[facet].get(v, set())}
        return names

    result = query_packages(query_db, stream_id="creek", q=q, filters=filters, now=now)
    expected_names = matches()
    assert result.total == len(result.items) == len(expected_names)
    assert {item.name for item in result.items} == expected_names
    for facet, groups in members.items():
        eligible = matches(facet)
        expected = {
            v: len(names & eligible)
            for v, names in groups.items()
            if names & eligible or facet == "check"
        }
        for value in selected.get(facet, ()):
            expected.setdefault(value, 0)
        if expected or not facet.startswith("build:"):
            assert result.facet_counts[facet] == expected
        else:
            assert facet not in result.facet_counts

    # Selecting any offered alternative must reproduce the advertised count.
    for facet, counts in result.facet_counts.items():
        for value, advertised in counts.items():
            page = query_packages(
                query_db,
                stream_id="creek",
                q=q,
                filters=filters.with_facet(facet, (value,)),
                facets=(),
                now=now,
            )
            assert page.total == advertised, (facet, value)


def test_disjunctive_facet_counts_match_closed_form_arithmetic(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    db_path = tmp_path / "arithmetic.sqlite3"
    with closing(open_writer(db_path, now=100)) as writer:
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
        for i, source in enumerate(sources, start=1):
            obs.append(
                _fact(
                    source.name,
                    "obs_build",
                    "failed" if i % 3 == 0 else "succeeded",
                    "{}",
                    "b",
                    100 if i % 10 == 0 else 800,
                    due=1000,
                )
            )
            obs.append(
                _fact(
                    source.name,
                    "security",
                    "vulnerable" if i % 4 == 0 else "clean",
                    "{}",
                    "s",
                    800,
                    due=1000,
                )
            )
        commit_package_batch(writer, sources=sources, observations=obs, now=100)

    with closing(open_reader(db_path)) as reader:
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


def test_successive_staleness_transitions_advance_dynamically_without_writes(
    tmp_path: Path,
    shipped_catalog: ResolvedCatalog,
) -> None:
    db_path = tmp_path / "stale_steps.sqlite3"
    with closing(open_writer(db_path, now=80)) as writer:
        sync_catalog_streams(writer, shipped_catalog, now=80)
        expiry = {"pkg-early": 20, "pkg-late": 30}
        commit_package_batch(
            writer,
            sources=[PackageSourceWrite("creek", n) for n in expiry],
            observations=[
                _fact(n, "security", "clean", "{}", n, ttl, due=999) for n, ttl in expiry.items()
            ],
            now=90,
        )
    with closing(open_reader(db_path)) as reader:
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
