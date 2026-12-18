# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Core infrastructure kernel independent of specific monitoring domains."""

from lookout.kernel.db import (
    SCHEMA_VERSION,
    MetaState,
    StorageError,
    backup_database,
    open_reader,
    open_writer,
    read_meta_state,
    read_tx,
    reconcile_meta_watermarks,
    write_tx,
)
from lookout.kernel.dependency import (
    DIRTY_DRAIN_BATCH_SIZE,
    FANOUT_INLINE_LIMIT,
    drain_dirty_capabilities,
    query_due_dependency_checks,
)
from lookout.kernel.evidence import (
    FTS_BEARING_DOMAINS,
    ObservationWrite,
    UpstreamEvidenceWrite,
    commit_upstream_evidence,
)
from lookout.kernel.inventory import (
    CapabilitySpec,
    PackageBuildWrite,
    PackageSourceWrite,
)
from lookout.kernel.projection import (
    PROJECTION_DOMAIN_COLUMNS,
    ObsPoll,
    ProjectionCommitResult,
    RequiresEval,
    SpecInventory,
    StalePublicationError,
    UpstreamRequirementsPoll,
    VersionPoll,
    commit_package_batch,
    read_published_head,
    read_synced_head,
)
from lookout.kernel.query import (
    EMPTY_FILTERS,
    MAX_PER_PAGE,
    MAX_QUERY_NODES,
    MAX_SEARCH_LEN,
    MAX_TARGET_FACETS,
    PROJECTION_FACET_COLUMNS,
    FilterQuery,
    PackageQueryResult,
    ProjectedPackageRow,
    QueryError,
    SortOrder,
    normalize_facet_name,
    query_packages,
)
from lookout.kernel.streams import sync_catalog_streams

__all__ = [
    "CapabilitySpec",
    "DIRTY_DRAIN_BATCH_SIZE",
    "EMPTY_FILTERS",
    "FANOUT_INLINE_LIMIT",
    "FTS_BEARING_DOMAINS",
    "FilterQuery",
    "MAX_PER_PAGE",
    "MAX_QUERY_NODES",
    "MAX_SEARCH_LEN",
    "MAX_TARGET_FACETS",
    "MetaState",
    "ObsPoll",
    "ObservationWrite",
    "PROJECTION_DOMAIN_COLUMNS",
    "PROJECTION_FACET_COLUMNS",
    "PackageBuildWrite",
    "PackageQueryResult",
    "PackageSourceWrite",
    "ProjectedPackageRow",
    "ProjectionCommitResult",
    "QueryError",
    "RequiresEval",
    "SCHEMA_VERSION",
    "SortOrder",
    "SpecInventory",
    "StalePublicationError",
    "StorageError",
    "UpstreamEvidenceWrite",
    "UpstreamRequirementsPoll",
    "VersionPoll",
    "backup_database",
    "commit_package_batch",
    "commit_upstream_evidence",
    "drain_dirty_capabilities",
    "normalize_facet_name",
    "open_reader",
    "open_writer",
    "query_due_dependency_checks",
    "query_packages",
    "read_meta_state",
    "read_published_head",
    "read_synced_head",
    "read_tx",
    "reconcile_meta_watermarks",
    "sync_catalog_streams",
    "write_tx",
]
