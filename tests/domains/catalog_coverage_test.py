# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
# SPDX-FileContributor: Jingwiw <wangjingwei@iscas.ac.cn>
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Exercise reviewed catalog identities through the offline query planner."""

from dataclasses import replace

from lookout.config import ResolvedCatalog
from lookout.domains.monitoring import advisory, ecosystems
from lookout.domains.monitoring.inventory import identify_source
from lookout.domains.monitoring.models import Subject
from lookout.domains.rpm_spec.models import SourceIdentity, SpecFileRef
from tests.domains.advisory_test import Replay


def test_native_coverage_keeps_other_monitors(shipped_catalog: ResolvedCatalog) -> None:
    rules = shipped_catalog.policy_for("linux-lts-kmhv2", "creek").monitors
    lts = shipped_catalog.policy_for("linux-lts", "creek")
    assert rules["security"] == lts.monitors["security"]
    assert rules["rpm_spec"]["local_sources"] == ("series",)
    for name in ("rsyslog", "valkey", "linux-lts-kmhv2"):
        policy = shipped_catalog.policy_for(name, "creek")
        subject = Subject(name, "1.2.3", monitors=policy.monitors)
        assert subject.security_provider == "NVD"
    policy = shipped_catalog.policy_for("perl-DateTime", "creek")
    dt = Subject("perl-DateTime", "1.66", "CPAN", "DateTime", monitors=policy.monitors)
    assert ecosystems.requirements_scope(dt, explicit=False) == "check"


def test_reviewed_tag_requires_corroboration_and_never_overrides_a_commit(
    shipped_catalog: ResolvedCatalog,
) -> None:
    name = "libvorbis"
    repo = "https://github.com/xiph/vorbis"
    policy = shipped_catalog.policy_for(name, "creek")
    base = Subject(name, "1.3.7", rpm_version="1.3.7", monitors=policy.monitors)
    spec = SourceIdentity(name, "b" * 40, "1.3.7", (), url=repo)

    def check(src: SourceIdentity, *, expected: bool = False) -> tuple[str, ...] | None:
        subject, _ = identify_source(base, src, shipped_catalog.tracks[name])
        pool = Replay({"results": [{}]})
        finding = dict(advisory.scan([subject], pool))[name]
        assert len(pool.calls) == int(expected)
        assert finding.state == ("no_match" if expected else "unknown")
        return finding.query

    assert check(spec, expected=True) == ("GIT", repo, "v1.3.7")
    assert check(replace(spec, url="https://github.com/another/vorbis")) is None
    for url in (
        "https://github.com/another/vorbis/archive/v1.3.7.tar.gz",
        repo + "/archive/v1.3.8.tar.gz",
        "https://mirror.example.org/unproven.tar.gz",
    ):
        assert check(replace(spec, sources=(SpecFileRef(0, url),))) is None
    commit = "abc12345" * 5
    raw = SpecFileRef(0, f"{repo}/archive/{commit}.tar.gz")
    snapshot = replace(spec, version="1.3.7+git20260101.abc1234", sources=(raw,))
    base = replace(base, version=snapshot.version or "", rpm_version=snapshot.version)
    assert check(snapshot, expected=True) == ("commit", "", commit)
