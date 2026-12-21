# SPDX-FileCopyrightText: (C) 2026 Institute of Software, Chinese Academy of Sciences (ISCAS)
# SPDX-FileCopyrightText: (C) 2026 openRuyi Project Contributors
#
# SPDX-License-Identifier: MulanPSL-2.0

"""Project published artifacts and the requested RPM-MD declarations in one pass."""

import gzip
import re
import xml.etree.ElementTree as ET
import zlib
from collections import defaultdict
from collections.abc import Callable, Set
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO

from lookout.domains.requires.models import ProvidedCapability
from lookout.domains.requires.repository import BinaryProvider, PublishedSource, RepositoryIndex

MAX_REPOMD_BYTES = 256 * 1024
MAX_PRIMARY_BYTES = 16 * 1024 * 1024
MAX_OPEN_BYTES = 160 * 1024 * 1024

_REPO = "{http://linux.duke.edu/metadata/repo}"
_COMMON = "{http://linux.duke.edu/metadata/common}"
_RPM = "{http://linux.duke.edu/metadata/rpm}"
_FLAGS = {"EQ": "=", "LT": "<", "LE": "<=", "GT": ">", "GE": ">="}


@dataclass(frozen=True, slots=True)
class Primary:
    href: str
    digest: str
    timestamp: int
    size: int
    open_size: int
    open_digest: str
    repository: str | None = None
    project: str | None = None


class _Tree(ET.TreeBuilder):
    """Release each package as it closes, retaining only the small index or empty siblings."""

    def __init__(self, consume: Callable[[ET.Element], None] | None = None):
        super().__init__()
        self.consume = consume
        self.depth = self.nodes = 0

    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise ValueError("RPM-MD DTDs are forbidden")

    def start(self, tag: str, attrs: dict[str, str], /) -> ET.Element:
        self.depth += 1
        self.nodes += 1
        # One real texlive-fontsextra package has over 43,000 provides.
        if self.depth > 16 or self.nodes > 100_000:
            raise ValueError("RPM-MD XML structural limit exceeded")
        return super().start(tag, attrs)

    def end(self, tag: str, /) -> ET.Element:
        item = super().end(tag)
        self.depth -= 1
        if self.depth == 1 and self.consume:
            self.consume(item)
            item.clear()
            self.nodes = 0
        return item


def _one(parent: ET.Element, path: str) -> ET.Element:
    (item,) = parent.findall(path)
    return item


def _digest(record: ET.Element, key: str) -> str:
    node = _one(record, _REPO + key)
    value = node.text or ""
    if node.get("type") != "sha256" or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("expected a SHA-256 checksum in repomd")
    return value


def _obs_origin(root: ET.Element) -> tuple[str | None, str | None]:
    tags = {
        item.text
        for item in root.findall(f"{_REPO}tags/{_REPO}repo")
        if item.text and item.text.startswith("obsrepository://")
    }
    if not tags:
        return None, None
    (tag,) = tags
    match = re.fullmatch(r"obsrepository://[^/]+/([^/]+)/([^/]+)", tag)
    if not match:
        raise ValueError("invalid OBS repository tag")
    return match[1], match[2]


def parse_repomd(data: bytes) -> Primary:
    """Require a single primary index and a local, non-redirecting metadata path."""
    if len(data) > MAX_REPOMD_BYTES:
        raise ValueError("repomd exceeds size limit")
    try:
        root = ET.fromstring(data, parser=ET.XMLParser(target=_Tree()))
    except (ET.ParseError, LookupError) as err:
        raise ValueError("malformed repomd XML") from err
    if root.tag != _REPO + "repomd":
        raise ValueError("unexpected repomd root")
    record = _one(root, _REPO + "data[@type='primary']")
    digest = _digest(record, "checksum")
    href = _one(record, _REPO + "location").get("href")
    if href not in ("repodata/primary.xml.gz", f"repodata/{digest}-primary.xml.gz"):
        raise ValueError("invalid primary location")
    size = int(_one(record, _REPO + "size").text or "")
    open_size = int(_one(record, _REPO + "open-size").text or "")
    timestamp = int(_one(record, _REPO + "timestamp").text or "")
    if not (
        0 < size <= MAX_PRIMARY_BYTES
        and 0 < open_size <= MAX_OPEN_BYTES
        and 0 < timestamp <= 253402300799
    ):
        raise ValueError("invalid primary size or timestamp")
    project, repository = _obs_origin(root)
    return Primary(
        href,
        digest,
        timestamp,
        size,
        open_size,
        _digest(record, "open-checksum"),
        repository,
        project,
    )


def _constraint(entry: ET.Element) -> str | None:
    flags = entry.get("flags")
    if flags is None and not {"epoch", "ver", "rel"}.intersection(entry.attrib):
        return None
    version = entry.get("ver")
    epoch = entry.get("epoch", "0")
    if flags not in _FLAGS or not version or not epoch.isascii() or not epoch.isdecimal():
        raise ValueError("invalid RPM-MD capability constraint")
    # A generated capability's EVR may differ from the containing package's EVR.
    prefix = "" if epoch == "0" else f"{epoch}:"
    rel = entry.get("rel")
    release = f"-{rel}" if rel else ""
    return f"{_FLAGS[flags]} {prefix}{version}{release}"


class _Projection:
    """Source records can follow their binaries. Join only after the entire file verifies."""

    def __init__(self, arch: str, wanted: Set[str]) -> None:
        self.arch = arch
        self.wanted = wanted
        self.has_target = False
        self.sources: dict[str, tuple[str, str] | None] = {}
        self.linked: set[str] = set()
        self.claims: defaultdict[str, list[tuple[str, str | None, str | None]]] = defaultdict(list)
        self.offers: defaultdict[str, list[tuple[str, str | None, str, str | None]]] = defaultdict(
            list
        )

    def _source(self, package: ET.Element, name: str) -> str:
        loc = package.find(_COMMON + "location")
        ver = package.find(_COMMON + "version")
        filename = loc.get("href", "").rpartition("/")[2] if loc is not None else ""
        version = ver.get("ver") if ver is not None else None
        # Neither a duplicate basename nor a missing Version can identify a release.
        if filename:
            self.sources[filename] = (
                (name, version) if version and filename not in self.sources else None
            )
        return filename

    def _binary(self, package: ET.Element, fmt: ET.Element, name: str) -> str:
        source = fmt.findtext(_RPM + "sourcerpm") or ""
        if source:
            self.linked.add(source)
        node = package.find(_COMMON + "checksum")
        checksum = None
        if node is not None and node.get("type") == "sha256":
            checksum = node.text
            if not checksum or not re.fullmatch("[0-9a-f]{64}", checksum):
                raise ValueError("invalid binary checksum")
        for entry in _one(fmt, _RPM + "provides"):
            cap = entry.get("name")
            if entry.tag != _RPM + "entry" or not cap:
                raise ValueError("invalid RPM-MD provides entry")
            if cap in self.wanted:
                self.offers[cap].append((name, _constraint(entry), source, checksum))
        for node in fmt.iterfind(_COMMON + "file"):
            if node.text and node.text in self.wanted:
                self.offers[node.text].append((name, None, source, checksum))
        return source

    def consume(self, package: ET.Element) -> None:
        if package.tag != _COMMON + "package" or package.get("type") != "rpm":
            raise ValueError("invalid primary package")
        name = _one(package, _COMMON + "name").text
        arch = _one(package, _COMMON + "arch").text
        if not name or not arch:
            raise ValueError("missing binary identity")
        is_source = arch in ("src", "nosrc")
        if not is_source and arch not in ("noarch", self.arch):
            return
        if arch == self.arch:
            self.has_target = True
        fmt = _one(package, _COMMON + "format")
        key = self._source(package, name) if is_source else self._binary(package, fmt, name)
        if key:
            # Capture ALL claimants of each indexed name, not just today's consumers.
            # Another package can ask for the same name without invalidating the cache.
            for entry in fmt.iterfind(_RPM + "requires/" + _RPM + "entry"):
                cap = entry.get("name")
                if cap and cap in self.wanted:
                    self.claims[key].append((cap, _constraint(entry), None if is_source else name))

    def releases(self) -> dict[str, tuple[PublishedSource, ...]]:
        result: defaultdict[str, list[PublishedSource]] = defaultdict(list)
        for filename, source in self.sources.items():
            if source and filename in self.linked:
                name, version = source
                release = PublishedSource(filename, version, tuple(self.claims[filename]))
                result[name].append(release)
        return {k: tuple(v) for k, v in result.items()}

    def candidates(self, cap: str) -> tuple[BinaryProvider | ProvidedCapability, ...]:
        providers: dict[BinaryProvider, None] = {}
        for name, constraint, filename, checksum in self.offers.get(cap, ()):
            origin = self.sources.get(filename)
            provider = BinaryProvider(
                name, constraint, source_name=origin[0] if origin else None, checksum=checksum,
            )
            providers[provider] = None
        return tuple(providers)


def read_primary(
    primary: Primary, data: bytes, architecture: str, wanted: Set[str], url: str, proof: str
) -> RepositoryIndex:
    """Never return partial or unverifiable results, even if all wanted keys appeared early."""
    if len(data) > MAX_PRIMARY_BYTES or not 0 < primary.open_size <= MAX_OPEN_BYTES:
        raise ValueError("primary exceeds size limit")
    if len(data) != primary.size or sha256(data).hexdigest() != primary.digest:
        raise ValueError("primary size or checksum mismatch")

    projection = _Projection(architecture, wanted)
    parser = ET.XMLParser(target=_Tree(projection.consume))
    digest = sha256()
    size = 0
    try:
        with gzip.GzipFile(fileobj=BytesIO(data), mode="rb") as stream:
            while chunk := stream.read(64 * 1024):
                size += len(chunk)
                if size > primary.open_size:
                    raise ValueError("expanded primary exceeds declared size")
                digest.update(chunk)
                parser.feed(chunk)
        root = parser.close()
    except (OSError, EOFError, zlib.error, ET.ParseError, LookupError) as err:
        raise ValueError("malformed primary XML or gzip") from err
    if size != primary.open_size or digest.hexdigest() != primary.open_digest:
        raise ValueError("expanded primary size or checksum mismatch")
    if root.tag != _COMMON + "metadata" or root.get("packages") != str(len(root)):
        raise ValueError("invalid primary root or package count")
    # Shared noarch packages alone must not make a misplaced target repo look valid.
    if not projection.has_target:
        raise ValueError("primary has no binaries for configured architecture")
    return RepositoryIndex(
        url,
        primary.timestamp,
        primary.digest,
        {cap: projection.candidates(cap) for cap in sorted(wanted)},
        proof,
        projection.releases(),
    )
