"""Wiring the daemons to the real registries.

The poller and the collect worker take their registry access as an argument. This is
the argument for live use: ``hyena_collector.registry``, which reads change feeds
and release metadata over HTTPS against its own allowlists and never downloads an
artifact.

The version is resolved here, in the poller, and not in the collect worker. Two
reasons. The queue key is the package **version**, so a package that publishes twice
has to be two rows, and the version has to be known before the row is written.
And the queue then carries names rather than URLs: the collect worker looks the
release up again for itself, so a row that sat in the queue cannot point the download
somewhere the registry no longer does.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from hyena_collector import (
    ESTABLISHED_RESERVE,
    NPM_ABBREVIATED,
    CollectorSafetyError,
    Discovered,
    PassedOver,
    Target,
    TrustedPublishingPriority,
    discover_npm,
    discover_pypi,
    npm_recent_versions,
    read_feed,
    read_metadata,
    read_npm_changes,
    resolve,
    triage_npm,
    trusted_priority_from_env,
)
from hyena_contracts import Ecosystem, PackageRef
from hyena_pipeline import read_checkpoint, write_checkpoint
from sqlalchemy.orm import Session, sessionmaker

from hyena_worker.collect import ResolvedArtifact
from hyena_worker.passed_over import PassedOverLog
from hyena_worker.poller import DiscoveredTarget

LOGGER = logging.getLogger("hyena.worker")

NPM_REGISTRY = "https://registry.npmjs.org"
# Rows read off the npm stream per pass. The window is several times the usual arrival
# rate per pass, so a backlog drains; each row costs one abbreviated-document request.
NPM_WINDOW = 600
# How far back a package's other versions are taken from, and how many. Only for the
# packages picked for their shape: an established package's canary builds are not.
RECENT_VERSION_HOURS = 24
RECENT_VERSIONS_PER_PACKAGE = 2


class CheckpointStore(Protocol):
    """Where a feed was last read to, across restarts."""

    def read(self, ecosystem: str) -> str | None: ...

    def write(self, ecosystem: str, position: str) -> None: ...


@dataclass(frozen=True, slots=True)
class MemoryCheckpointStore:
    """A checkpoint that lives as long as the process.

    The default, so a one-off pass needs no database. A daemon should not use it: a
    restart then re-reads the newest window and skips whatever was published while it
    was down, and nothing afterwards can tell that anything was missed.
    """

    positions: dict[str, str] = field(default_factory=dict)

    def read(self, ecosystem: str) -> str | None:
        return self.positions.get(ecosystem)

    def write(self, ecosystem: str, position: str) -> None:
        self.positions[ecosystem] = position


@dataclass(frozen=True, slots=True)
class DatabaseCheckpointStore:
    """The checkpoint the poller actually runs on."""

    sessions: sessionmaker[Session]

    def read(self, ecosystem: str) -> str | None:
        with self.sessions() as session:
            return read_checkpoint(session, ecosystem)

    def write(self, ecosystem: str, position: str) -> None:
        with self.sessions() as session, session.begin():
            write_checkpoint(session, ecosystem, position)


@dataclass
class _OnePackageMetadata:
    """read_metadata, remembering what it read for one package only.

    Kept per package and then dropped: a full packument can run to megabytes, and a
    pass resolves dozens.
    """

    documents: dict[str, dict[str, Any]] = field(default_factory=dict)

    def __call__(self, url: str) -> dict[str, Any]:
        if url not in self.documents:
            self.documents[url] = read_metadata(url)
        return self.documents[url]


@dataclass
class RegistryDiscoverySource:
    """Reads both change feeds and resolves each name to its current version.

    The npm stream resumes from a checkpoint. It is read before the pass and written
    after the rows it covers are queued -- never before, because a checkpoint ahead of
    the queue is a set of packages nobody will look at and nothing afterwards can tell
    that they were missed.

    PyPI has no checkpoint. Its public feeds carry no serial, so there is nothing to
    resume from and no row is written for it.
    """

    npm_limit: int = 25
    pypi_limit: int = 25
    checkpoints: CheckpointStore = field(default_factory=MemoryCheckpointStore)
    # None keeps the existing metadata-only score. Production enables verified
    # OIDC/Criticality demotion by providing HYENA_CRITICALITY_SNAPSHOT.
    trusted_priority: TrustedPublishingPriority | None = field(
        default_factory=trusted_priority_from_env
    )
    # Names whose version could not be resolved. Recorded rather than raised: one
    # unresolvable package must not cost the whole pass.
    unresolved: list[tuple[str, str]] = field(default_factory=list)
    # What the last pass read off the PyPI feeds, for the log. The feeds carry no
    # position, so this is the only trace of a pass: if intake drops, nothing else records whether
    # the feeds were read
    # and unchanged, read and empty, or not read at all.
    pypi_ledger: dict[str, Any] = field(default_factory=dict)
    # The names at the head of each PyPI feed on the last pass, in feed order.
    pypi_head: tuple[str, ...] = ()
    # Read the whole npm window and pick by shape (hyena_collector.triage). False keeps
    # the feed-order pick, which is what a one-off pass without a budget wants.
    npm_triage: bool = True
    npm_window: int = NPM_WINDOW
    # Places of each pass kept for established packages (hyena_collector.triage).
    npm_established_reserve: int = ESTABLISHED_RESERVE
    # Where passed-over names are kept. None leaves only the counts in the log line.
    passed_over_log: PassedOverLog | None = None
    # What the last npm pass read, picked and passed over, for the log.
    npm_ledger: dict[str, Any] = field(default_factory=dict)

    def poll(self) -> Iterable[DiscoveredTarget]:
        self.unresolved = []
        self.pypi_ledger = {}
        self.npm_ledger = {}
        found: list[DiscoveredTarget] = []

        # A limit of zero turns that registry off: its feed is not read at all, and the
        # npm checkpoint stays where it was. discover_* take at least one row per call,
        # so zero cannot simply be passed through.
        npm_rows: list[Discovered] = []
        npm_reasons: dict[str, str] = {}
        passed: list[PassedOver] = []
        if self.npm_limit > 0:
            since = self._npm_since()
            if self.npm_triage:
                rows, passed, self.npm_ledger = read_npm_changes(
                    read=read_feed, since=since, window=self.npm_window
                )
                triage = triage_npm(
                    rows,
                    budget=self.npm_limit,
                    brief=_npm_brief,
                    reserve=self.npm_established_reserve,
                )
                npm_rows, npm_reasons = triage.selected, triage.reasons
                passed = [*passed, *triage.passed_over]
                self.npm_ledger["triage"] = triage.counts
            else:
                npm_rows, self.npm_ledger = discover_npm(
                    self.npm_limit, read=read_feed, since=since
                )
        pypi_rows: list[Discovered] = []
        if self.pypi_limit > 0:
            pypi_rows, self.pypi_ledger = discover_pypi(self.pypi_limit, read=read_feed)
            self.pypi_head = tuple(row.source_event_id for row in pypi_rows)

        # Other recent versions are taken only up to a fifth of the npm budget, so they
        # widen what a picked package covers without crowding out other packages.
        extra_budget = max(1, self.npm_limit // 5)
        for row in [*npm_rows, *pypi_rows]:
            # One package's document, read once for its latest and its other versions.
            metadata = _OnePackageMetadata()
            target = self._resolve(row, None, metadata)
            if target is None:
                if row.ecosystem is Ecosystem.NPM:
                    # Picked and then not resolvable. A name can still have an abbreviated
                    # document and already a 404 for the full one -- a takedown in progress, which
                    # is exactly what an OSV
                    # comparison asks about afterwards.
                    passed.append(
                        PassedOver(Ecosystem.NPM, row.name, row.source_position, "unresolved")
                    )
                continue
            found.append(target)
            reason = npm_reasons.get(row.name)
            if (
                row.ecosystem is not Ecosystem.NPM
                or reason is None
                or reason.startswith("established")
            ):
                continue
            for version in self._recent_versions(row.name, target.version, metadata):
                if extra_budget <= 0:
                    break
                extra = self._resolve(row, version, metadata)
                if extra is not None:
                    found.append(extra)
                    extra_budget -= 1

        if self.passed_over_log is not None and passed:
            try:
                self.passed_over_log.write(passed)
            except OSError:
                # A full or read-only disk must not stop discovery; the counts still
                # reach the log line.
                LOGGER.exception("could not record %d passed-over names", len(passed))

        # Written last. The caller queues what this returns, so advancing the
        # checkpoint before that would put packages behind a position that says they
        # were already handled.
        checkpoint = (self.npm_ledger.get("checkpoint") or {}).get("seq")
        if isinstance(checkpoint, int):
            self.checkpoints.write(Ecosystem.NPM.value, str(checkpoint))
        return found

    def _resolve(
        self, row: Discovered, version: str | None, metadata: Callable[[str], dict[str, Any]]
    ) -> DiscoveredTarget | None:
        try:
            resolved = resolve(
                Target(ecosystem=row.ecosystem, name=row.name, version=version),
                metadata=metadata,
                trusted_priority=self.trusted_priority,
            )
        except CollectorSafetyError as error:
            self.unresolved.append((row.name, str(error)))
            return None
        resolved_version = resolved.package.version
        if not resolved_version:
            self.unresolved.append((row.name, "registry returned no version"))
            return None
        return DiscoveredTarget(
            ecosystem=row.ecosystem,
            name=row.name,
            version=resolved_version,
            source_event_id=row.source_event_id,
            source_position=row.source_position,
            # Base score comes from the resolved document. When configured,
            # verified registry provenance and Criticality may demote it.
            metadata_risk_score=resolved.metadata_risk_score,
            priority_reasons=resolved.priority_reasons,
            priority_details=resolved.priority_details,
        )

    @staticmethod
    def _recent_versions(name: str, latest: str, metadata: _OnePackageMetadata) -> list[str]:
        document = metadata.documents.get(f"{NPM_REGISTRY}/{name}")
        if document is None:
            return []
        return npm_recent_versions(
            document,
            after=datetime.now(UTC) - timedelta(hours=RECENT_VERSION_HOURS),
            exclude=latest,
            limit=RECENT_VERSIONS_PER_PACKAGE,
        )

    def _npm_since(self) -> int | None:
        stored = self.checkpoints.read(Ecosystem.NPM.value)
        if stored is None:
            return None
        try:
            return int(stored)
        except ValueError:
            # A position this reader cannot use is not a reason to stop: the pass
            # falls back to the newest window, which is where a first run starts.
            self.unresolved.append(("npm-checkpoint", f"unusable stored position {stored!r}"))
            return None


def _npm_brief(name: str) -> dict[str, Any]:
    """npm's abbreviated document for one name: versions and dist-tags, nothing more."""

    return read_metadata(f"{NPM_REGISTRY}/{name}", accept=NPM_ABBREVIATED)


def registry_resolver(package: PackageRef) -> ResolvedArtifact:
    """Look one queued release up again, at the version the row names."""

    if package.version is None:
        raise CollectorSafetyError("a queued release must name its version")
    resolved = resolve(
        Target(ecosystem=package.ecosystem, name=package.name, version=package.version),
        metadata=read_metadata,
    )
    return ResolvedArtifact(
        filename=resolved.filename,
        media_type=resolved.media_type,
        download_url=resolved.download_url,
        expected_sha256=resolved.sha256,
        # npm publishes only the unpacked size, which is not the transfer size. The
        # collector already refuses an oversize Content-Length, so an absent expected
        # size is a missing cross-check, not a missing limit.
        expected_size=resolved.size_bytes,
        published_at=resolved.published_at,
        registry_context=resolved.registry_context,
    )


def ecosystems() -> tuple[Ecosystem, ...]:
    """The ecosystems this wiring can discover and resolve."""

    return (Ecosystem.NPM, Ecosystem.PYPI)
