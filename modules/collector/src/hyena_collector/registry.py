"""Reading the registries: what is being published, and where one release lives.

Both halves used to live in ``scripts/``, which was fine while a person started every
run. A daemon cannot import a script, so they move here -- unchanged in what they do,
and with the network read injected rather than reached for.

Two allowlists, kept apart on purpose:

* ``DISCOVERY_HOSTS`` is where change feeds are read from.
* ``METADATA_HOSTS`` is where one release is looked up.
* Neither widens ``FetchPolicy.allowed_hosts``, which is where bytes may come from.

Nothing here downloads an artifact. Discovery reads feeds, resolution reads metadata,
and the bytes stay behind ``fetch_artifact`` and its two activation keys.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse
from xml.etree import ElementTree

from hyena_contracts import Ecosystem, PackageRef

from hyena_collector.acceptance import checkpoint_position
from hyena_collector.fetch import CollectorSafetyError
from hyena_collector.priority import assess_npm, assess_pypi
from hyena_collector.trusted_priority import TrustedPublishingPriority

NPM_CHANGES = "https://replicate.npmjs.com/_changes"
PYPI_NEWEST = "https://pypi.org/rss/packages.xml"
# New releases of packages that already exist. The newest-packages feed above only
# carries first registrations, so on its own it cannot see the shape most supply-chain
# compromises take: an established package publishing a malicious version after its
# maintainer account is taken over.
PYPI_UPDATES = "https://pypi.org/rss/updates.xml"

NPM_REGISTRY = "https://registry.npmjs.org"
PYPI_REGISTRY = "https://pypi.org"

DISCOVERY_HOSTS = frozenset({"replicate.npmjs.com", "registry.npmjs.org", "pypi.org"})
METADATA_HOSTS = frozenset({"registry.npmjs.org", "pypi.org"})

FEED_TIMEOUT_SECONDS = 30.0
METADATA_TIMEOUT_SECONDS = 20.0
MAX_FEED_BYTES = 8 * 1024 * 1024

# npm allows scopes; PyPI does not. Both are anchored, so no separator, traversal
# segment or control character can survive into a later URL path.
NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]{0,213}/)?[a-z0-9][a-z0-9._-]{0,213}$")
PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,60}[A-Za-z0-9])?$")

# Reads one URL and returns its body. Injected so a caller decides what may be read
# and a test needs no network.
FeedReader = Callable[[str], bytes]
MetadataReader = Callable[[str], dict[str, Any]]


@dataclass(frozen=True, slots=True)
class Discovered:
    ecosystem: Ecosystem
    name: str
    source_event_id: str
    source_position: str | None


@dataclass(frozen=True, slots=True)
class Target:
    ecosystem: Ecosystem
    name: str
    version: str | None


@dataclass(frozen=True, slots=True)
class ResolvedArtifact:
    package: PackageRef
    filename: str
    media_type: str
    download_url: str
    sha256: str | None
    size_bytes: int | None
    distribution_type: str
    # What the registry says the archive expands to. Recorded for the ledger only:
    # it is not the transfer size and must never be used as an expected size.
    unpacked_size_bytes: int | None = None
    # When the registry says this version was published. None when the document does
    # not say, or says something that is not a timezone-aware timestamp.
    published_at: datetime | None = None
    # Facts about the package's history as of this version's publication, taken from the
    # same document the resolution already read (see npm_registry_context). None when the
    # document does not carry them. Evidence for the verdict, never for the download.
    registry_context: dict[str, Any] | None = None
    # Where this version waits in the analysis queue. The base score comes from this
    # registry document (see priority.py); verified trusted-publishing evidence may
    # demote it. The opposite of registry_context: order, never evidence -- no verdict
    # reads it. None when the document could not be scored.
    metadata_risk_score: int | None = None
    priority_reasons: tuple[str, ...] = ()
    priority_details: dict[str, Any] | None = None


def registry_time(value: object) -> datetime | None:
    """A registry timestamp as an aware datetime, or None for anything else.

    npm writes ``2026-09-14T02:10:05.123Z`` and PyPI ``2026-09-14T02:10:05.123456Z``.
    This is registry-supplied text, so an unparseable or zone-less value is dropped
    rather than guessed at: a wrong publish time would misstate how fast a package was
    caught.
    """

    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


REGISTRY_CONTEXT_VERSION = "hyena-registry-context-v1"
_NPM_TIME_BOOKKEEPING = frozenset({"created", "modified"})
_NPM_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")


def _days_between(earlier: datetime, later: datetime) -> float:
    return round((later - earlier).total_seconds() / 86400, 1)


def _npm_publisher(release: object) -> str | None:
    user = release.get("_npmUser") if isinstance(release, dict) else None
    name = user.get("name") if isinstance(user, dict) else None
    return name.casefold() if isinstance(name, str) and name else None


def _npm_attested(release: object) -> bool:
    dist = release.get("dist") if isinstance(release, dict) else None
    attestations = dist.get("attestations") if isinstance(dist, dict) else None
    return isinstance(attestations, dict) and bool(attestations)


def _npm_install_script(release: object) -> bool:
    if not isinstance(release, dict):
        return False
    scripts = release.get("scripts")
    declared = isinstance(scripts, dict) and any(
        isinstance(scripts.get(name), str) and scripts[name].strip()
        for name in _NPM_INSTALL_SCRIPTS
    )
    return declared or release.get("hasInstallScript") is True


def npm_registry_context(document: dict[str, Any], version: str) -> dict[str, Any] | None:
    """What the packument says about the package's history when ``version`` was published.

    Everything is measured back from that version's own publish time, so a report says
    the same thing whenever it is regenerated: versions published later do not count as
    history. The publisher's account name is compared, never stored. None when the
    document does not date the version.
    """

    times = document.get("time")
    versions = document.get("versions")
    if not isinstance(times, dict) or not isinstance(versions, dict):
        return None
    published = registry_time(times.get(version))
    if published is None:
        return None
    history = sorted(
        (moment, name)
        for name, raw in times.items()
        if name not in _NPM_TIME_BOOKKEEPING
        and name != version
        and (moment := registry_time(raw)) is not None
        and moment < published
    )
    first = min([published, *(moment for moment, _ in history)])
    release = versions.get(version)
    # Unpublished versions keep their time entry but lose their document.
    earlier = [versions[name] for _, name in history if isinstance(versions.get(name), dict)]
    publisher = _npm_publisher(release)
    earlier_publishers = {found for item in earlier if (found := _npm_publisher(item))}
    previous = earlier[-1] if earlier else None
    maintainers = document.get("maintainers")
    return {
        "context_version": REGISTRY_CONTEXT_VERSION,
        "ecosystem": "npm",
        "published_at": published.isoformat(),
        "first_published_at": first.isoformat(),
        "days_since_first_publish": _days_between(first, published),
        "prior_version_count": len(history),
        "publisher_seen_before": (
            publisher in earlier_publishers if publisher and earlier_publishers else None
        ),
        "provenance_attested": _npm_attested(release),
        "previous_provenance_attested": _npm_attested(previous) if previous else None,
        "install_script_added": (
            _npm_install_script(release) and not _npm_install_script(previous) if previous else None
        ),
        "maintainer_count": len(maintainers) if isinstance(maintainers, list) else None,
        "repository_declared": isinstance(release, dict) and bool(release.get("repository")),
    }


# Versions that hold a name rather than ship code.
_NPM_PLACEHOLDER_VERSIONS = frozenset({"0.0.0-stage"})


def npm_recent_versions(
    document: dict[str, Any], *, after: datetime, exclude: str, limit: int
) -> list[str]:
    """Versions other than ``exclude`` published after ``after``, newest first.

    The change stream says a package changed, not which versions it gained. Taking only
    ``latest`` would lose a version in between: a malicious 0.0.5 is never collected
    when 0.0.7 follows it.
    """

    times = document.get("time")
    versions = document.get("versions")
    if not isinstance(times, dict) or not isinstance(versions, dict):
        return []
    recent = sorted(
        (
            (moment, name)
            for name, raw in times.items()
            if name not in _NPM_TIME_BOOKKEEPING
            and name != exclude
            and name not in _NPM_PLACEHOLDER_VERSIONS
            and isinstance(versions.get(name), dict)
            and (moment := registry_time(raw)) is not None
            and moment > after
        ),
        reverse=True,
    )
    return [name for _, name in recent[:limit]]


def _pypi_release_time(files: object) -> datetime | None:
    if not isinstance(files, list):
        return None
    moments = [
        moment
        for entry in files
        if isinstance(entry, dict)
        and (moment := registry_time(entry.get("upload_time_iso_8601"))) is not None
    ]
    return min(moments) if moments else None


def pypi_registry_context(document: dict[str, Any], version: str) -> dict[str, Any] | None:
    """The PyPI counterpart of ``npm_registry_context``, from the project document.

    The JSON API names no uploader and carries no attestation, so those facts are
    recorded as unknown rather than guessed. None when the document has no release
    history (the per-version document) or does not date the version.
    """

    releases = document.get("releases")
    if not isinstance(releases, dict):
        return None
    published = _pypi_release_time(releases.get(version))
    if published is None:
        return None
    earlier = [
        moment
        for name, files in releases.items()
        if name != version
        and (moment := _pypi_release_time(files)) is not None
        and moment < published
    ]
    first = min([published, *earlier])
    info = document.get("info")
    project_urls = info.get("project_urls") if isinstance(info, dict) else None
    return {
        "context_version": REGISTRY_CONTEXT_VERSION,
        "ecosystem": "pypi",
        "published_at": published.isoformat(),
        "first_published_at": first.isoformat(),
        "days_since_first_publish": _days_between(first, published),
        "prior_version_count": len(earlier),
        "publisher_seen_before": None,
        "provenance_attested": None,
        "previous_provenance_attested": None,
        "install_script_added": None,
        "maintainer_count": None,
        "repository_declared": isinstance(project_urls, dict) and bool(project_urls),
    }


def read_feed(url: str) -> bytes:
    """Read one public change feed over HTTPS. Feeds only -- never an artifact."""

    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise CollectorSafetyError("discovery feeds must be read over HTTPS")
    host = (parsed.hostname or "").casefold().rstrip(".")
    if host not in DISCOVERY_HOSTS:
        raise CollectorSafetyError(f"discovery host {host!r} is not on the discovery allowlist")
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json, application/xml",
            "User-Agent": "hyena-collector/0.1",
        },
    )
    with urllib.request.urlopen(request, timeout=FEED_TIMEOUT_SECONDS) as response:
        if response.status != 200:
            raise CollectorSafetyError(f"discovery feed returned status {response.status}")
        payload = response.read(MAX_FEED_BYTES + 1)
    if len(payload) > MAX_FEED_BYTES:
        raise CollectorSafetyError("discovery feed exceeded the response size cap")
    return payload


# Statuses that mean the package itself is not there, as opposed to the registry failing.
_GONE_STATUSES = frozenset({404, 410})


# npm's abbreviated document: versions, dist-tags and dist blocks, without the README,
# the per-version publish times or the maintainers. A fraction of the full packument,
# and enough to tell a package with three versions from one with three thousand.
NPM_ABBREVIATED = "application/vnd.npm.install-v1+json"


def read_metadata(url: str, *, accept: str = "application/json") -> dict[str, Any]:
    """Read registry metadata over HTTPS. Metadata only -- never the artifact itself."""

    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise CollectorSafetyError("registry metadata must be fetched over HTTPS")
    host = (parsed.hostname or "").casefold().rstrip(".")
    if host not in METADATA_HOSTS:
        raise CollectorSafetyError(f"metadata host {host!r} is not on the metadata allowlist")
    request = urllib.request.Request(
        url, headers={"Accept": accept, "User-Agent": "hyena-collector/0.1"}
    )
    try:
        with urllib.request.urlopen(request, timeout=METADATA_TIMEOUT_SECONDS) as response:
            if response.status != 200:
                raise CollectorSafetyError(f"registry metadata returned status {response.status}")
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        # urlopen raises before the status check above can run. A name the registry
        # says is gone (unpublished, removed) is this package's problem, and the caller
        # skips it; an unpublished npm name that raised HTTPError instead would fail
        # every discovery pass, with the checkpoint held in place.
        # Anything else -- a registry outage, rate limiting -- still fails the pass, so the
        # checkpoint does not move past packages nobody could look at.
        if error.code in _GONE_STATUSES:
            raise CollectorSafetyError(f"registry metadata returned status {error.code}") from error
        raise
    if not isinstance(payload, dict):
        raise CollectorSafetyError("registry metadata is not a JSON object")
    return payload


@dataclass(frozen=True, slots=True)
class PassedOver:
    """A feed row that was read and will not be queued, and why.

    Recorded so that a package that later turns out to be malicious can be told apart:
    one the collector never saw, and one it saw and chose not to analyse.
    """

    ecosystem: Ecosystem
    name: str
    source_position: str | None
    reason: str


def read_npm_changes(
    *, read: FeedReader, since: int | None = None, window: int
) -> tuple[list[Discovered], list[PassedOver], dict[str, Any]]:
    """Read one window of the npm change stream and account for every row in it.

    Each usable package comes back once; every other row comes back as passed over with
    its reason. Nothing is cut short, so the checkpoint is the furthest row read and no
    row between two passes goes unaccounted for.
    """

    query = f"descending=true&limit={window}" if since is None else f"since={since}&limit={window}"
    document = json.loads(read(f"{NPM_CHANGES}?{query}").decode("utf-8"))
    rows = document.get("results")
    if not isinstance(rows, list):
        raise CollectorSafetyError("npm change stream did not return a result list")

    found: list[Discovered] = []
    passed: list[PassedOver] = []
    seen: set[str] = set()
    skipped = {"deleted": 0, "design_document": 0, "invalid_name": 0, "duplicate": 0}
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("id") or "")
        sequence = row.get("seq")
        position = str(sequence) if sequence is not None else None
        if row.get("deleted"):
            skipped["deleted"] += 1
            # The registry took it down. The bytes are gone, but the name is exactly
            # what an OSV comparison asks about afterwards.
            if NPM_NAME.match(name):
                passed.append(PassedOver(Ecosystem.NPM, name, position, "deleted"))
            continue
        if not name or name.startswith("_design/"):
            skipped["design_document"] += 1
            continue
        if not NPM_NAME.match(name):
            skipped["invalid_name"] += 1
            continue
        if name in seen:
            skipped["duplicate"] += 1
            continue
        seen.add(name)
        found.append(
            Discovered(
                ecosystem=Ecosystem.NPM,
                name=name,
                source_event_id=f"npm-seq-{sequence}",
                source_position=position,
            )
        )

    highest = max((int(row["seq"]) for row in rows if isinstance(row.get("seq"), int)), default=0)
    position = highest or checkpoint_position({"seq": document.get("last_seq") or ""})
    ledger = {
        "source": NPM_CHANGES,
        "rows_read": len(rows),
        "skipped": skipped,
        "read_from": since,
        "checkpoint": {"seq": position} if position else None,
        "resumable": True,
    }
    return found, passed, ledger


def discover_npm(
    limit: int, *, read: FeedReader, since: int | None = None
) -> tuple[list[Discovered], dict[str, Any]]:
    """Take up to ``limit`` packages off the npm change stream, in feed order.

    With ``since`` the stream is read forward from that sequence, which is how a
    repeated run covers the packages published between the two runs instead of
    re-reading the newest window and leaving a hole in the middle. Without it the run
    starts from the newest rows, because a first run has no position to resume from.
    """

    # Ask for more rows than requested: the stream also carries deletions and design
    # documents, and the same package can change twice inside one window.
    window = max(limit * 5, 50)
    rows, _, ledger = read_npm_changes(read=read, since=since, window=window)
    found = rows[:limit]
    if len(rows) > limit and since is not None:
        # Resume from the last row taken. Resuming from the furthest row read
        # would drop every row between the two on each pass, most of the npm stream.
        last = found[-1].source_position
        ledger["checkpoint"] = {"seq": int(last)} if last and last.isdigit() else None
    return found, ledger


def discover_pypi(
    limit: int, *, read: FeedReader, feeds: tuple[str, ...] = (PYPI_UPDATES, PYPI_NEWEST)
) -> tuple[list[Discovered], dict[str, Any]]:
    """Take the newest PyPI activity off the public feeds.

    Both feeds are read. A new release of an existing package is what a taken-over
    maintainer account publishes, and the newest-packages feed does not carry those at
    all -- reading only that feed made the whole class invisible.

    The limit is shared between the feeds rather than filled in feed order. Filled in
    order, the updates feed alone held more names than the limit, so a pass took all its
    names from it and none from the newest-packages feed -- where a squatted or throwaway name first
    appears. Each feed
    now gets an equal share (the remainder to the earlier feeds), and a share a feed
    cannot fill passes to the others.
    """

    per_feed: dict[str, int] = {}
    candidates: dict[str, list[Discovered]] = {}
    seen: set[str] = set()
    skipped = {"no_project_link": 0, "invalid_name": 0, "duplicate": 0}
    rows_read = 0
    for feed in feeds:
        root = ElementTree.fromstring(read(feed).decode("utf-8"))
        entries = root.findall("./channel/item")
        per_feed[feed] = len(entries)
        rows_read += len(entries)
        candidates[feed] = _pypi_feed_candidates(feed, entries, seen, skipped)

    shares = {feed: limit // len(feeds) for feed in feeds} if feeds else {}
    for feed in feeds[: limit % len(feeds)] if feeds else ():
        shares[feed] += 1
    taken = {feed: rows[: shares[feed]] for feed, rows in candidates.items()}
    spare = limit - sum(len(rows) for rows in taken.values())
    for feed, rows in candidates.items():
        if spare <= 0:
            break
        extra = rows[len(taken[feed]) : len(taken[feed]) + spare]
        taken[feed] = [*taken[feed], *extra]
        spare -= len(extra)
    found = [row for feed in feeds for row in taken[feed]]

    ledger = {
        "source": ", ".join(feeds),
        "rows_read": rows_read,
        "rows_per_feed": per_feed,
        "taken_per_feed": {feed: len(rows) for feed, rows in taken.items()},
        "skipped": skipped,
        "checkpoint": None,
        "resumable": False,
        "note": (
            "PyPI's serial changelog is not open to anonymous clients; "
            "these feeds carry no resumable position."
        ),
    }
    return found, ledger


def _pypi_feed_candidates(
    feed: str, entries: list[Any], seen: set[str], skipped: dict[str, int]
) -> list[Discovered]:
    """Every usable project name on one feed, in feed order, not seen on an earlier feed."""

    found: list[Discovered] = []
    for item in entries:
        link = (item.findtext("link") or "").strip()
        parsed = urlparse(link)
        parts = [part for part in parsed.path.split("/") if part]
        if parsed.hostname != "pypi.org" or len(parts) < 2 or parts[0] != "project":
            skipped["no_project_link"] += 1
            continue
        name = parts[1]
        if not PYPI_NAME.match(name):
            skipped["invalid_name"] += 1
            continue
        if name in seen:
            skipped["duplicate"] += 1
            continue
        seen.add(name)
        # Which feed a name came off is the difference between a package that has
        # just appeared and one that has just published a new version, and those are
        # not the same thing to look at.
        kind = "update" if feed == PYPI_UPDATES else "new"
        found.append(
            Discovered(
                ecosystem=Ecosystem.PYPI,
                name=name,
                source_event_id=f"pypi-rss-{kind}-{name}",
                # Neither feed exposes a serial, so there is no position to resume from.
                source_position=None,
            )
        )
    return found


def resolve_npm(
    target: Target,
    *,
    metadata: MetadataReader,
    trusted_priority: TrustedPublishingPriority | None = None,
) -> ResolvedArtifact:
    document = metadata(f"{NPM_REGISTRY}/{target.name}")
    version = target.version or str((document.get("dist-tags") or {}).get("latest") or "")
    if not version:
        raise CollectorSafetyError("npm package has no resolvable version")
    release = (document.get("versions") or {}).get(version)
    if not isinstance(release, dict):
        raise CollectorSafetyError("npm version is not present in the registry document")
    dist = release.get("dist")
    if not isinstance(dist, dict):
        raise CollectorSafetyError("npm release has no dist block")
    tarball = str(dist.get("tarball") or "")
    if not tarball:
        raise CollectorSafetyError("npm release has no tarball URL")
    # npm's dist.shasum is SHA-1; the store verifies SHA-256, so it is not usable
    # as expected_sha256 (see the sha256=None below).
    unpacked = dist.get("unpackedSize")
    priority = assess_npm(document, version, package_name=target.name)
    score, reasons = priority.score, priority.reasons
    if trusted_priority is not None:
        score, reasons = trusted_priority.npm(release, target.name, version, score, reasons)
    return ResolvedArtifact(
        package=PackageRef(ecosystem=Ecosystem.NPM, name=target.name, version=version),
        filename=tarball.rsplit("/", 1)[-1],
        media_type="application/octet-stream",
        download_url=tarball,
        # Deliberately not passed as expected_sha256: npm's `shasum` is SHA-1 and the
        # store verifies SHA-256. The store still records the digest it computed, so
        # the artifact is fingerprinted either way -- it just is not pre-declared.
        sha256=None,
        # No expected size either. The npm registry publishes `unpackedSize`, which is
        # what the tarball expands to, and the transfer is the gzipped archive -- the
        # two never match, so declaring it failed every npm package on the
        # Content-Length check. npm publishes no compressed size, so the cap moves to
        # the response headers: fetch_artifact refuses a Content-Length over the limit
        # before any body byte is read, and the streaming limit is the backstop.
        size_bytes=None,
        distribution_type="npm-tarball",
        unpacked_size_bytes=int(unpacked) if isinstance(unpacked, int) else None,
        # The packument keeps one publish time per version under `time`.
        published_at=registry_time((document.get("time") or {}).get(version)),
        registry_context=npm_registry_context(document, version),
        metadata_risk_score=score,
        priority_reasons=reasons,
        priority_details=priority.details,
    )


def resolve_pypi(
    target: Target,
    *,
    metadata: MetadataReader,
    trusted_priority: TrustedPublishingPriority | None = None,
) -> ResolvedArtifact:
    # Always the project document, even for a pinned version. It is the same one request
    # the per-version document was, and it is the only one that still carries the release
    # history the registry context is measured from.
    document = metadata(f"{PYPI_REGISTRY}/pypi/{target.name}/json")
    info = document.get("info")
    urls = document.get("urls")
    if not isinstance(info, dict) or not isinstance(urls, list):
        raise CollectorSafetyError("pypi metadata is missing info or urls")
    version = target.version or str(info.get("version") or "")
    if not version:
        raise CollectorSafetyError("pypi package has no resolvable version")
    releases = document.get("releases")
    if isinstance(releases, dict) and isinstance(releases.get(version), list):
        files = releases[version]
    elif version == str(info.get("version") or ""):
        files = urls
    else:
        raise CollectorSafetyError("pypi version is not present in the project document")
    # Prefer the sdist: it is what the PyPI DAST runtime builds and installs.
    entries = [entry for entry in files if isinstance(entry, dict)]
    chosen = next((e for e in entries if e.get("packagetype") == "sdist"), None)
    chosen = chosen or next((e for e in entries if e.get("packagetype") == "bdist_wheel"), None)
    if chosen is None:
        raise CollectorSafetyError("pypi release has no sdist or wheel")
    digests = chosen.get("digests")
    sha256 = str(digests.get("sha256")) if isinstance(digests, dict) else None
    size = chosen.get("size")
    priority = assess_pypi(document, version, package_name=target.name)
    score, reasons = priority.score, priority.reasons
    if trusted_priority is not None:
        score, reasons = trusted_priority.pypi(chosen, target.name, version, score, reasons)
    return ResolvedArtifact(
        package=PackageRef(ecosystem=Ecosystem.PYPI, name=target.name, version=version),
        filename=str(chosen.get("filename") or f"{target.name}-{version}"),
        media_type="application/octet-stream",
        download_url=str(chosen.get("url") or ""),
        sha256=sha256,
        size_bytes=int(size) if isinstance(size, int) else None,
        distribution_type=str(chosen.get("packagetype") or "sdist"),
        # The upload time of the file that will be downloaded. A release's files can be
        # uploaded minutes apart; this is the one that is analysed.
        published_at=registry_time(chosen.get("upload_time_iso_8601")),
        registry_context=pypi_registry_context(document, version),
        metadata_risk_score=score,
        priority_reasons=reasons,
        priority_details=priority.details,
    )


def resolve(
    target: Target,
    *,
    metadata: MetadataReader,
    trusted_priority: TrustedPublishingPriority | None = None,
) -> ResolvedArtifact:
    """Resolve one target through its own registry."""

    if target.ecosystem is Ecosystem.NPM:
        return resolve_npm(target, metadata=metadata, trusted_priority=trusted_priority)
    if target.ecosystem is Ecosystem.PYPI:
        return resolve_pypi(target, metadata=metadata, trusted_priority=trusted_priority)
    raise CollectorSafetyError(f"no resolver for ecosystem {target.ecosystem.value!r}")
