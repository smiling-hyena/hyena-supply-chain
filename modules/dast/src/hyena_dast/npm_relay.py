"""The npm side of the registry relay: a package's dependencies, without a way out.

The npm sandbox used to install only the target tarball. A package whose code requires a
declared dependency at load time then failed on that line, and everything after it went
unobserved. Upstream Dast lets
npm reach ``registry.npmjs.org`` for real; this repository keeps the sandbox off the
internet, so the dependencies come through the same relay PyPI uses.

The path, end to end:

* before the run, the analysis worker reads the target's ``package.json`` (one member of
  the tarball, nothing executed) and works out, from registry metadata only, which names
  npm may ask for -- the allowlist (``prepare_route``);
* in the sandbox, npm is pointed at ``http://<gateway>:8443/``, a small front the DAST VM
  host runs for this run only (``runtime/npm/collectors/registry-front.py``);
* the front forwards GET/HEAD to this relay over the one outbound rule the DAST VM has
  (host to the analysis plane's relay port), adding the token and the run's key;
* this relay serves a packument only for an allowlisted name, rewrites its tarball URLs to
  the front, and serves a tarball only if a packument it served for the same run listed
  it, checked against that packument's integrity.

Everything npm asks for that is not one of those two shapes -- search, audit, publish,
login -- is refused.
"""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from . import pypi_relay

LOGGER = logging.getLogger(__name__)

REGISTRY_HOST = "registry.npmjs.org"
REGISTRY_URL = f"https://{REGISTRY_HOST}"
# The front listens on this port on the run's gateway address. Same number as the PyPI
# sinkhole's registry front, for the same reason: a port of its own is what separates
# npm's registry traffic from the package's.
FRONT_PORT = pypi_relay.REGISTRY_FRONT_PORT
FRONT_BASE_HEADER = "X-Hyena-Front-Base"
# The abbreviated packument: every version's dependencies and dist, without READMEs.
# npm itself asks for this one when installing.
CORGI = "application/vnd.npm.install-v1+json"

MAX_PACKUMENT_BYTES = 32 * 1024 * 1024
MAX_TARBALL_BYTES = pypi_relay.MAX_FILE_BYTES
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_CLOSURE_NAMES = 2000
MAX_CLOSURE_DEPTH = 16
CLOSURE_BUDGET_S = 180.0
CLOSURE_WORKERS = 16
ALLOWLIST_TTL_S = pypi_relay.ALLOWLIST_TTL_S
DEPENDENCY_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies")
# Off unless set to "1": turning it on changes what every npm run installs.
ENABLE_VARIABLE = "HYENA_NPM_RELAY"
# Packuments parsed, rewritten and re-serialised at once. Each one is a parse of up to
# large JSON into objects several times that size; npm asks for many in parallel,
# and the relay's resident memory keeps the high-water mark of all of them at once.
MAX_CONCURRENT_REWRITES = 2
CHUNK_BYTES = 1024 * 1024
# How long an upstream packument is reused, in seconds; 0 fetches every time. Analyses
# ask for the same names over and over: most packuments fetched
# had already been fetched by another analysis within the hour.
# Only the upstream bytes are kept. Rewriting (the front's address, this analysis's
# tarball listing) still happens per request. Short, because a version published since
# the fetch stays invisible until the copy expires.
PACKUMENT_CACHE_VARIABLE = "HYENA_NPM_PACKUMENT_CACHE_S"
PACKUMENT_CACHE_S = 900.0

_NAME = re.compile(r"^(?:@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9._~-][A-Za-z0-9._~-]*$")
_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
_TARBALL_FILE = re.compile(r"^[A-Za-z0-9._~-]{1,214}\.tgz$")
_FRONT_BASE = re.compile(rf"^http://(?:\d{{1,3}}\.){{3}}\d{{1,3}}:{FRONT_PORT}$")


def valid_name(name: str) -> bool:
    return len(name) <= 214 and bool(_NAME.fullmatch(name)) and ".." not in name


def encoded_name(name: str) -> str:
    """The registry path segment for a name: ``@scope%2fname`` for a scoped one."""

    return name.replace("/", "%2f")


# --- semver ranges -------------------------------------------------------------------------
#
# Enough of node-semver to pick the version npm would pick for a dependency edge: the
# highest release satisfying the range. Prereleases are left out unless the range names
# that exact version. A range this does not understand (a git URL, a tag, a path) returns
# None and the caller falls back to the ``latest`` tag -- the allowlist is a best effort;
# a name it misses is refused by the relay, npm fails on it, and the run records that.

Version = tuple[int, int, int]
_VERSION = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
_PARTIAL = re.compile(
    r"^v?(\d+|[xX*])(?:\.(\d+|[xX*])(?:\.(\d+|[xX*])(?:-[0-9A-Za-z.-]+)?)?)?(?:\+[0-9A-Za-z.-]+)?$"
)
_COMPARATOR = re.compile(r"^(<=|>=|<|>|=|\^|~>?)?(.*)$")


def parse_version(text: str) -> tuple[Version, bool] | None:
    """(major, minor, patch), and whether it is a prerelease."""

    match = _VERSION.fullmatch(text.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3))), bool(match.group(4))


def _partial(text: str) -> list[int | None] | None:
    match = _PARTIAL.fullmatch(text)
    if not match:
        return None
    parts: list[int | None] = []
    for group in match.groups():
        if group is None or group in ("x", "X", "*"):
            parts.append(None)
        else:
            parts.append(int(group))
    # 1.x.3 is read as 1.x: everything after the first wildcard is a wildcard.
    for index, value in enumerate(parts):
        if value is None:
            return parts[:index] + [None] * (3 - index)
    return parts


Comparator = tuple[str, Version]


def _bump(parts: list[int | None]) -> Version:
    """The first version above a partial: 1 -> 2.0.0, 1.2 -> 1.3.0."""

    if parts[1] is None:
        return (int(parts[0] or 0) + 1, 0, 0)
    return (int(parts[0] or 0), int(parts[1]) + 1, 0)


def _floor(parts: list[int | None]) -> Version:
    return (int(parts[0] or 0), int(parts[1] or 0), int(parts[2] or 0))


def _simple(operator: str, text: str) -> list[Comparator] | None:
    parts = _partial(text)
    if parts is None:
        return None
    if parts[0] is None:
        # *, x, >=*, ...: anything, except <* which matches nothing.
        return [("<", (0, 0, 0))] if operator == "<" else []
    exact = parts[2] is not None
    if operator in ("", "="):
        if exact:
            return [("=", _floor(parts))]
        return [(">=", _floor(parts)), ("<", _bump(parts))]
    if operator == "^":
        major, minor, patch = _floor(parts)
        if major > 0 or parts[1] is None:
            upper = (major + 1, 0, 0)
        elif minor > 0 or parts[2] is None:
            upper = (0, minor + 1, 0)
        else:
            upper = (0, 0, patch + 1)
        return [(">=", _floor(parts)), ("<", upper)]
    if operator in ("~", "~>"):
        if parts[1] is None:
            return [(">=", _floor(parts)), ("<", _bump(parts))]
        return [(">=", _floor(parts)), ("<", (int(parts[0] or 0), int(parts[1]) + 1, 0))]
    if operator == ">":
        return [(">", _floor(parts))] if exact else [(">=", _bump(parts))]
    if operator == ">=":
        return [(">=", _floor(parts))]
    if operator == "<":
        return [("<", _floor(parts))]
    if operator == "<=":
        return [("<=", _floor(parts))] if exact else [("<", _bump(parts))]
    return None


def _hyphen_upper(text: str) -> list[Comparator] | None:
    parts = _partial(text)
    if parts is None:
        return None
    if parts[0] is None:
        return []
    return [("<=", _floor(parts))] if parts[2] is not None else [("<", _bump(parts))]


def parse_range(text: str) -> list[list[Comparator]] | None:
    """A range as OR-ed sets of AND-ed comparators, or None when it is not a semver range."""

    alternatives: list[list[Comparator]] = []
    for alternative in (text or "").split("||"):
        # ">= 1.2" is legal and means ">=1.2".
        alternative = re.sub(r"(<=|>=|<|>|=|\^|~>?)\s+", r"\1", alternative.strip())
        hyphen = re.fullmatch(r"(\S+)\s+-\s+(\S+)", alternative)
        if hyphen:
            lower = _simple(">=", hyphen.group(1))
            upper = _hyphen_upper(hyphen.group(2))
            if lower is None or upper is None:
                return None
            alternatives.append(lower + upper)
            continue
        comparators: list[Comparator] = []
        for token in alternative.split() or ["*"]:
            match = _COMPARATOR.fullmatch(token)
            simple = _simple(match.group(1) or "", match.group(2)) if match else None
            if simple is None:
                return None
            comparators += simple
        alternatives.append(comparators)
    return alternatives


def _holds(version: Version, comparator: Comparator) -> bool:
    operator, bound = comparator
    return {
        "=": version == bound,
        "<": version < bound,
        "<=": version <= bound,
        ">": version > bound,
        ">=": version >= bound,
    }[operator]


def max_satisfying(versions: Iterable[str], spec: str) -> str | None:
    """The version npm would pick for ``spec``, or None when none fits or spec is not a range."""

    spec = (spec or "").strip()
    alternatives = parse_range(spec)
    if alternatives is None:
        return None
    best: tuple[Version, str] | None = None
    for text in versions:
        parsed = parse_version(text)
        if parsed is None:
            continue
        version, prerelease = parsed
        if prerelease and text.strip().lstrip("v=") != spec.lstrip("v="):
            continue
        if best is not None and version <= best[0]:
            continue
        if any(all(_holds(version, c) for c in comparators) for comparators in alternatives):
            best = (version, text)
    return best[1] if best else None


# --- the allowlist -------------------------------------------------------------------------


def dependency_edges(manifest: Mapping[str, object]) -> list[tuple[str, str]]:
    """(name, range) for every registry dependency a manifest declares.

    ``npm:`` aliases resolve to the package they name. Git, URL, path and workspace specs
    do not come from the registry and are left out.
    """

    edges: list[tuple[str, str]] = []
    for field_name in DEPENDENCY_FIELDS:
        declared = manifest.get(field_name)
        if not isinstance(declared, dict):
            continue
        for name, raw_spec in declared.items():
            spec = str(raw_spec or "").strip()
            if spec.startswith("npm:"):
                alias = spec[len("npm:") :]
                at = alias.rfind("@")
                if at > 0:
                    name, spec = alias[:at], alias[at + 1 :]
                else:
                    name, spec = alias, "latest"
            if re.match(r"^(?:[a-z+]+:|\.{0,2}/|~/|[\w.-]+/[\w.-]+(?:#.*)?$)", spec):
                continue  # git:, file:, workspace:, a path, user/repo
            if valid_name(str(name)):
                edges.append((str(name), spec or "*"))
    return edges


def fetch_packument(name: str) -> dict | None:
    """The registry's abbreviated metadata for one package, or None when it has none."""

    request = urllib.request.Request(
        f"{REGISTRY_URL}/{encoded_name(name)}", headers={"Accept": CORGI}
    )
    try:
        with pypi_relay._OPENER.open(request, timeout=15) as response:
            return json.loads(pypi_relay._read_capped(response, MAX_PACKUMENT_BYTES))
    except pypi_relay._UPSTREAM_ERRORS:
        return None


def resolve_version(packument: Mapping[str, object], spec: str) -> str | None:
    versions = packument.get("versions")
    if not isinstance(versions, dict) or not versions:
        return None
    tags = packument.get("dist-tags")
    tags = tags if isinstance(tags, dict) else {}
    if spec in tags:
        return str(tags[spec])
    chosen = max_satisfying(versions.keys(), spec)
    if chosen is None and parse_range(spec) is None:
        latest = tags.get("latest")
        chosen = str(latest) if latest in versions else None
    return chosen


@dataclass(frozen=True)
class Closure:
    names: frozenset[str]
    # Something was left out: the name cap, the depth cap or the time budget was reached.
    truncated: bool


def dependency_closure(
    edges: Iterable[tuple[str, str]],
    fetch: Callable[[str], dict | None] = fetch_packument,
    *,
    max_names: int = MAX_CLOSURE_NAMES,
    max_depth: int = MAX_CLOSURE_DEPTH,
    budget_s: float = CLOSURE_BUDGET_S,
    workers: int = CLOSURE_WORKERS,
    clock: Callable[[], float] = time.monotonic,
) -> Closure:
    """Names npm may ask for, following each edge to the version it would install.

    Read from registry metadata only. Each name's packument is fetched once; every
    distinct version some edge resolves to is expanded, so two ranges on one package
    contribute both versions' dependencies.
    """

    deadline = clock() + budget_s
    packuments: dict[str, dict | None] = {}
    expanded: set[tuple[str, str]] = set()
    visited: set[tuple[str, str]] = set()
    truncated = False
    frontier = set(edges)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for _depth in range(max_depth + 1):
            frontier -= visited
            if not frontier:
                break
            visited |= frontier
            wanted = sorted({name for name, _ in frontier} - packuments.keys())
            room = max(max_names - len(packuments), 0)
            if len(wanted) > room:
                truncated = True
                wanted = wanted[:room]
            if clock() > deadline:
                # Out of time: allow the names themselves, stop expanding.
                truncated = True
                packuments.update(dict.fromkeys(wanted))
                frontier = set()
                break
            packuments.update(zip(wanted, pool.map(fetch, wanted), strict=True))
            next_frontier: set[tuple[str, str]] = set()
            for name, spec in sorted(frontier):
                packument = packuments.get(name)
                if not packument:
                    continue
                version = resolve_version(packument, spec)
                if version is None or (name, version) in expanded:
                    continue
                expanded.add((name, version))
                manifest = packument["versions"].get(version)  # type: ignore[index]
                if isinstance(manifest, dict):
                    next_frontier.update(dependency_edges(manifest))
            frontier = next_frontier
    truncated = truncated or bool(frontier - visited)
    names = packuments.keys()
    return Closure(names=frozenset(names), truncated=truncated)


def target_manifest(artifact: Path) -> dict:
    """``package/package.json`` of an npm tarball, read into memory only. {} when unreadable."""

    try:
        with tarfile.open(artifact, "r:*") as archive:
            for member in archive:
                if (
                    member.isfile()
                    and member.name.lstrip("./") == "package/package.json"
                    and member.size <= MAX_MANIFEST_BYTES
                ):
                    handle = archive.extractfile(member)
                    if handle is None:
                        return {}
                    data = json.loads(handle.read().decode("utf-8", "replace"))
                    return data if isinstance(data, dict) else {}
    except (OSError, tarfile.TarError, ValueError):
        return {}
    return {}


@dataclass
class AllowlistStore:
    """One JSON file per analysis, beside PyPI's but separate: npm names are not PEP 503."""

    root: Path

    def _path(self, key: str) -> Path:
        if not _KEY.fullmatch(key):
            raise ValueError(f"invalid relay key {key!r}")
        return self.root / f"{key}.json"

    def write(self, key: str, closure: Closure) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        path = self._path(key)
        temporary = path.with_suffix(".tmp")
        payload = {
            "names": sorted(closure.names),
            "truncated": closure.truncated,
            "created_at": time.time(),
        }
        temporary.write_text(json.dumps(payload), encoding="utf-8")
        temporary.replace(path)

    def read(self, key: str) -> set[str] | None:
        try:
            payload = json.loads(self._path(key).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if time.time() - float(payload.get("created_at", 0)) > ALLOWLIST_TTL_S:
            return None
        return {str(name) for name in payload.get("names") or []}

    def remove(self, key: str) -> None:
        with contextlib.suppress(ValueError):
            self._path(key).unlink(missing_ok=True)


def allowlist_root(relay_dir: Path) -> Path:
    return relay_dir / "npm-allowlists"


@dataclass(frozen=True)
class RelayRoute:
    """What one npm analysis hands the DAST VM so its front can reach the relay."""

    url: str
    token: str
    key: str
    names: int = 0
    truncated: bool = False

    def remote_env(self) -> dict[str, str]:
        """What goes on run.sh's command line. The token is not in it: it reaches run.sh
        on standard input (``stdin_text``), because a command line shows in ``ps`` on
        both machines."""
        return {
            "NPM_REGISTRY_RELAY_URL": self.url,
            "NPM_REGISTRY_RELAY_KEY": self.key,
            "NPM_REGISTRY_RELAY_TOKEN_STDIN": "1",
        }

    def stdin_text(self) -> str:
        return self.token + "\n"


def prepare_route(
    artifact: Path,
    key: str,
    environ: Mapping[str, str],
    fetch: Callable[[str], dict | None] = fetch_packument,
) -> RelayRoute | None:
    """Write this analysis's allowlist and return its route, or None when no relay runs.

    The relay is the Pod's (``HYENA_PYPI_RELAY_*``: one server, one port, one firewall
    rule for both ecosystems). npm uses it only with ``HYENA_NPM_RELAY=1``; without it,
    npm stays on the offline install.
    """

    if environ.get(ENABLE_VARIABLE) != "1":
        return None
    url = environ.get(pypi_relay.URL_VARIABLE)
    token_file = environ.get(pypi_relay.TOKEN_FILE_VARIABLE)
    root = environ.get(pypi_relay.DIR_VARIABLE)
    if not (url and token_file and root):
        return None
    try:
        token = Path(token_file).read_text(encoding="utf-8").strip()
    except OSError:
        LOGGER.warning("relay token unreadable at %s; npm runs offline", token_file)
        return None
    if not token:
        return None
    closure = dependency_closure(dependency_edges(target_manifest(artifact)), fetch)
    AllowlistStore(allowlist_root(Path(root))).write(key, closure)
    return RelayRoute(
        url=url, token=token, key=key, names=len(closure.names), truncated=closure.truncated
    )


def release_route(route: RelayRoute, environ: Mapping[str, str]) -> None:
    root = environ.get(pypi_relay.DIR_VARIABLE)
    if root:
        AllowlistStore(allowlist_root(Path(root))).remove(route.key)


# --- serving -------------------------------------------------------------------------------


def _upstream_fetch(url: str, limit: int, accept: str) -> bytes:
    request = urllib.request.Request(url, headers={"Accept": accept})
    with pypi_relay._OPENER.open(request, timeout=pypi_relay.UPSTREAM_TIMEOUT_S) as response:
        return pypi_relay._read_capped(response, limit)


def _upstream_download(url: str, limit: int, write: Callable[[bytes], object]) -> None:
    """Hand a tarball to ``write`` a chunk at a time, refusing one larger than ``limit``."""

    request = urllib.request.Request(url, headers={"Accept": "application/octet-stream"})
    with pypi_relay._OPENER.open(request, timeout=pypi_relay.UPSTREAM_TIMEOUT_S) as response:
        total = 0
        while chunk := response.read(CHUNK_BYTES):
            total += len(chunk)
            if total > limit:
                raise ValueError(f"upstream response larger than {limit} bytes")
            write(chunk)


def _integrity(dist: Mapping[str, object]) -> tuple[str, str] | None:
    """(algorithm, expected digest) a tarball must match: sha512 when given, else sha1."""

    for item in str(dist.get("integrity") or "").split():
        algorithm, _, value = item.partition("-")
        if algorithm == "sha512" and value:
            try:
                return "sha512", base64.b64decode(value, validate=True).hex()
            except ValueError:
                return None
    shasum = str(dist.get("shasum") or "")
    if re.fullmatch(r"[0-9a-f]{40}", shasum):
        return "sha1", shasum
    return None


def rewrite_packument(
    packument: dict, name: str, front_base: str
) -> tuple[dict, dict[str, tuple[str, str]]]:
    """Point every registry tarball at the front and list them with their integrity.

    A tarball hosted anywhere but the registry is left as it is: npm then asks the
    sandbox's sinkhole for it and fails, which the run records.
    """

    prefix = f"{REGISTRY_URL}/{name}/-/"
    listed: dict[str, tuple[str, str]] = {}
    versions = packument.get("versions")
    for manifest in (versions or {}).values() if isinstance(versions, dict) else ():
        dist = manifest.get("dist") if isinstance(manifest, dict) else None
        if not isinstance(dist, dict):
            continue
        tarball = str(dist.get("tarball") or "")
        integrity = _integrity(dist)
        if not tarball.startswith(prefix) or integrity is None:
            continue
        filename = tarball[len(prefix) :]
        if not _TARBALL_FILE.fullmatch(filename):
            continue
        path = f"/{name}/-/{filename}"
        listed[path] = integrity
        dist["tarball"] = f"{front_base}{path}"
    return packument, listed


def packument_name(path: str) -> str | None:
    """The package a packument path names: ``/left-pad``, ``/@scope%2fname``."""

    if not path.startswith("/") or "?" in path:
        return None
    name = urllib.parse.unquote(path[1:])
    return name if valid_name(name) else None


def tarball_name(path: str) -> str | None:
    """The package a tarball path belongs to: ``/@scope/name/-/name-1.0.0.tgz``."""

    head, separator, filename = path.rpartition("/-/")
    if not separator or not _TARBALL_FILE.fullmatch(filename) or "%" in path:
        return None
    name = head[1:] if head.startswith("/") else None
    return name if name and valid_name(name) else None


Fetcher = Callable[[str, int, str], bytes]
Downloader = Callable[[str, int, Callable[[bytes], object]], None]
# A relayed body: bytes, or an open tarball the server copies to the socket and closes.
Body = bytes | BinaryIO


def _open_cached(path: Path) -> BinaryIO | None:
    try:
        handle = path.open("rb")
    except FileNotFoundError:
        return None
    # The analysis VM's prune drops a file nobody has asked for in an hour
    # (hyena_worker.prune); a hit keeps it. The open handle outlives a prune either way.
    with contextlib.suppress(OSError):
        os.utime(path)
    return handle


@dataclass
class NpmRelay:
    """The npm relay's decisions, kept apart from HTTP so they can be tested directly."""

    allowlists: AllowlistStore
    cache_root: Path
    fetch: Fetcher = _upstream_fetch
    download: Downloader = _upstream_download
    packument_cache_s: float = PACKUMENT_CACHE_S
    _rewrites: threading.BoundedSemaphore = field(
        default_factory=lambda: threading.BoundedSemaphore(MAX_CONCURRENT_REWRITES)
    )
    _tarballs: dict[str, dict[str, tuple[str, str]]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _swept_at: float = 0.0

    def handle(self, key: str, path: str, front_base: str | None) -> tuple[int, str, Body]:
        """(status, content type, body) for one relayed GET.

        A tarball comes back as an open file, never read into memory: tarballs
        buffered in memory raise the relay's resident size, and it stays raised.
        """

        self._sweep()
        names = self.allowlists.read(key)
        if names is None:
            self.forget(key)
            return 403, "text/plain", b"no allowlist for this analysis\n"
        if "/-/" in path:
            return self._tarball(key, path)
        name = packument_name(path)
        if name is None:
            return 403, "text/plain", b"not a package metadata path\n"
        if name not in names:
            return 403, "text/plain", b"package not in this analysis's allowlist\n"
        if not front_base or not _FRONT_BASE.fullmatch(front_base):
            return 400, "text/plain", b"front base missing or malformed\n"
        try:
            raw = self._packument(name)
        except pypi_relay._UPSTREAM_ERRORS as error:
            status = 404 if isinstance(error, urllib.error.HTTPError) and error.code == 404 else 502
            return status, "text/plain", f"upstream metadata failed: {error}\n".encode()
        # Fetching stays outside the gate: it is the slow part and holds only bytes.
        with self._rewrites:
            try:
                packument = json.loads(raw)
            except ValueError as error:
                return 502, "text/plain", f"upstream metadata failed: {error}\n".encode()
            del raw
            if not isinstance(packument, dict):
                return 502, "text/plain", b"upstream metadata is not an object\n"
            rewritten, listed = rewrite_packument(packument, name, front_base)
            body = json.dumps(rewritten).encode("utf-8")
            del packument, rewritten
        with self._lock:
            self._tarballs.setdefault(key, {}).update(listed)
        return 200, CORGI, body

    def _packument_dir(self) -> Path:
        return self.cache_root / "npm-packuments"

    def _packument(self, name: str) -> bytes:
        """The upstream packument for name: a copy younger than packument_cache_s, else fetched.

        The copy is only what the registry sent. A failed fetch is not kept, and a copy
        that cannot be written costs only the reuse.
        """

        if self.packument_cache_s <= 0:
            return self.fetch(f"{REGISTRY_URL}/{encoded_name(name)}", MAX_PACKUMENT_BYTES, CORGI)
        cached = self._packument_dir() / f"{hashlib.sha256(name.encode()).hexdigest()}.json"
        try:
            if time.time() - cached.stat().st_mtime < self.packument_cache_s:
                return cached.read_bytes()
        except OSError:
            pass  # absent, or gone between the stat and the read
        raw = self.fetch(f"{REGISTRY_URL}/{encoded_name(name)}", MAX_PACKUMENT_BYTES, CORGI)
        with contextlib.suppress(OSError):
            cached.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                dir=cached.parent, prefix=f".{cached.name}.", suffix=".tmp", delete=False
            ) as sink:
                sink.write(raw)
            Path(sink.name).replace(cached)
        return raw

    def _tarball(self, key: str, path: str) -> tuple[int, str, Body]:
        if tarball_name(path) is None:
            return 403, "text/plain", b"not a package tarball path\n"
        with self._lock:
            expected = self._tarballs.get(key, {}).get(path)
        if expected is None:
            return (
                403,
                "text/plain",
                b"tarball was not listed in metadata served for this analysis\n",
            )
        algorithm, digest = expected
        cached = self.cache_root / f"npm-{algorithm}-{digest}"
        served = _open_cached(cached)
        if served is not None:
            return 200, "application/octet-stream", served
        self.cache_root.mkdir(parents=True, exist_ok=True)
        # A name of its own per download: two runs asking for the same tarball at once
        # used to share one, and the second replace() failed with FileNotFoundError.
        # The ".<name>.<random>.tmp" shape is what the prune clears when a download dies.
        hasher = hashlib.new(algorithm)
        failure: Exception | None = None
        with tempfile.NamedTemporaryFile(
            dir=self.cache_root, prefix=f".{cached.name}.", suffix=".tmp", delete=False
        ) as sink:
            temporary = Path(sink.name)

            def write(chunk: bytes) -> None:
                hasher.update(chunk)
                sink.write(chunk)

            try:
                self.download(f"{REGISTRY_URL}{path}", MAX_TARBALL_BYTES, write)
            except pypi_relay._UPSTREAM_ERRORS as error:
                failure = error
        try:
            if failure is not None:
                return 502, "text/plain", f"upstream tarball failed: {failure}\n".encode()
            if not hmac.compare_digest(hasher.hexdigest(), digest):
                return 502, "text/plain", b"integrity mismatch against the metadata\n"
            temporary.replace(cached)
        finally:
            temporary.unlink(missing_ok=True)
        # Fresh, so the prune (an hour unused) cannot have taken it in between.
        served = _open_cached(cached)
        if served is None:
            return 502, "text/plain", b"cached tarball vanished\n"
        return 200, "application/octet-stream", served

    def forget(self, key: str) -> None:
        with self._lock:
            self._tarballs.pop(key, None)

    def _sweep(self) -> None:
        """Drop tarball listings of finished analyses: a packument lists every version."""

        now = time.monotonic()
        with self._lock:
            if now - self._swept_at < pypi_relay.SWEEP_INTERVAL_S:
                return
            self._swept_at = now
            keys = list(self._tarballs)
        for key in keys:
            if self.allowlists.read(key) is None:
                self.forget(key)
        self._drop_expired_packuments()

    def _drop_expired_packuments(self) -> None:
        """Expired copies, and scratch a write that died left behind, go with the sweep.

        The analysis plane's prune only knows the tarball names at the cache root, so the
        packument copies are this relay's to remove.
        """

        if self.packument_cache_s <= 0:
            return
        now = time.time()
        with contextlib.suppress(OSError):
            for path in self._packument_dir().iterdir():
                with contextlib.suppress(OSError):
                    if now - path.stat().st_mtime >= self.packument_cache_s:
                        path.unlink()
