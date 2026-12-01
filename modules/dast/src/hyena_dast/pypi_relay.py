"""The PyPI relay: dependency downloads for the PyPI sandbox without giving it a way out.

The sandbox's pip resolves and installs a package's whole dependency closure, so the
dependencies' own install hooks run under the same observation as the package. It never
talks to PyPI itself. The DAST VM has no outbound network (VPC deny-egress, host OUTPUT
DROP, attested as ``egress_blocked``); the sandbox's sinkhole terminates pip's TLS for
``pypi.org`` and ``files.pythonhosted.org`` on its registry front port and hands each
request to this relay, which runs in the analysis Pod and reaches PyPI through the Pod's
own network. The one new path out of the DAST VM is its host to this relay's port.

Nothing the package under analysis chooses reaches PyPI verbatim. The relay serves:

* ``/simple/<name>/`` index pages, only for names in the analysis's allowlist -- the
  target's declared dependencies and theirs, worked out here from registry metadata
  before the run (nothing is executed to compute it), plus common build requirements;
* files listed on an index page it served for the same analysis, checked against the
  sha256 that page gave.

Index pages are rewritten so pip fetches files through the same front port, and stripped
of PEP 658 metadata attributes so pip never asks for a path no page listed.
"""

from __future__ import annotations

import contextlib
import ctypes
import email
import hashlib
import hmac
import http.client
import json
import logging
import os
import re
import secrets
import shutil
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, BinaryIO

if TYPE_CHECKING:
    from .npm_relay import NpmRelay

LOGGER = logging.getLogger(__name__)

RELAY_PORT = 8765
# The sinkhole port pip is pointed at (``--index-url https://pypi.org:8443/simple``). A
# distinct port is what lets the runtime tell registry traffic from the package's own.
REGISTRY_FRONT_PORT = 8443
TOKEN_HEADER = "X-Hyena-Relay-Token"
INDEX_HOST = "pypi.org"
FILES_HOST = "files.pythonhosted.org"

# Build backends and what they pull in, and the imports a setup.py most often makes
# without declaring them (the runtime's build retry adds those to the build requirements).
BASE_REQUIREMENTS = (
    "setuptools",
    "wheel",
    "setuptools-scm",
    "packaging",
    "hatchling",
    "hatch-vcs",
    "flit-core",
    "poetry-core",
    "pdm-backend",
    "cython",
    "requests",
    "urllib3",
    "certifi",
    "charset-normalizer",
    "idna",
    "psutil",
    "six",
    # Build requirements that the
    # latest-release closure does not reach -- setup_requires, markers, pinned older releases.
    "pbr",
    "pycparser",
    "cffi",
    "tomlkit",
    "tomli",
    "trove-classifiers",
    "typing-extensions",
    "pathspec",
    "pluggy",
    "editables",
    "setuptools-rust",
    "maturin",
    "scikit-build-core",
    "meson-python",
    "pyproject-metadata",
    # uv's build backend, declared by newer sdists.
    "uv-build",
)

MAX_INDEX_BYTES = 10 * 1024 * 1024
MAX_FILE_BYTES = 150 * 1024 * 1024
MAX_CLOSURE_NAMES = 250
MAX_CLOSURE_DEPTH = 4
UPSTREAM_TIMEOUT_S = 30
ALLOWLIST_TTL_S = 3 * 60 * 60
# How often a relay drops what it listed for analyses that are over. The worker removes an
# analysis's allowlist when the run ends; the relay is another process and only learned
# that when the same analysis asked again, which a finished run never does. With the npm
# front on, every analysis's listed tarballs would stay in the relay and grow its
# memory without bound.
SWEEP_INTERVAL_S = 60.0
CLOSURE_BUDGET_S = 60.0
MAX_METADATA_BYTES = 1024 * 1024

_NAME = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")
_INDEX_PATH = re.compile(r"^/simple/([A-Za-z0-9._-]{1,200})/?$")
_FILE_PATH = re.compile(r"^/packages/[A-Za-z0-9/._+-]{1,400}$")
_FILE_LINK = re.compile(
    r'href="https://files\.pythonhosted\.org(/packages/[^"#\s]{1,400})#sha256=([0-9a-f]{64})"'
)
_METADATA_ATTRIBUTES = re.compile(r'\s(?:data-dist-info-metadata|data-core-metadata)="[^"]*"')


def normalize(name: str) -> str:
    """PEP 503 project name normalization."""

    return re.sub(r"[-_.]+", "-", name).lower()


def requirement_names(requirements: Iterable[str]) -> set[str]:
    """Project names in Requires-Dist lines. Markers and extras are ignored on purpose:
    the allowlist is a superset of what pip may ask for, never a subset."""

    names: set[str] = set()
    for line in requirements:
        match = _NAME.match(line or "")
        if match:
            names.add(normalize(match.group(1)))
    return names


def _read_capped(response, limit: int) -> bytes:
    data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"upstream response larger than {limit} bytes")
    return data


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
# What reading an upstream response can raise. http.client.IncompleteRead (an
# HTTPException, not an OSError) is a chunked response cut off mid-body; left out, it
# escaped the relay and left a download's scratch file behind.
_UPSTREAM_ERRORS = (urllib.error.URLError, OSError, ValueError, http.client.HTTPException)


def fetch_project_json(name: str) -> dict | None:
    """PyPI's JSON metadata for one project, or None when it has none."""

    url = f"https://{INDEX_HOST}/pypi/{normalize(name)}/json"
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with _OPENER.open(request, timeout=10) as response:
            return json.loads(_read_capped(response, MAX_INDEX_BYTES))
    except _UPSTREAM_ERRORS:
        return None


def dependency_closure(
    roots: Iterable[str],
    fetch: Callable[[str], dict | None] = fetch_project_json,
    *,
    max_names: int = MAX_CLOSURE_NAMES,
    max_depth: int = MAX_CLOSURE_DEPTH,
    budget_s: float = CLOSURE_BUDGET_S,
    clock: Callable[[], float] = time.monotonic,
) -> set[str]:
    """Names reachable from ``roots`` through each project's latest Requires-Dist.

    Read from registry metadata only -- nothing is built or run. Bounded in depth, size
    and time; what falls past the bound is simply not allowed, and pip fails on it in the
    sandbox, where the failure is recorded.
    """

    deadline = clock() + budget_s
    seen: set[str] = set()
    frontier = sorted({normalize(name) for name in roots})
    for _depth in range(max_depth + 1):
        next_frontier: set[str] = set()
        for name in frontier:
            if name in seen or len(seen) >= max_names:
                continue
            if clock() > deadline:
                # Out of time: keep the name itself, stop expanding.
                seen.add(name)
                continue
            seen.add(name)
            data = fetch(name)
            info = (data or {}).get("info") or {}
            requires = info.get("requires_dist") or []
            if isinstance(requires, list):
                next_frontier |= requirement_names(str(item) for item in requires)
        frontier = sorted(next_frontier - seen)
        if not frontier:
            break
    return seen


def analysis_allowlist(
    requires_dist: Iterable[str],
    fetch: Callable[[str], dict | None] = fetch_project_json,
) -> set[str]:
    """What the sandbox may ask the registry for, for one package."""

    return dependency_closure(requirement_names(requires_dist) | set(BASE_REQUIREMENTS), fetch)


def _requires_from_metadata(text: str) -> list[str]:
    message = email.message_from_string(text)
    return [str(value) for value in message.get_all("Requires-Dist") or []]


def declared_requirements(artifact: Path) -> list[str]:
    """Requires-Dist of a wheel or sdist, read from its metadata file only.

    Nothing is extracted to disk or executed: one member is read into memory, capped.
    A wheel's is ``*.dist-info/METADATA``; an sdist's is the top-level ``PKG-INFO``.
    Anything unreadable yields no requirements -- the allowlist then holds only the
    build requirements, and pip fails on the rest inside the sandbox.
    """

    try:
        if zipfile.is_zipfile(artifact):
            with zipfile.ZipFile(artifact) as archive:
                for info in archive.infolist():
                    parts = info.filename.split("/")
                    wanted = (
                        len(parts) == 2
                        and parts[0].endswith(".dist-info")
                        and parts[1] == "METADATA"
                    ) or (len(parts) == 2 and parts[1] == "PKG-INFO")
                    if wanted and info.file_size <= MAX_METADATA_BYTES:
                        return _requires_from_metadata(
                            archive.read(info).decode("utf-8", "replace")
                        )
            return []
        with tarfile.open(artifact, "r:*") as archive:
            for member in archive:
                parts = member.name.split("/")
                if (
                    member.isfile()
                    and len(parts) == 2
                    and parts[1] == "PKG-INFO"
                    and member.size <= MAX_METADATA_BYTES
                ):
                    handle = archive.extractfile(member)
                    if handle is None:
                        return []
                    return _requires_from_metadata(handle.read().decode("utf-8", "replace"))
    except (OSError, tarfile.TarError, zipfile.BadZipFile, ValueError):
        return []
    return []


@dataclass(frozen=True)
class RelayRoute:
    """What one PyPI analysis needs to reach the relay through the sinkhole."""

    url: str
    token: str
    key: str

    def remote_env(self) -> dict[str, str]:
        return {
            "PYPI_REGISTRY_RELAY_URL": self.url,
            "PYPI_REGISTRY_RELAY_TOKEN": self.token,
            "PYPI_REGISTRY_RELAY_KEY": self.key,
        }


URL_VARIABLE = "HYENA_PYPI_RELAY_URL"
TOKEN_FILE_VARIABLE = "HYENA_PYPI_RELAY_TOKEN_FILE"
DIR_VARIABLE = "HYENA_PYPI_RELAY_DIR"


def prepare_route(
    artifact: Path,
    key: str,
    environ: Mapping[str, str],
    fetch: Callable[[str], dict | None] = fetch_project_json,
) -> RelayRoute | None:
    """Write this analysis's allowlist and return its route, or None when no relay runs."""

    url = environ.get(URL_VARIABLE)
    token_file = environ.get(TOKEN_FILE_VARIABLE)
    root = environ.get(DIR_VARIABLE)
    if not (url and token_file and root):
        return None
    try:
        token = Path(token_file).read_text(encoding="utf-8").strip()
    except OSError:
        LOGGER.warning("PyPI relay token unreadable at %s; running without the relay", token_file)
        return None
    if not token:
        return None
    names = analysis_allowlist(declared_requirements(artifact), fetch)
    AllowlistStore(Path(root) / "allowlists").write(key, names)
    return RelayRoute(url=url, token=token, key=key)


def release_route(route: RelayRoute, environ: Mapping[str, str]) -> None:
    root = environ.get(DIR_VARIABLE)
    if root:
        AllowlistStore(Path(root) / "allowlists").remove(route.key)


@dataclass
class AllowlistStore:
    """One JSON file per analysis, written by the analysis worker, read by the relay."""

    root: Path

    def _path(self, key: str) -> Path:
        if not _KEY.fullmatch(key):
            raise ValueError(f"invalid relay key {key!r}")
        return self.root / f"{key}.json"

    def write(self, key: str, names: Iterable[str]) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        path = self._path(key)
        temporary = path.with_suffix(".tmp")
        payload = {"names": sorted({normalize(n) for n in names}), "created_at": time.time()}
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


def new_token() -> str:
    return secrets.token_urlsafe(32)


def rewrite_index(html: str) -> tuple[str, dict[str, str]]:
    """Point file links at the front port, drop PEP 658 attributes, and list the files."""

    links = {path: digest for path, digest in _FILE_LINK.findall(html)}
    rewritten = html.replace(
        f"https://{FILES_HOST}/packages/", f"https://{FILES_HOST}:{REGISTRY_FRONT_PORT}/packages/"
    )
    return _METADATA_ATTRIBUTES.sub("", rewritten), links


Fetcher = Callable[[str, int], bytes]


def _fetch_upstream(url: str, limit: int) -> bytes:
    request = urllib.request.Request(url, headers={"Accept": "text/html"})
    with _OPENER.open(request, timeout=UPSTREAM_TIMEOUT_S) as response:
        return _read_capped(response, limit)


Downloader = Callable[[str, int, Callable[[bytes], object]], None]


def _download_upstream(url: str, limit: int, write: Callable[[bytes], object]) -> None:
    """Hand a package file to ``write`` a chunk at a time, refusing one larger than ``limit``.

    The same shape as npm_relay's tarball download: a wheel can be large, and reading it
    whole holds that much per concurrent request.
    """

    request = urllib.request.Request(url, headers={"Accept": "application/octet-stream"})
    with _OPENER.open(request, timeout=UPSTREAM_TIMEOUT_S) as response:
        total = 0
        while chunk := response.read(_COPY_CHUNK_BYTES):
            total += len(chunk)
            if total > limit:
                raise ValueError(f"upstream response larger than {limit} bytes")
            write(chunk)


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
class Relay:
    """The relay's decisions, kept apart from HTTP so they can be tested directly."""

    allowlists: AllowlistStore
    token: str
    cache_root: Path
    fetch: Fetcher = _fetch_upstream
    download: Downloader = _download_upstream
    _links: dict[str, dict[str, str]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _swept_at: float = 0.0

    def authorized(self, presented: str | None) -> bool:
        return bool(presented) and hmac.compare_digest(presented.encode(), self.token.encode())

    def handle(self, key: str, host: str, path: str) -> tuple[int, str, bytes | BinaryIO]:
        """(status, content type, body) for one relayed GET."""

        self._sweep()
        names = self.allowlists.read(key)
        if names is None:
            self.forget(key)  # the run is over (or never started): drop what it listed
            return 403, "text/plain", b"no allowlist for this analysis\n"
        if host == INDEX_HOST:
            match = _INDEX_PATH.fullmatch(path)
            if not match:
                return 403, "text/plain", b"not an index path\n"
            name = normalize(match.group(1))
            if name not in names:
                return 403, "text/plain", b"project not in this analysis's allowlist\n"
            try:
                html = self.fetch(f"https://{INDEX_HOST}/simple/{name}/", MAX_INDEX_BYTES)
            except _UPSTREAM_ERRORS as error:
                return 502, "text/plain", f"upstream index failed: {error}\n".encode()
            rewritten, links = rewrite_index(html.decode("utf-8", "replace"))
            with self._lock:
                self._links.setdefault(key, {}).update(links)
            return 200, "text/html; charset=utf-8", rewritten.encode("utf-8")
        if host == FILES_HOST:
            if not _FILE_PATH.fullmatch(path) or ".." in path:
                return 403, "text/plain", b"not a package file path\n"
            with self._lock:
                digest = self._links.get(key, {}).get(path)
            if digest is None:
                return (
                    403,
                    "text/plain",
                    b"file was not listed on an index page served for this analysis\n",
                )
            cached = self.cache_root / digest
            served = _open_cached(cached)
            if served is not None:
                return 200, "application/octet-stream", served
            # Never fetched, or pruned a moment ago: fetch it again.
            return self._download(path, digest, cached)
        return 403, "text/plain", b"host not relayed\n"

    def _download(self, path: str, digest: str, cached: Path) -> tuple[int, str, bytes | BinaryIO]:
        self.cache_root.mkdir(parents=True, exist_ok=True)
        # A name of its own per download: two runs asking for the same file at once
        # shared ".<digest>.tmp", and the second replace() failed with FileNotFoundError.
        # The prune clears any ".*.tmp" a download that died left behind.
        hasher = hashlib.sha256()
        failure: Exception | None = None
        with tempfile.NamedTemporaryFile(
            dir=self.cache_root, prefix=f".{digest}.", suffix=".tmp", delete=False
        ) as sink:
            temporary = Path(sink.name)

            def write(chunk: bytes) -> None:
                hasher.update(chunk)
                sink.write(chunk)

            try:
                self.download(f"https://{FILES_HOST}{path}", MAX_FILE_BYTES, write)
            except _UPSTREAM_ERRORS as error:
                failure = error
        try:
            if failure is not None:
                return 502, "text/plain", f"upstream file failed: {failure}\n".encode()
            if not hmac.compare_digest(hasher.hexdigest(), digest):
                return 502, "text/plain", b"sha256 mismatch against the index page\n"
            temporary.replace(cached)
        finally:
            temporary.unlink(missing_ok=True)
        # Fresh, so the prune (an hour unused) cannot have taken it in between.
        served = _open_cached(cached)
        if served is None:
            return 502, "text/plain", b"cached file vanished\n"
        return 200, "application/octet-stream", served

    def forget(self, key: str) -> None:
        with self._lock:
            self._links.pop(key, None)

    def _sweep(self) -> None:
        """Drop the listings of analyses whose allowlist is gone (finished or expired)."""

        now = time.monotonic()
        with self._lock:
            if now - self._swept_at < SWEEP_INTERVAL_S:
                return
            self._swept_at = now
            keys = list(self._links)
        for key in keys:
            if self.allowlists.read(key) is None:
                self.forget(key)


_ROUTE = re.compile(r"^/pypi/([A-Za-z0-9-]{1,64})/(pypi\.org|files\.pythonhosted\.org)(/.*)$")
# npm's routes (hyena_dast.npm_relay) share this server, port and token: the DAST VM has one
# way out, and both ecosystems' registry fronts use it.
_NPM_ROUTE = re.compile(r"^/npm/([A-Za-z0-9-]{1,64})(/[A-Za-z0-9@%._~/-]{1,600})$")
NPM_FRONT_BASE_HEADER = "X-Hyena-Front-Base"
_COPY_CHUNK_BYTES = 1024 * 1024


def _body_length(body: bytes | BinaryIO) -> int:
    return len(body) if isinstance(body, bytes) else os.fstat(body.fileno()).st_size


_M_ARENA_MAX = -8


def limit_malloc_arenas(arenas: int = 2) -> None:
    """Cap glibc's malloc arenas for this process; a no-op off glibc.

    A thread per request may get an arena of its own, each keeping the peak it reached.
    Fewer arenas keep the resident size lower under a steady load.
    Same effect as MALLOC_ARENA_MAX, set here because the Pod starts every daemon with
    one environment.
    """

    with contextlib.suppress(OSError, AttributeError):
        ctypes.CDLL("libc.so.6").mallopt(_M_ARENA_MAX, arenas)


def make_handler(relay: Relay, npm: NpmRelay | None = None) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "hyena-pypi-relay"
        protocol_version = "HTTP/1.0"

        def log_message(self, format: str, *args: object) -> None:
            LOGGER.info("%s %s", self.client_address[0], format % args)

        def _send(
            self, status: int, content_type: str, body: bytes | BinaryIO, *, head: bool = False
        ) -> None:
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(_body_length(body)))
                self.end_headers()
                if head:
                    return
                if isinstance(body, bytes):
                    self.wfile.write(body)
                else:
                    shutil.copyfileobj(body, self.wfile, _COPY_CHUNK_BYTES)
            finally:
                if not isinstance(body, bytes):
                    body.close()

        def _route(self, head: bool) -> None:
            if not relay.authorized(self.headers.get(TOKEN_HEADER)):
                self._send(401, "text/plain", b"unauthorized\n", head=head)
                return
            if self.path == "/health":
                self._send(200, "text/plain", b"ok\n", head=head)
                return
            npm_match = _NPM_ROUTE.fullmatch(self.path)
            if npm is not None and npm_match:
                key, path = npm_match.groups()
                status, content_type, body = npm.handle(
                    key, path, self.headers.get(NPM_FRONT_BASE_HEADER)
                )
                LOGGER.info(
                    "relay key=%s npm path=%s status=%d bytes=%d",
                    key,
                    path,
                    status,
                    _body_length(body),
                )
                self._send(status, content_type, body, head=head)
                return
            match = _ROUTE.fullmatch(self.path)
            if not match:
                self._send(404, "text/plain", b"no such route\n", head=head)
                return
            key, host, path = match.groups()
            status, content_type, body = relay.handle(key, host, path)
            LOGGER.info(
                "relay key=%s host=%s path=%s status=%d bytes=%d",
                key,
                host,
                path,
                status,
                _body_length(body),
            )
            self._send(status, content_type, body, head=head)

        def do_GET(self) -> None:
            self._route(head=False)

        def do_HEAD(self) -> None:
            self._route(head=True)

        def _refuse(self) -> None:
            self._send(405, "text/plain", b"GET only\n")

        do_POST = do_PUT = do_DELETE = do_PATCH = _refuse

    return Handler


def serve(
    relay: Relay, *, host: str = "0.0.0.0", port: int = RELAY_PORT, npm: NpmRelay | None = None
) -> ThreadingHTTPServer:
    """Start serving; the caller owns the returned server."""

    server = ThreadingHTTPServer((host, port), make_handler(relay, npm))
    server.daemon_threads = True
    return server


PORT_VARIABLE = "HYENA_PYPI_RELAY_PORT"


def run_from_env(environ: Mapping[str, str]) -> int:
    """Serve until killed. The Pod starts this next to the analysis workers."""

    token_file = environ.get(TOKEN_FILE_VARIABLE)
    root = environ.get(DIR_VARIABLE)
    if not (token_file and root):
        LOGGER.error("%s and %s are required", TOKEN_FILE_VARIABLE, DIR_VARIABLE)
        return 2
    token = Path(token_file).read_text(encoding="utf-8").strip()
    if not token:
        LOGGER.error("empty relay token at %s", token_file)
        return 2
    port = int(environ.get(PORT_VARIABLE) or RELAY_PORT)
    limit_malloc_arenas()  # before the first request thread
    relay = Relay(
        allowlists=AllowlistStore(Path(root) / "allowlists"),
        token=token,
        cache_root=Path(root) / "cache",
    )
    from . import npm_relay

    npm = npm_relay.NpmRelay(
        allowlists=npm_relay.AllowlistStore(npm_relay.allowlist_root(Path(root))),
        cache_root=Path(root) / "cache",
        packument_cache_s=float(
            environ.get(npm_relay.PACKUMENT_CACHE_VARIABLE) or npm_relay.PACKUMENT_CACHE_S
        ),
    )
    server = serve(relay, port=port, npm=npm)
    LOGGER.info("registry relay (PyPI, npm) listening on port %d", port)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0
