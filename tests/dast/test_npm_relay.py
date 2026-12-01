"""The npm registry relay: the sandbox's npm gets a package's dependencies without a way out.

The npm sandbox installed only the target tarball, so a package that requires a dependency at
load time stopped on that line. npm now
installs through a front on the DAST VM host and the analysis plane's relay, which serves only
an allowlisted dependency closure and only tarballs its own metadata listed, checked against
their integrity.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import importlib.util
import io
import json
import os
import sys
import tarfile
import threading
import time
from pathlib import Path

import pytest
from hyena_dast import npm_relay, pypi_relay

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
TOKEN = "t" * 43
FRONT = "http://10.86.3.1:8443"
TARBALL = b"synthetic npm tarball bytes"
SHA512 = "sha512-" + base64.b64encode(hashlib.sha512(TARBALL).digest()).decode()


def packument(name: str, versions: dict[str, dict], latest: str | None = None) -> dict:
    basename = name.rsplit("/", 1)[-1]
    return {
        "name": name,
        "dist-tags": {
            "latest": latest
            or max(versions, key=lambda v: tuple(map(int, v.split("-")[0].split("."))))
        },
        "versions": {
            version: {
                "name": name,
                "version": version,
                **manifest,
                "dist": {
                    "tarball": f"https://registry.npmjs.org/{name}/-/{basename}-{version}.tgz",
                    "integrity": SHA512,
                },
            }
            for version, manifest in versions.items()
        },
    }


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("^1.2.0", "1.9.0"),
        ("~1.2.0", "1.2.5"),
        ("1.2.x", "1.2.5"),
        ("1", "1.9.0"),
        (">=1.2.3 <1.9.0", "1.2.5"),
        ("1.0.0 - 1.2", "1.2.5"),
        ("^0.2.1", "0.2.3"),
        ("^0.0.1", "0.0.1"),
        ("<1 || >=2.0.0", "2.1.0"),
        ("*", "2.1.0"),
        ("", "2.1.0"),
        (">= 2", "2.1.0"),
        ("=1.2.3", "1.2.3"),
        ("3.0.0-beta.1", "3.0.0-beta.1"),
        ("^3.0.0", None),
        ("latest", None),
        ("github:user/repo", None),
    ],
)
def test_the_version_npm_would_pick(spec: str, expected: str | None) -> None:
    versions = [
        "0.0.1",
        "0.0.2",
        "0.2.1",
        "0.2.3",
        "1.2.3",
        "1.2.5",
        "1.9.0",
        "2.1.0",
        "3.0.0-beta.1",
    ]

    assert npm_relay.max_satisfying(versions, spec) == expected


def test_edges_follow_aliases_and_skip_what_the_registry_does_not_serve() -> None:
    manifest = {
        "dependencies": {
            "left-pad": "^1.3.0",
            "@scope/util": "~2.0.0",
            "aliased": "npm:real-pkg@^4.0.0",
            "from-git": "git+https://example.invalid/x.git",
            "from-path": "file:../x",
            "from-github": "user/repo",
            "from-workspace": "workspace:*",
            "../escape": "1.0.0",
        },
        "optionalDependencies": {"fsevents": "2.x"},
        "peerDependencies": {"react": ">=16"},
        "devDependencies": {"jest": "^29.0.0"},
    }

    assert sorted(npm_relay.dependency_edges(manifest)) == [
        ("@scope/util", "~2.0.0"),
        ("fsevents", "2.x"),
        ("left-pad", "^1.3.0"),
        ("react", ">=16"),
        ("real-pkg", "^4.0.0"),
    ]


def test_closure_follows_the_resolved_versions_not_just_latest() -> None:
    registry = {
        "a": packument(
            "a",
            {
                "1.0.0": {"dependencies": {"old-dep": "1"}},
                "2.0.0": {"dependencies": {"new-dep": "1"}},
            },
        ),
        "old-dep": packument("old-dep", {"1.0.0": {"dependencies": {"@deep/leaf": "^1.0.0"}}}),
        "new-dep": packument("new-dep", {"1.0.0": {}}),
        "@deep/leaf": packument("@deep/leaf", {"1.0.0": {}}),
    }
    fetched: list[str] = []

    def fetch(name: str) -> dict | None:
        fetched.append(name)
        return registry.get(name)

    closure = npm_relay.dependency_closure([("a", "^1.0.0")], fetch, workers=1)

    assert closure.names == {"a", "old-dep", "@deep/leaf"}
    assert not closure.truncated
    assert sorted(fetched) == sorted(closure.names)


def test_closure_stops_at_its_bounds_and_says_so() -> None:
    def fetch(name: str) -> dict | None:
        index = int(name.split("-")[1])
        return packument(
            name, {"1.0.0": {"dependencies": {f"p-{index + 1}": "1", f"q-{index}": "1"}}}
        )

    capped = npm_relay.dependency_closure([("p-0", "1")], fetch, max_names=5, workers=2)
    assert len(capped.names) == 5 and capped.truncated

    shallow = npm_relay.dependency_closure([("p-0", "1")], fetch, max_depth=1, workers=2)
    assert shallow.names == {"p-0", "p-1", "q-0"} and shallow.truncated

    ticks = iter([0.0, 0.0, 100.0, 100.0, 100.0])
    timed = npm_relay.dependency_closure(
        [("p-0", "1")], fetch, budget_s=10, clock=lambda: next(ticks), workers=1
    )
    # Out of time: the names already reached are allowed, nothing further is fetched.
    assert timed.names == {"p-0", "p-1", "q-0"} and timed.truncated


def _tarball_with(path: Path, members: dict[str, bytes]) -> Path:
    with tarfile.open(path, "w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return path


def test_target_manifest_is_read_from_the_archive_only(tmp_path: Path) -> None:
    manifest = {"name": "fixture", "dependencies": {"left-pad": "^1.3.0"}}
    archive = _tarball_with(
        tmp_path / "fixture.tgz",
        {"package/package.json": json.dumps(manifest).encode(), "package/index.js": b"x"},
    )

    assert npm_relay.target_manifest(archive) == manifest
    assert npm_relay.target_manifest(tmp_path / "missing.tgz") == {}
    broken = _tarball_with(tmp_path / "broken.tgz", {"package/package.json": b"{nope"})
    assert npm_relay.target_manifest(broken) == {}


def _relay(tmp_path: Path, registry: dict[str, bytes], names: set[str], key: str = "k1"):
    store = npm_relay.AllowlistStore(tmp_path / "npm-allowlists")
    store.write(key, npm_relay.Closure(names=frozenset(names), truncated=False))
    calls: list[str] = []

    def fetch(url: str, limit: int, accept: str) -> bytes:
        calls.append(url)
        if url not in registry:
            raise OSError(f"no {url}")
        return registry[url]

    def download(url: str, limit: int, write) -> None:
        write(fetch(url, limit, "application/octet-stream"))

    relay = npm_relay.NpmRelay(
        allowlists=store, cache_root=tmp_path / "cache", fetch=fetch, download=download
    )
    return relay, calls


def _read(result: tuple[int, str, npm_relay.Body]) -> tuple[int, str, bytes]:
    """The body as bytes, closing it when the relay handed back an open file."""

    status, content_type, body = result
    if isinstance(body, bytes):
        return status, content_type, body
    with body:
        return status, content_type, body.read()


def _registry() -> dict[str, bytes]:
    return {
        "https://registry.npmjs.org/left-pad": json.dumps(
            packument("left-pad", {"1.3.0": {}})
        ).encode(),
        "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz": TARBALL,
        "https://registry.npmjs.org/@scope%2futil": json.dumps(
            packument("@scope/util", {"2.0.0": {}})
        ).encode(),
        "https://registry.npmjs.org/@scope/util/-/util-2.0.0.tgz": TARBALL,
    }


def test_metadata_only_for_allowlisted_names_with_tarballs_pointed_at_the_front(
    tmp_path: Path,
) -> None:
    relay, calls = _relay(tmp_path, _registry(), {"left-pad", "@scope/util"})

    assert relay.handle("k1", "/evil", FRONT)[0] == 403
    assert relay.handle("other-run", "/left-pad", FRONT)[0] == 403
    assert relay.handle("k1", "/left-pad", "http://attacker.invalid")[0] == 400
    assert calls == []

    status, content_type, body = _read(relay.handle("k1", "/left-pad", FRONT))
    assert status == 200 and content_type == npm_relay.CORGI
    dist = json.loads(body)["versions"]["1.3.0"]["dist"]
    assert dist["tarball"] == f"{FRONT}/left-pad/-/left-pad-1.3.0.tgz"

    status, _, body = _read(relay.handle("k1", "/@scope%2futil", FRONT))
    assert status == 200
    assert (
        json.loads(body)["versions"]["2.0.0"]["dist"]["tarball"]
        == f"{FRONT}/@scope/util/-/util-2.0.0.tgz"
    )


def test_tarballs_must_have_been_listed_and_must_match_their_integrity(tmp_path: Path) -> None:
    registry = _registry()
    relay, calls = _relay(tmp_path, registry, {"left-pad", "@scope/util"})

    assert relay.handle("k1", "/left-pad/-/left-pad-1.3.0.tgz", None)[0] == 403
    relay.handle("k1", "/left-pad", FRONT)
    relay.handle("k1", "/@scope%2futil", FRONT)
    assert relay.handle("k1", "/left-pad/-/left-pad-9.9.9.tgz", None)[0] == 403
    assert relay.handle("k1", "/left-pad/-/../../x.tgz", None)[0] == 403

    assert _read(relay.handle("k1", "/left-pad/-/left-pad-1.3.0.tgz", None)) == (
        200,
        "application/octet-stream",
        TARBALL,
    )
    assert _read(relay.handle("k1", "/@scope/util/-/util-2.0.0.tgz", None))[2] == TARBALL
    before = len(calls)
    assert _read(relay.handle("k1", "/left-pad/-/left-pad-1.3.0.tgz", None))[2] == TARBALL
    assert len(calls) == before  # served from the cache

    # A listing is per run.
    assert relay.handle("k2", "/left-pad/-/left-pad-1.3.0.tgz", None)[0] == 403

    tampered_relay, _ = _relay(
        tmp_path / "t",
        {**registry, "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz": b"other"},
        {"left-pad"},
    )
    tampered_relay.handle("k1", "/left-pad", FRONT)
    assert tampered_relay.handle("k1", "/left-pad/-/left-pad-1.3.0.tgz", None)[0] == 502


def test_an_old_tarball_with_only_a_shasum_is_checked_against_it(tmp_path: Path) -> None:
    doc = packument("old", {"0.1.0": {}})
    doc["versions"]["0.1.0"]["dist"] = {
        "tarball": "https://registry.npmjs.org/old/-/old-0.1.0.tgz",
        "shasum": hashlib.sha1(TARBALL).hexdigest(),
    }
    registry = {
        "https://registry.npmjs.org/old": json.dumps(doc).encode(),
        "https://registry.npmjs.org/old/-/old-0.1.0.tgz": TARBALL,
    }
    relay, _ = _relay(tmp_path, registry, {"old"})
    relay.handle("k1", "/old", FRONT)

    assert _read(relay.handle("k1", "/old/-/old-0.1.0.tgz", None))[2] == TARBALL
    assert (tmp_path / "cache" / f"npm-sha1-{hashlib.sha1(TARBALL).hexdigest()}").exists()


def test_a_tarball_is_served_from_a_file_and_never_held_whole(tmp_path: Path) -> None:
    relay, _ = _relay(tmp_path, _registry(), {"left-pad"})
    relay.handle("k1", "/left-pad", FRONT)

    for _ in range(2):  # downloaded, then from the cache
        status, _, body = relay.handle("k1", "/left-pad/-/left-pad-1.3.0.tgz", None)
        assert status == 200 and not isinstance(body, bytes)
        with body:
            assert body.read() == TARBALL


@pytest.mark.skipif(
    sys.platform == "win32", reason="replacing a file another thread has open is POSIX only"
)
def test_concurrent_downloads_of_one_tarball_each_get_it_and_leave_no_scratch(
    tmp_path: Path,
) -> None:
    registry = _registry()
    relay, _ = _relay(tmp_path, registry, {"left-pad"})
    relay.handle("k1", "/left-pad", FRONT)
    arrived = threading.Barrier(4)

    def download(url: str, limit: int, write) -> None:
        write(registry[url][:5])
        arrived.wait(timeout=5)  # every download is mid-write before any finishes
        write(registry[url][5:])

    relay.download = download
    results: list[tuple[int, str, bytes]] = []

    def get() -> None:
        results.append(_read(relay.handle("k1", "/left-pad/-/left-pad-1.3.0.tgz", None)))

    threads = [threading.Thread(target=get) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert [result[0] for result in results] == [200] * 4
    assert all(result[2] == TARBALL for result in results)
    tarballs = [path for path in (tmp_path / "cache").iterdir() if path.is_file()]
    assert [path.name.startswith("npm-") for path in tarballs] == [True]


@pytest.mark.parametrize(
    "served", [b"other bytes", OSError("connection reset"), http.client.IncompleteRead(b"")]
)
def test_a_failed_download_leaves_nothing_in_the_cache(
    tmp_path: Path, served: bytes | Exception
) -> None:
    relay, _ = _relay(tmp_path, _registry(), {"left-pad"})
    relay.handle("k1", "/left-pad", FRONT)

    def download(url: str, limit: int, write) -> None:
        if isinstance(served, Exception):
            write(b"partial")
            raise served
        write(served)

    relay.download = download

    assert relay.handle("k1", "/left-pad/-/left-pad-1.3.0.tgz", None)[0] == 502
    # No tarball and no scratch; the packument copies have a directory of their own.
    assert [p for p in (tmp_path / "cache").iterdir() if p.is_file()] == []


def test_a_packument_cut_off_mid_response_is_a_bad_gateway(tmp_path: Path) -> None:
    relay, _ = _relay(tmp_path, _registry(), {"left-pad"})

    def fetch(url: str, limit: int, accept: str) -> bytes:
        raise http.client.IncompleteRead(b"{")

    relay.fetch = fetch

    assert relay.handle("k1", "/left-pad", FRONT)[0] == 502


def test_packuments_are_rewritten_two_at_a_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    names = {f"p{index}" for index in range(8)}
    registry = {
        f"https://registry.npmjs.org/{name}": json.dumps(packument(name, {"1.0.0": {}})).encode()
        for name in names
    }
    relay, _ = _relay(tmp_path, registry, names)
    running = 0
    most = 0
    lock = threading.Lock()
    rewrite = npm_relay.rewrite_packument

    def slow_rewrite(*args):
        nonlocal running, most
        with lock:
            running += 1
            most = max(most, running)
        threading.Event().wait(0.05)
        with lock:
            running -= 1
        return rewrite(*args)

    monkeypatch.setattr(npm_relay, "rewrite_packument", slow_rewrite)
    statuses: list[int] = []
    threads = [
        threading.Thread(
            target=lambda n=name: statuses.append(relay.handle("k1", f"/{n}", FRONT)[0])
        )
        for name in sorted(names)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert statuses == [200] * len(names)
    assert most == npm_relay.MAX_CONCURRENT_REWRITES


def _serve(relay: pypi_relay.Relay, npm: npm_relay.NpmRelay):
    server = pypi_relay.serve(relay, host="127.0.0.1", port=0, npm=npm)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_the_relay_server_routes_npm_with_the_same_token(tmp_path: Path) -> None:
    npm, _ = _relay(tmp_path, _registry(), {"left-pad"})
    pypi = pypi_relay.Relay(
        allowlists=pypi_relay.AllowlistStore(tmp_path / "allowlists"),
        token=TOKEN,
        cache_root=tmp_path / "cache",
    )
    server = _serve(pypi, npm)
    port = server.server_address[1]
    try:

        def get(path: str, headers: dict[str, str]) -> tuple[int, bytes]:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()

        assert get("/npm/k1/left-pad", {})[0] == 401
        status, body = get(
            "/npm/k1/left-pad",
            {pypi_relay.TOKEN_HEADER: TOKEN, pypi_relay.NPM_FRONT_BASE_HEADER: FRONT},
        )
        assert status == 200 and FRONT in body.decode()
        assert get("/npm/k1/left-pad?write=1", {pypi_relay.TOKEN_HEADER: TOKEN})[0] == 404
        # A tarball goes out of the file it is cached in, Content-Length and all.
        for _ in range(2):
            assert get(
                "/npm/k1/left-pad/-/left-pad-1.3.0.tgz", {pypi_relay.TOKEN_HEADER: TOKEN}
            ) == (200, TARBALL)
    finally:
        server.shutdown()
        server.server_close()


def test_prepare_route_needs_the_pod_settings_and_can_be_turned_off(tmp_path: Path) -> None:
    archive = _tarball_with(
        tmp_path / "fixture.tgz",
        {
            "package/package.json": json.dumps(
                {"name": "fixture", "dependencies": {"left-pad": "^1.3.0"}}
            ).encode()
        },
    )
    token_file = tmp_path / "token"
    token_file.write_text(TOKEN + "\n", encoding="utf-8")
    environ = {
        pypi_relay.URL_VARIABLE: "http://10.20.30.6:8765",
        pypi_relay.TOKEN_FILE_VARIABLE: str(token_file),
        pypi_relay.DIR_VARIABLE: str(tmp_path / "relay"),
    }
    registry = {"left-pad": packument("left-pad", {"1.3.0": {}})}

    assert npm_relay.prepare_route(archive, "k1", {}, registry.get) is None
    # Off by default: the Pod's relay settings alone do not turn npm on.
    assert npm_relay.prepare_route(archive, "k1", environ, registry.get) is None
    environ["HYENA_NPM_RELAY"] = "1"
    assert (
        npm_relay.prepare_route(archive, "k1", {**environ, "HYENA_NPM_RELAY": "0"}, registry.get)
        is None
    )

    route = npm_relay.prepare_route(archive, "k1", environ, registry.get)
    assert route is not None
    assert route.remote_env() == {
        "NPM_REGISTRY_RELAY_URL": "http://10.20.30.6:8765",
        "NPM_REGISTRY_RELAY_KEY": "k1",
        "NPM_REGISTRY_RELAY_TOKEN_STDIN": "1",
    }
    assert route.stdin_text() == TOKEN + "\n"
    store = npm_relay.AllowlistStore(npm_relay.allowlist_root(tmp_path / "relay"))
    assert store.read("k1") == {"left-pad"}

    npm_relay.release_route(route, environ)
    assert store.read("k1") is None


def _front_module():
    path = REPOSITORY_ROOT / "modules/dast/runtime/npm/collectors/registry-front.py"
    spec = importlib.util.spec_from_file_location("registry_front", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_front_refuses_what_is_not_a_registry_read() -> None:
    front = _front_module()

    assert front.allowed("GET", "/left-pad")
    assert front.allowed("HEAD", "/@scope%2futil")
    assert front.allowed("GET", "/@scope/util/-/util-2.0.0.tgz")
    assert not front.allowed("PUT", "/left-pad")
    assert not front.allowed("GET", "/left-pad/../../etc/passwd")
    assert not front.allowed("GET", "/-/v1/search?text=x")
    assert not front.allowed("GET", "http://elsewhere/")


def test_the_front_hands_npm_reads_to_the_relay_and_logs_each(tmp_path: Path, capsys) -> None:
    front = _front_module()
    npm, _ = _relay(tmp_path, _registry(), {"left-pad"})
    pypi = pypi_relay.Relay(
        allowlists=pypi_relay.AllowlistStore(tmp_path / "allowlists"),
        token=TOKEN,
        cache_root=tmp_path / "cache",
    )
    relay_server = _serve(pypi, npm)
    target = ("127.0.0.1", relay_server.server_address[1])
    assert front.relay_healthy(target, TOKEN) is None
    assert front.relay_healthy(target, "wrong") is not None

    handler = front.make_handler(target, TOKEN, "k1", FRONT)
    front_server = front.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=front_server.serve_forever, daemon=True).start()
    try:

        def request(method: str, path: str) -> tuple[int, bytes]:
            connection = http.client.HTTPConnection(
                "127.0.0.1", front_server.server_address[1], timeout=5
            )
            connection.request(method, path)
            response = connection.getresponse()
            return response.status, response.read()

        status, body = request("GET", "/left-pad")
        assert status == 200
        tarball_url = json.loads(body)["versions"]["1.3.0"]["dist"]["tarball"]
        assert request("GET", tarball_url[len(FRONT) :]) == (200, TARBALL)
        assert request("GET", "/evil")[0] == 403
        assert request("POST", "/-/npm/v1/security/audits")[0] == 405
    finally:
        front_server.shutdown()
        front_server.server_close()
        relay_server.shutdown()
        relay_server.server_close()

    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [(line["path"], line["status"]) for line in lines] == [
        ("/left-pad", 200),
        ("/left-pad/-/left-pad-1.3.0.tgz", 200),
        ("/evil", 403),
        ("/-/npm/v1/security/audits", 405),
    ]
    assert "allowlist" in lines[2]["reason"]
    assert all(TOKEN not in json.dumps(line) for line in lines)


def test_a_finished_analysis_listing_is_dropped_without_another_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The worker removes the allowlist when the run ends; the relay is another process.

    A finished run never asks again, so waiting for its next request kept every analysis's
    listed tarballs in memory until the analysis VM ran out of it.
    """

    relay, _ = _relay(tmp_path, _registry(), {"left-pad"}, key="k1")
    relay.allowlists.write("k2", npm_relay.Closure(names=frozenset({"left-pad"}), truncated=False))
    assert relay.handle("k1", "/left-pad", FRONT)[0] == 200
    assert relay._tarballs["k1"]

    relay.allowlists.remove("k1")  # the run ended
    later = relay._swept_at + pypi_relay.SWEEP_INTERVAL_S + 1
    monkeypatch.setattr(npm_relay.time, "monotonic", lambda: later)
    assert relay.handle("k2", "/left-pad", FRONT)[0] == 200  # another analysis's request

    assert "k1" not in relay._tarballs
    assert "k2" in relay._tarballs


# --- packument reuse --------------------------------------------------------


def _packument_calls(calls: list[str]) -> list[str]:
    return [url for url in calls if "/-/" not in url]


def test_a_packument_is_fetched_once_and_still_rewritten_per_request(tmp_path: Path) -> None:
    """Most packuments requested in a window were already fetched recently.
    The copy is the upstream bytes only: every request still gets its own front address,
    and its own analysis's tarball listing."""

    relay, calls = _relay(tmp_path, _registry(), {"left-pad"}, key="k1")
    relay.allowlists.write("k2", npm_relay.Closure(names=frozenset({"left-pad"}), truncated=False))
    other_front = "http://10.86.9.1:8443"

    first = json.loads(_read(relay.handle("k1", "/left-pad", FRONT))[2])
    second = json.loads(_read(relay.handle("k2", "/left-pad", other_front))[2])

    assert _packument_calls(calls) == ["https://registry.npmjs.org/left-pad"]
    assert first["versions"]["1.3.0"]["dist"]["tarball"].startswith(FRONT)
    assert second["versions"]["1.3.0"]["dist"]["tarball"].startswith(other_front)
    # The second analysis may fetch the tarball the reused packument listed.
    assert _read(relay.handle("k2", "/left-pad/-/left-pad-1.3.0.tgz", None))[2] == TARBALL


def test_zero_turns_packument_reuse_off(tmp_path: Path) -> None:
    relay, calls = _relay(tmp_path, _registry(), {"left-pad"})
    relay.packument_cache_s = 0

    for _ in range(2):
        assert relay.handle("k1", "/left-pad", FRONT)[0] == 200

    assert len(_packument_calls(calls)) == 2
    assert not (tmp_path / "cache" / "npm-packuments").exists()


def test_an_expired_copy_is_fetched_again_and_swept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    relay, calls = _relay(tmp_path, _registry(), {"left-pad"})
    relay.packument_cache_s = 60
    assert relay.handle("k1", "/left-pad", FRONT)[0] == 200
    (copy,) = (tmp_path / "cache" / "npm-packuments").iterdir()
    stale = time.time() - 120
    os.utime(copy, (stale, stale))

    assert relay.handle("k1", "/left-pad", FRONT)[0] == 200
    assert len(_packument_calls(calls)) == 2  # expired, so fetched again

    os.utime(copy, (stale, stale))
    scratch = copy.with_name(f".{copy.name}.dead.tmp")
    scratch.write_bytes(b"partial")
    os.utime(scratch, (stale, stale))
    later = relay._swept_at + pypi_relay.SWEEP_INTERVAL_S + 1
    monkeypatch.setattr(npm_relay.time, "monotonic", lambda: later)
    relay.handle("k1", "/nothing-allowlisted", FRONT)  # any request runs the sweep

    assert list((tmp_path / "cache" / "npm-packuments").iterdir()) == []


@pytest.mark.parametrize("error", [OSError("connection reset"), http.client.IncompleteRead(b"{")])
def test_a_failed_fetch_is_not_kept(tmp_path: Path, error: Exception) -> None:
    relay, calls = _relay(tmp_path, _registry(), {"left-pad"})
    good = relay.fetch

    def failing(url: str, limit: int, accept: str) -> bytes:
        calls.append(url)
        raise error

    relay.fetch = failing
    assert relay.handle("k1", "/left-pad", FRONT)[0] == 502
    relay.fetch = good
    assert relay.handle("k1", "/left-pad", FRONT)[0] == 200
    assert len(_packument_calls(calls)) == 2


def test_the_relay_reads_its_reuse_window_from_the_pod_environment(tmp_path: Path) -> None:
    source = Path(npm_relay.__file__).with_name("pypi_relay.py").read_text(encoding="utf-8")
    assert "packument_cache_s=float(" in source
    assert "npm_relay.PACKUMENT_CACHE_VARIABLE" in source
    assert npm_relay.PACKUMENT_CACHE_VARIABLE == "HYENA_NPM_PACKUMENT_CACHE_S"
    assert npm_relay.PACKUMENT_CACHE_S == 900.0
