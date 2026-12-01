"""The PyPI relay: the sandbox's pip gets its dependencies without a way out.

The upstream runtime installs a package's whole dependency closure inside the sandbox by letting
the sinkhole pass TLS to PyPI's CDN addresses straight through. On the analysis VM that is an
unobserved path out. Here the sinkhole terminates pip's TLS on a port of its own and the
analysis plane's relay fetches -- only allowlisted projects, only files an index page listed,
only when the sha256 matches.
"""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import sys
import tarfile
import threading
import zipfile
from pathlib import Path
from typing import BinaryIO

import pytest
from hyena_dast import pypi_relay
from hyena_dast.sandbox_attestation import outbound_closed

TOKEN = "t" * 43
FILE_BYTES = b"synthetic wheel bytes"
FILE_SHA = hashlib.sha256(FILE_BYTES).hexdigest()
FILE_PATH = "/packages/aa/bb/cc/requests-2.32.3-py3-none-any.whl"
INDEX_HTML = (
    "<html><body>"
    f'<a href="https://files.pythonhosted.org{FILE_PATH}#sha256={FILE_SHA}" '
    f'data-requires-python="&gt;=3.8" data-dist-info-metadata="sha256={"0" * 64}" '
    f'data-core-metadata="sha256={"0" * 64}">requests-2.32.3-py3-none-any.whl</a>'
    "</body></html>"
)


def test_names_are_normalized_and_markers_ignored() -> None:
    names = pypi_relay.requirement_names(
        ["Requests[socks] (>=2.0); python_version>'3'", "typing_extensions", "  Zope.Interface"]
    )
    assert names == {"requests", "typing-extensions", "zope-interface"}


def test_closure_follows_requires_dist_and_stops_at_its_bounds() -> None:
    graph = {
        "a": ["b>=1", "c"],
        "b": ["d"],
        "c": [],
        "d": ["e"],
        "e": ["f"],
    }
    fetched: list[str] = []

    def fetch(name: str) -> dict:
        fetched.append(name)
        return {"info": {"requires_dist": graph.get(name, [])}}

    assert pypi_relay.dependency_closure(["a"], fetch, max_depth=2) == {"a", "b", "c", "d"}
    assert len(pypi_relay.dependency_closure(["a"], fetch, max_names=2)) == 2

    ticks = iter([0.0, 0.0, 100.0, 100.0, 100.0, 100.0, 100.0, 100.0])
    closure = pypi_relay.dependency_closure(
        ["a"], fetch, budget_s=1.0, clock=lambda: next(ticks, 100.0)
    )
    assert "a" in closure  # out of time keeps what it has, never raises


def test_allowlist_always_carries_the_build_requirements() -> None:
    allowed = pypi_relay.analysis_allowlist(["left-pad"], lambda _name: None)
    assert {"left-pad", "setuptools", "wheel", "requests"} <= allowed


def test_declared_requirements_read_metadata_only(tmp_path: Path) -> None:
    wheel = tmp_path / "demo-1.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("demo/__init__.py", "raise SystemExit('never imported')\n")
        archive.writestr(
            "demo-1.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: demo\nRequires-Dist: requests\nRequires-Dist: six\n",
        )
    assert pypi_relay.declared_requirements(wheel) == ["requests", "six"]

    sdist = tmp_path / "demo-1.0.tar.gz"
    with tarfile.open(sdist, "w:gz") as archive:
        data = b"Metadata-Version: 2.1\nName: demo\nRequires-Dist: idna\n"
        info = tarfile.TarInfo("demo-1.0/PKG-INFO")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    assert pypi_relay.declared_requirements(sdist) == ["idna"]

    garbage = tmp_path / "x.whl"
    garbage.write_bytes(b"not an archive")
    assert pypi_relay.declared_requirements(garbage) == []


def test_allowlist_store_rejects_odd_keys_and_expires(tmp_path: Path, monkeypatch) -> None:
    store = pypi_relay.AllowlistStore(tmp_path)
    with pytest.raises(ValueError):
        store.write("../escape", ["a"])
    store.write("run-1", ["Requests"])
    assert store.read("run-1") == {"requests"}
    monkeypatch.setattr(pypi_relay, "ALLOWLIST_TTL_S", -1)
    assert store.read("run-1") is None
    store.remove("run-1")
    assert not (tmp_path / "run-1.json").exists()


def _relay(tmp_path: Path, fetches: list[str] | None = None, body: bytes = FILE_BYTES):
    calls = fetches if fetches is not None else []

    def fetch(url: str, _limit: int) -> bytes:
        calls.append(url)
        if url.endswith("/simple/requests/"):
            return INDEX_HTML.encode()
        return body

    def download(url: str, limit: int, write) -> None:
        write(fetch(url, limit))

    store = pypi_relay.AllowlistStore(tmp_path / "allowlists")
    store.write("run-1", ["requests"])
    relay = pypi_relay.Relay(store, TOKEN, tmp_path / "cache", fetch=fetch, download=download)
    return relay, calls


def _read(result: tuple[int, str, bytes | BinaryIO]) -> tuple[int, str, bytes]:
    """The body as bytes, closing it when the relay handed back an open file."""

    status, content_type, body = result
    if isinstance(body, bytes):
        return status, content_type, body
    with body:
        return status, content_type, body.read()


def test_only_allowlisted_projects_get_an_index(tmp_path: Path) -> None:
    relay, calls = _relay(tmp_path)
    assert relay.handle("run-1", "pypi.org", "/simple/evil-exfil/")[0] == 403
    assert relay.handle("run-2", "pypi.org", "/simple/requests/")[0] == 403  # no allowlist
    assert relay.handle("run-1", "pypi.org", "/pypi/requests/json")[0] == 403
    assert relay.handle("run-1", "example.com", "/simple/requests/")[0] == 403
    assert calls == []


def test_index_is_rewritten_to_the_front_port_without_metadata_links(tmp_path: Path) -> None:
    relay, _ = _relay(tmp_path)
    status, content_type, body = relay.handle("run-1", "pypi.org", "/simple/Requests/")
    assert isinstance(body, bytes)  # an index page is rewritten in memory, never a cached file
    html = body.decode()
    assert status == 200 and content_type.startswith("text/html")
    assert f"https://files.pythonhosted.org:8443{FILE_PATH}#sha256={FILE_SHA}" in html
    assert "data-dist-info-metadata" not in html and "data-core-metadata" not in html
    assert 'data-requires-python="&gt;=3.8"' in html


def test_files_must_have_been_listed_and_must_match_their_hash(tmp_path: Path) -> None:
    relay, calls = _relay(tmp_path)
    assert relay.handle("run-1", "files.pythonhosted.org", FILE_PATH)[0] == 403  # not listed yet
    relay.handle("run-1", "pypi.org", "/simple/requests/")
    status, _, body = _read(relay.handle("run-1", "files.pythonhosted.org", FILE_PATH))
    assert (status, body) == (200, FILE_BYTES)
    # Served from the cache the second time.
    before = len(calls)
    assert _read(relay.handle("run-1", "files.pythonhosted.org", FILE_PATH))[0] == 200
    assert len(calls) == before
    # Listed for one analysis is not listed for another.
    pypi_relay.AllowlistStore(tmp_path / "allowlists").write("run-2", ["requests"])
    assert relay.handle("run-2", "files.pythonhosted.org", FILE_PATH)[0] == 403
    assert relay.handle("run-1", "files.pythonhosted.org", "/packages/../../etc/passwd")[0] == 403


def test_a_cache_hit_is_touched_and_a_pruned_file_is_fetched_again(tmp_path: Path) -> None:
    """hyena_worker.prune drops cache files that go unused; a hit must count as use."""

    relay, calls = _relay(tmp_path)
    relay.handle("run-1", "pypi.org", "/simple/requests/")
    _read(relay.handle("run-1", "files.pythonhosted.org", FILE_PATH))
    cached = tmp_path / "cache" / FILE_SHA
    os.utime(cached, (1_000_000_000, 1_000_000_000))
    assert _read(relay.handle("run-1", "files.pythonhosted.org", FILE_PATH))[0] == 200
    assert cached.stat().st_mtime > 1_000_000_000

    cached.unlink()
    before = len(calls)
    status, _, body = _read(relay.handle("run-1", "files.pythonhosted.org", FILE_PATH))
    assert (status, body) == (200, FILE_BYTES)
    assert len(calls) == before + 1 and cached.exists()


def test_a_file_that_does_not_match_its_listed_hash_is_refused(tmp_path: Path) -> None:
    relay, _ = _relay(tmp_path, body=b"tampered")
    relay.handle("run-1", "pypi.org", "/simple/requests/")
    status, _, body = relay.handle("run-1", "files.pythonhosted.org", FILE_PATH)
    assert status == 502 and b"sha256" in body
    assert list((tmp_path / "cache").iterdir()) == []


def test_a_file_is_served_from_a_file_and_never_held_whole(tmp_path: Path) -> None:
    relay, _ = _relay(tmp_path)
    relay.handle("run-1", "pypi.org", "/simple/requests/")

    for _ in range(2):  # downloaded, then from the cache
        status, _, body = relay.handle("run-1", "files.pythonhosted.org", FILE_PATH)
        assert status == 200 and not isinstance(body, bytes)
        with body:
            assert body.read() == FILE_BYTES


@pytest.mark.skipif(
    sys.platform == "win32", reason="replacing a file another thread has open is POSIX only"
)
def test_concurrent_downloads_of_one_file_each_get_it_and_leave_no_scratch(
    tmp_path: Path,
) -> None:
    relay, _ = _relay(tmp_path)
    relay.handle("run-1", "pypi.org", "/simple/requests/")
    arrived = threading.Barrier(4)

    def download(url: str, limit: int, write) -> None:
        write(FILE_BYTES[:5])
        arrived.wait(timeout=5)  # every download is mid-write before any finishes
        write(FILE_BYTES[5:])

    relay.download = download
    results: list[tuple[int, str, bytes]] = []

    def get() -> None:
        results.append(_read(relay.handle("run-1", "files.pythonhosted.org", FILE_PATH)))

    threads = [threading.Thread(target=get) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert [result[0] for result in results] == [200] * 4
    assert all(result[2] == FILE_BYTES for result in results)
    assert [path.name for path in (tmp_path / "cache").iterdir()] == [FILE_SHA]


@pytest.mark.parametrize(
    "error", [OSError("connection reset"), http.client.IncompleteRead(b"partial")]
)
def test_a_failed_download_leaves_nothing_in_the_cache(tmp_path: Path, error: Exception) -> None:
    relay, _ = _relay(tmp_path)
    relay.handle("run-1", "pypi.org", "/simple/requests/")

    def download(url: str, limit: int, write) -> None:
        write(b"partial")
        raise error

    relay.download = download

    assert relay.handle("run-1", "files.pythonhosted.org", FILE_PATH)[0] == 502
    assert list((tmp_path / "cache").iterdir()) == []


def test_an_index_cut_off_mid_response_is_a_bad_gateway(tmp_path: Path) -> None:
    relay, _ = _relay(tmp_path)

    def fetch(url: str, limit: int) -> bytes:
        raise http.client.IncompleteRead(b"<a href")

    relay.fetch = fetch

    assert relay.handle("run-1", "pypi.org", "/simple/requests/")[0] == 502


def test_http_front_needs_the_token_and_serves_get_only(tmp_path: Path) -> None:
    relay, _ = _relay(tmp_path)
    server = pypi_relay.serve(relay, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def call(method: str, path: str, token: str | None = TOKEN) -> tuple[int, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        headers = {pypi_relay.TOKEN_HEADER: token} if token else {}
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        return response.status, response.read()

    try:
        assert call("GET", "/health", token=None)[0] == 401
        assert call("GET", "/health", token="wrong")[0] == 401
        assert call("GET", "/health") == (200, b"ok\n")
        assert call("POST", "/health")[0] == 405
        assert call("GET", "/pypi/run-1/pypi.org/simple/requests/")[0] == 200
        # A file goes out as an open file, downloaded and then from the cache.
        for _ in range(2):
            assert call("GET", f"/pypi/run-1/files.pythonhosted.org{FILE_PATH}") == (
                200,
                FILE_BYTES,
            )
        assert call("GET", "/pypi/run-1/evil.example/simple/requests/")[0] == 404
    finally:
        server.shutdown()
        server.server_close()


def test_prepare_route_needs_the_pod_settings(tmp_path: Path) -> None:
    artifact = tmp_path / "demo-1.0.tar.gz"
    artifact.write_bytes(b"")
    assert pypi_relay.prepare_route(artifact, "run-1", {}) is None

    token_file = tmp_path / "token"
    token_file.write_text(TOKEN + "\n", encoding="utf-8")
    environ = {
        pypi_relay.URL_VARIABLE: "http://10.20.30.6:8765",
        pypi_relay.TOKEN_FILE_VARIABLE: str(token_file),
        pypi_relay.DIR_VARIABLE: str(tmp_path / "relay"),
    }
    route = pypi_relay.prepare_route(artifact, "run-1", environ, lambda _name: None)
    assert route is not None
    assert route.remote_env() == {
        "PYPI_REGISTRY_RELAY_URL": "http://10.20.30.6:8765",
        "PYPI_REGISTRY_RELAY_TOKEN": TOKEN,
        "PYPI_REGISTRY_RELAY_KEY": "run-1",
    }
    stored = json.loads((tmp_path / "relay" / "allowlists" / "run-1.json").read_text())
    assert "setuptools" in stored["names"]
    pypi_relay.release_route(route, environ)
    assert not (tmp_path / "relay" / "allowlists" / "run-1.json").exists()


OUTPUT_BASE = (
    "-P OUTPUT DROP\n"
    "-A OUTPUT -o lo -j ACCEPT\n"
    "-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
    "-A OUTPUT -d 169.254.169.254/32 -p tcp -m tcp --dport 80 -j ACCEPT\n"
)
FORWARD = "-P FORWARD DROP\n"


def test_attestation_accepts_only_the_relay_rule_to_the_named_plane() -> None:
    relay_rule = "-A OUTPUT -d 10.20.30.6/32 -p tcp -m tcp --dport 8765 -j ACCEPT\n"
    assert outbound_closed(OUTPUT_BASE, FORWARD)
    assert outbound_closed(OUTPUT_BASE + relay_rule, FORWARD, "10.20.30.6/32")
    # Not named: the same rule is an unexplained way out.
    assert not outbound_closed(OUTPUT_BASE + relay_rule, FORWARD)
    # Another host or another port is not the relay.
    assert not outbound_closed(
        OUTPUT_BASE + relay_rule.replace("10.20.30.6", "10.20.30.7"), FORWARD, "10.20.30.6/32"
    )
    assert not outbound_closed(
        OUTPUT_BASE + relay_rule.replace("8765", "443"), FORWARD, "10.20.30.6/32"
    )


def test_attestation_accepts_only_the_ssh_rule_to_the_configured_windows_relay() -> None:
    from hyena_dast.sandbox_attestation import windows_relay_egress

    config = '{"destination": "dast-runner@10.20.30.42", "port": 22, "identity_file": "/k"}'
    relay = windows_relay_egress(config)
    rule = (
        "-A OUTPUT -d 10.20.30.42/32 -p tcp -m tcp --dport 22 "
        "-m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT\n"
    )
    assert relay == ("10.20.30.42", 22)
    assert outbound_closed(OUTPUT_BASE + rule, FORWARD, None, relay)
    # Without the config the same rule is an unexplained way out (it can stop
    # analysis at the pod's next start).
    assert not outbound_closed(OUTPUT_BASE + rule, FORWARD)
    # Another host or port than the config names.
    assert not outbound_closed(
        OUTPUT_BASE + rule.replace("10.20.30.42", "10.20.30.43"), FORWARD, None, relay
    )
    assert not outbound_closed(OUTPUT_BASE + rule.replace("22", "2222"), FORWARD, None, relay)


def test_a_windows_relay_config_must_name_a_private_ipv4_host() -> None:
    from hyena_dast.sandbox_attestation import windows_relay_egress

    for config in (
        '{"destination": "runner@203.0.113.9", "port": 22}',
        '{"destination": "runner@relay.example.com", "port": 22}',
        '{"destination": "runner@10.0.0.999", "port": 22}',
        '{"destination": "runner@10.0.0.4", "port": "22"}',
        '{"destination": "runner@10.0.0.4", "port": 70000}',
        "not json",
        "",
    ):
        assert windows_relay_egress(config) is None, config
    assert windows_relay_egress('{"destination": "192.168.1.5"}') == ("192.168.1.5", 22)
