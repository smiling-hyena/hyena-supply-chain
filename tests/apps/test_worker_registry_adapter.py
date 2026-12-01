"""The wiring between the daemons and the registries.

Nothing here reaches a registry: ``read_feed`` and ``read_metadata`` are replaced, so
these cover what the adapter does with what a registry hands back.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest
from hyena_collector import CollectorSafetyError, registry_time
from hyena_contracts import Ecosystem, PackageRef
from hyena_worker import registry_adapter


def _npm_changes(names: list[str], last_seq: int = 900) -> bytes:
    rows = [{"id": name, "seq": 800 + index} for index, name in enumerate(names)]
    return json.dumps({"results": rows, "last_seq": last_seq}).encode("utf-8")


def _pypi_feed(names: list[str]) -> bytes:
    items = "".join(
        f"<item><title>x</title><link>https://pypi.org/project/{name}/</link></item>"
        for name in names
    )
    return f"<rss><channel>{items}</channel></rss>".encode()


def _feeds(npm: list[str], pypi: list[str]):
    def read(url: str) -> bytes:
        if "replicate.npmjs.com" in url:
            return _npm_changes(npm)
        return _pypi_feed(pypi)

    return read


def _npm_metadata(name: str, version: str = "1.2.3") -> dict[str, Any]:
    return {
        "dist-tags": {"latest": version},
        "time": {"created": "2020-01-01T00:00:00.000Z", version: "2026-09-13T17:10:05.123Z"},
        "versions": {
            version: {
                "dist": {"tarball": f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"}
            }
        },
    }


def _pypi_metadata(name: str, version: str = "4.5.6") -> dict[str, Any]:
    return {
        "info": {"version": version},
        "urls": [
            {
                "packagetype": "sdist",
                "filename": f"{name}-{version}.tar.gz",
                "url": f"https://files.pythonhosted.org/packages/{name}-{version}.tar.gz",
                "digests": {"sha256": "0" * 64},
                "size": 4096,
                "upload_time_iso_8601": "2026-09-13T17:40:00.654321Z",
            }
        ],
    }


def _metadata_reader():
    def read(url: str) -> dict[str, Any]:
        if "pypi.org" in url:
            name = url.split("/pypi/")[1].split("/")[0]
            return _pypi_metadata(name)
        return _npm_metadata(url.rsplit("/", 1)[-1])

    return read


def test_discovery_resolves_a_version_before_anything_is_queued(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The queue key is the package version, so the version has to be known first.

    A package that publishes twice must be two rows. Keying on the name alone would
    make the second publish a duplicate of the first and never look at it.
    """

    monkeypatch.setattr(registry_adapter, "read_feed", _feeds(["left-pad"], ["fixture"]))
    monkeypatch.setattr(registry_adapter, "read_metadata", _metadata_reader())

    found = list(registry_adapter.RegistryDiscoverySource(npm_limit=5, pypi_limit=5).poll())

    keys = {target.idempotency_key for target in found}
    assert keys == {"fetch:npm:left-pad:1.2.3", "fetch:pypi:fixture:4.5.6"}


def test_a_package_whose_version_cannot_be_resolved_does_not_cost_the_pass(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One unresolvable name must not throw away everything the feed reported."""

    def metadata(url: str) -> dict[str, Any]:
        if url.endswith("/broken"):
            raise CollectorSafetyError("npm package has no resolvable version")
        return _npm_metadata(url.rsplit("/", 1)[-1])

    monkeypatch.setattr(registry_adapter, "read_feed", _feeds(["broken", "left-pad"], []))
    monkeypatch.setattr(registry_adapter, "read_metadata", metadata)

    source = registry_adapter.RegistryDiscoverySource(npm_limit=5, pypi_limit=5)
    found = list(source.poll())

    assert [target.name for target in found] == ["left-pad"]
    assert [name for name, _ in source.unresolved] == ["broken"]


def test_the_npm_stream_resumes_from_where_the_last_pass_reached(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Re-reading the newest window leaves a hole in the middle.

    The checkpoint is what covers the packages published between two passes.
    """

    seen: list[str] = []

    def read(url: str) -> bytes:
        seen.append(url)
        if "replicate.npmjs.com" in url:
            return _npm_changes(["left-pad"])
        return _pypi_feed([])

    monkeypatch.setattr(registry_adapter, "read_feed", read)
    monkeypatch.setattr(registry_adapter, "read_metadata", _metadata_reader())

    checkpoints = registry_adapter.MemoryCheckpointStore()
    source = registry_adapter.RegistryDiscoverySource(
        npm_limit=5, pypi_limit=5, checkpoints=checkpoints
    )
    list(source.poll())
    first_checkpoint = checkpoints.read("npm")
    list(source.poll())

    assert first_checkpoint == "800"
    npm_reads = [url for url in seen if "replicate.npmjs.com" in url]
    assert "descending=true" in npm_reads[0]
    assert "since=800" in npm_reads[1]


def test_a_restart_continues_from_the_stored_position(monkeypatch: pytest.MonkeyPatch) -> None:
    """The checkpoint has to outlive the process, not just the object.

    A poller that only remembered in memory re-read the newest window after every
    restart and silently skipped what was published while it was down. Nothing
    afterwards can tell that those packages were never looked at.
    """

    seen: list[str] = []

    def read(url: str) -> bytes:
        seen.append(url)
        if "replicate.npmjs.com" in url:
            return _npm_changes(["left-pad"])
        return _pypi_feed([])

    monkeypatch.setattr(registry_adapter, "read_feed", read)
    monkeypatch.setattr(registry_adapter, "read_metadata", _metadata_reader())
    checkpoints = registry_adapter.MemoryCheckpointStore()

    list(
        registry_adapter.RegistryDiscoverySource(
            npm_limit=5, pypi_limit=5, checkpoints=checkpoints
        ).poll()
    )
    # A different object, the way a restarted process is.
    list(
        registry_adapter.RegistryDiscoverySource(
            npm_limit=5, pypi_limit=5, checkpoints=checkpoints
        ).poll()
    )

    npm_reads = [url for url in seen if "replicate.npmjs.com" in url]
    assert "since=800" in npm_reads[1]


def test_pypi_records_no_checkpoint_because_it_has_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An absent row is the honest answer, not a checkpoint of zero.

    PyPI's public feeds carry no serial, so there is nothing to resume from.
    """

    monkeypatch.setattr(registry_adapter, "read_feed", _feeds([], ["fixture"]))
    monkeypatch.setattr(registry_adapter, "read_metadata", _metadata_reader())
    checkpoints = registry_adapter.MemoryCheckpointStore()

    list(
        registry_adapter.RegistryDiscoverySource(
            npm_limit=5, pypi_limit=5, checkpoints=checkpoints
        ).poll()
    )

    assert checkpoints.read("pypi") is None


def test_an_unusable_stored_position_falls_back_to_the_newest_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A checkpoint this reader cannot use must not stop discovery.

    Starting from the newest window is where a first run starts, and the reason is
    recorded rather than swallowed.
    """

    seen: list[str] = []

    def read(url: str) -> bytes:
        seen.append(url)
        if "replicate.npmjs.com" in url:
            return _npm_changes(["left-pad"])
        return _pypi_feed([])

    monkeypatch.setattr(registry_adapter, "read_feed", read)
    monkeypatch.setattr(registry_adapter, "read_metadata", _metadata_reader())
    checkpoints = registry_adapter.MemoryCheckpointStore(positions={"npm": "not-a-sequence"})

    source = registry_adapter.RegistryDiscoverySource(
        npm_limit=5, pypi_limit=5, checkpoints=checkpoints
    )
    found = list(source.poll())

    assert found, "discovery continued"
    assert "descending=true" in seen[0]
    assert [name for name, _ in source.unresolved] == ["npm-checkpoint"]


def test_the_queue_carries_a_name_and_a_version_not_a_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A row that waited in the queue must not point the download anywhere.

    The collect worker looks the release up again, so the URL it uses is the one the
    registry serves now rather than the one it served when the row was written.
    """

    monkeypatch.setattr(registry_adapter, "read_feed", _feeds(["left-pad"], []))
    monkeypatch.setattr(registry_adapter, "read_metadata", _metadata_reader())

    from hyena_worker.poller import _job_input

    found = list(registry_adapter.RegistryDiscoverySource(npm_limit=5, pypi_limit=5).poll())

    assert "http" not in _job_input(found[0])


def test_resolving_a_queued_release_uses_the_version_the_row_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked: list[str] = []
    # The project has moved on since the row was queued: the latest is 5.0.0.
    document = _pypi_metadata("fixture", version="5.0.0")
    document["releases"] = {
        "4.5.6": _pypi_metadata("fixture", version="4.5.6")["urls"],
        "5.0.0": document["urls"],
    }

    def metadata(url: str) -> dict[str, Any]:
        asked.append(url)
        return document

    monkeypatch.setattr(registry_adapter, "read_metadata", metadata)
    package = PackageRef(ecosystem=Ecosystem.PYPI, name="fixture", version="4.5.6")

    resolved = registry_adapter.registry_resolver(package)

    # One read of the project document -- the only one that still carries the release
    # history -- and the file is still the row's version, not the latest.
    assert asked == ["https://pypi.org/pypi/fixture/json"]
    assert resolved.filename == "fixture-4.5.6.tar.gz"
    assert resolved.expected_sha256 == "0" * 64
    assert resolved.expected_size == 4096


def test_an_npm_release_declares_no_expected_size(monkeypatch: pytest.MonkeyPatch) -> None:
    """npm publishes the unpacked size, and the transfer is the gzipped archive.

    Declaring it as the expected size failed every npm package on the Content-Length
    check, so the cap stays with the collector rather than being pre-declared here.
    """

    monkeypatch.setattr(registry_adapter, "read_metadata", _metadata_reader())
    package = PackageRef(ecosystem=Ecosystem.NPM, name="left-pad", version="1.2.3")

    resolved = registry_adapter.registry_resolver(package)

    assert resolved.expected_size is None
    assert resolved.expected_sha256 is None


def test_a_queued_release_without_a_version_is_refused() -> None:
    package = PackageRef(ecosystem=Ecosystem.NPM, name="left-pad", version=None)

    with pytest.raises(CollectorSafetyError, match="version"):
        registry_adapter.registry_resolver(package)


def test_the_publish_time_is_read_from_each_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    """npm keeps it per version under `time`; PyPI per file as `upload_time_iso_8601`."""

    monkeypatch.setattr(registry_adapter, "read_metadata", _metadata_reader())

    npm = registry_adapter.registry_resolver(
        PackageRef(ecosystem=Ecosystem.NPM, name="left-pad", version="1.2.3")
    )
    pypi = registry_adapter.registry_resolver(
        PackageRef(ecosystem=Ecosystem.PYPI, name="fixture", version="4.5.6")
    )

    assert npm.published_at == datetime(2026, 9, 13, 17, 10, 5, 123000, tzinfo=UTC)
    assert pypi.published_at == datetime(2026, 9, 13, 17, 40, 0, 654321, tzinfo=UTC)


def test_a_version_the_time_map_does_not_name_has_no_publish_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    document = _npm_metadata("left-pad", version="1.2.3")
    document["time"] = {"1.0.0": "2020-01-01T00:00:00.000Z"}
    monkeypatch.setattr(registry_adapter, "read_metadata", lambda url: document)

    resolved = registry_adapter.registry_resolver(
        PackageRef(ecosystem=Ecosystem.NPM, name="left-pad", version="1.2.3")
    )

    assert resolved.published_at is None


@pytest.mark.parametrize(
    "value",
    [None, "", "yesterday", "2026-09-13T17:10:05", 1789318205, {"t": 1}],
)
def test_a_registry_time_that_is_not_an_aware_timestamp_is_dropped(value: object) -> None:
    """Registry text is not trusted: a guessed zone would misstate time-to-verdict."""

    assert registry_time(value) is None


def test_a_zero_limit_leaves_that_registry_unread(monkeypatch: pytest.MonkeyPatch) -> None:
    """Turning one registry off means not contacting it, not taking one row from it.

    The npm checkpoint must stay where it was, so turning npm back on resumes from the
    position it was turned off at.
    """

    seen: list[str] = []

    def read(url: str) -> bytes:
        seen.append(url)
        if "replicate.npmjs.com" in url:
            return _npm_changes(["left-pad"])
        return _pypi_feed(["fixture"])

    monkeypatch.setattr(registry_adapter, "read_feed", read)
    monkeypatch.setattr(registry_adapter, "read_metadata", _metadata_reader())
    checkpoints = registry_adapter.MemoryCheckpointStore(positions={"npm": "700"})

    found = list(
        registry_adapter.RegistryDiscoverySource(
            npm_limit=0, pypi_limit=5, checkpoints=checkpoints
        ).poll()
    )

    assert not any("replicate.npmjs.com" in url for url in seen)
    assert {target.ecosystem for target in found} == {Ecosystem.PYPI}
    assert checkpoints.read("npm") == "700"

    seen.clear()
    found = list(
        registry_adapter.RegistryDiscoverySource(
            npm_limit=5, pypi_limit=0, checkpoints=checkpoints
        ).poll()
    )

    assert seen and all("replicate.npmjs.com" in url for url in seen)
    assert "since=700" in seen[0]
    assert {target.ecosystem for target in found} == {Ecosystem.NPM}


def test_discovery_carries_the_metadata_priority_into_the_queue(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The score comes from the document resolve() read; the poller queues it as priority.

    Without it every job sits at priority 0, first in first out, while the queue's order
    already honours it.
    """

    monkeypatch.setattr(registry_adapter, "read_feed", _feeds(["reactt"], ["fixture"]))
    monkeypatch.setattr(registry_adapter, "read_metadata", _metadata_reader())

    found = {
        target.name: target
        for target in registry_adapter.RegistryDiscoverySource(npm_limit=5, pypi_limit=5).poll()
    }

    npm = found["reactt"]
    assert npm.metadata_risk_score is not None and npm.metadata_risk_score > 0
    # One edit away from a protected name, on a first release with no metadata.
    assert any(reason.startswith("name_similar_to:react") for reason in npm.priority_reasons)
    assert found["fixture"].metadata_risk_score is not None
