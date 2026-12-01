"""The deployment's own connection test.

The Pod has no shell, no ssh and no exposed database, so this is the only way to put
something through its queue. These cover the two properties that make it trustworthy:
it fetches nothing, and it fails when the report does not appear.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from hyena_contracts import ArtifactReference, JobType
from hyena_worker.selftest import (
    FILENAME,
    PACKAGE_NAME,
    await_report,
    enqueue_selftest,
    synthetic_archive,
)


class _Store:
    """Records what was stored without writing anything."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def store_stream(self, **kwargs: Any) -> ArtifactReference:
        self.calls.append(kwargs)
        payload = b"".join(kwargs["chunks"])
        digest = hashlib.sha256(payload).hexdigest()
        return ArtifactReference(
            artifact_id=f"sha256:{digest}",
            analysis_id=kwargs["analysis_id"],
            package=kwargs["package"],
            filename=kwargs["filename"],
            media_type=kwargs["media_type"],
            size_bytes=len(payload),
            sha256=digest,
            artifact_uri=f"artifact://quarantine/sha256:{digest}",
        )


class _Session:
    def __enter__(self) -> _Session:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def begin(self) -> _Session:
        return self


class _Job:
    def __init__(self, job_id: UUID) -> None:
        self.id = job_id


class _Sessions:
    """A sessionmaker stand-in; the queue call is patched at the module boundary."""

    def __call__(self) -> _Session:
        return _Session()


def test_the_synthetic_package_is_a_tarball_of_two_text_files() -> None:
    with tarfile.open(fileobj=io.BytesIO(synthetic_archive())) as archive:
        names = archive.getnames()
        manifest = archive.extractfile("package/package.json")
        assert manifest is not None
        parsed = json.loads(manifest.read())

    assert names == ["package/package.json", "package/install.js"]
    assert parsed["name"] == PACKAGE_NAME
    # Suspicious as text so SAST has something to find, inert as bytes.
    assert parsed["scripts"]["postinstall"] == "node install.js"


def test_the_package_is_built_here_and_never_fetched(monkeypatch: Any) -> None:
    """The poller and the collect worker touch registries; this must not."""

    store = _Store()
    queued: dict[str, Any] = {}

    def fake_enqueue(session: Any, **kwargs: Any) -> tuple[_Job, bool]:
        queued.update(kwargs)
        return _Job(uuid4()), True

    monkeypatch.setattr("hyena_worker.selftest.enqueue_job", fake_enqueue)
    monkeypatch.setattr("hyena_worker.selftest.record_artifact", lambda session, manifest: True)

    manifest, _ = enqueue_selftest(sessions=_Sessions(), store=store)  # type: ignore[arg-type]

    assert len(store.calls) == 1
    assert store.calls[0]["filename"] == FILENAME
    assert store.calls[0]["source_metadata"]["fetched"] is False
    # The download URL is recorded but obviously fabricated: nothing resolves .invalid.
    assert manifest.download_url.endswith(FILENAME)
    assert ".invalid/" in manifest.download_url
    assert queued["job_type"] is JobType.PREPARE
    assert queued["artifact_id"] == manifest.artifact_id
    assert json.loads(queued["input_ref"])["artifact_id"] == str(manifest.artifact_id)


def test_each_run_queues_its_own_job(monkeypatch: Any) -> None:
    """An idempotent second call would return the first run's job and prove nothing."""

    keys: list[str] = []

    def fake_enqueue(session: Any, **kwargs: Any) -> tuple[_Job, bool]:
        keys.append(kwargs["idempotency_key"])
        return _Job(uuid4()), True

    monkeypatch.setattr("hyena_worker.selftest.enqueue_job", fake_enqueue)
    monkeypatch.setattr("hyena_worker.selftest.record_artifact", lambda session, manifest: True)

    enqueue_selftest(sessions=_Sessions(), store=_Store())  # type: ignore[arg-type]
    enqueue_selftest(sessions=_Sessions(), store=_Store())  # type: ignore[arg-type]

    assert keys[0] != keys[1]


def test_the_report_is_found_by_the_artifact_it_names(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    artifact_id = uuid4()
    (reports / "other.json").write_text(json.dumps({"artifact_id": str(uuid4())}))
    wanted = reports / "wanted.json"
    wanted.write_text(json.dumps({"artifact_id": str(artifact_id)}))

    assert await_report(reports, artifact_id, timeout_seconds=1) == wanted


def test_a_missing_report_is_a_failure_not_a_wait_forever(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()

    assert await_report(reports, uuid4(), timeout_seconds=0.1) is None
