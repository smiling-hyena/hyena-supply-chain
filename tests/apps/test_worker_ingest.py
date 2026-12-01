from __future__ import annotations

import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path
from typing import Any, cast
from uuid import UUID

import pytest
from hyena_contracts import ArtifactManifest, ArtifactReference, JobType
from hyena_worker.ingest import (
    IngestConfig,
    IngestRefused,
    import_bundle,
    ingest_once,
    pending_bundles,
    read_manifest,
)

ARCHIVE = b"\x1f\x8b\x08synthetic archive bytes"
DIGEST = hashlib.sha256(ARCHIVE).hexdigest()


class FakeStore:
    """Records what was stored, and refuses bytes that disagree with their digest.

    Stands in for LocalArtifactStore, whose own digest check is tested where it lives;
    what matters here is that the importer passes the declared digest down at all.
    """

    def __init__(self) -> None:
        self.stored: list[tuple[str, str, int]] = []

    def store_stream(self, **kwargs: object):  # type: ignore[no-untyped-def]
        chunks = list(kwargs["chunks"])  # type: ignore[arg-type]
        payload = b"".join(chunks)
        digest = hashlib.sha256(payload).hexdigest()
        expected = kwargs.get("expected_sha256")
        assert expected == digest, "importer passed a digest that does not match the bytes"
        self.stored.append((str(kwargs["filename"]), digest, len(payload)))

        return ArtifactReference(
            artifact_id=f"sha256:{digest}",
            analysis_id=kwargs["analysis_id"],  # type: ignore[arg-type]
            package=kwargs["package"],  # type: ignore[arg-type]
            filename=str(kwargs["filename"]),
            media_type=str(kwargs["media_type"]),
            size_bytes=len(payload),
            sha256=digest,
            artifact_uri=f"artifact://quarantine/sha256:{digest}",
        )


class FakeSession:
    def __init__(self, recorder: FakeSessions) -> None:
        self._recorder = recorder

    def __enter__(self) -> FakeSession:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def begin(self):  # type: ignore[no-untyped-def]
        return self

    def add(self, *_: object) -> None:
        return None


class FakeSessions:
    """Captures the two writes the importer makes, in the order it makes them."""

    def __init__(self) -> None:
        self.recorded: list[ArtifactManifest] = []
        self.queued: list[tuple[str, JobType, UUID, str | None]] = []

    def __call__(self) -> FakeSession:
        return FakeSession(self)


@pytest.fixture()
def patched_writes(monkeypatch: pytest.MonkeyPatch) -> FakeSessions:
    sessions = FakeSessions()

    def record_artifact(_session: object, manifest: ArtifactManifest) -> None:
        sessions.recorded.append(manifest)

    def enqueue_job(
        _session: object,
        *,
        idempotency_key: str,
        job_type: JobType,
        artifact_id: UUID,
        input_ref: str | None = None,
        **_: object,
    ):  # type: ignore[no-untyped-def]
        sessions.queued.append((idempotency_key, job_type, artifact_id, input_ref))
        return object(), True

    monkeypatch.setattr("hyena_worker.ingest.record_artifact", record_artifact)
    monkeypatch.setattr("hyena_worker.ingest.enqueue_job", enqueue_job)
    return sessions


def _import(
    archive: Path, config: IngestConfig, *, sessions: FakeSessions, store: FakeStore
) -> tuple[int, int, int]:
    """Call the importer with the doubles. The casts keep the fakes out of the signature."""

    return import_bundle(archive, config, sessions=cast(Any, sessions), store=cast(Any, store))


def _ingest(
    config: IngestConfig,
    *,
    sessions: FakeSessions,
    store: FakeStore,
    run: object = subprocess.run,
):  # type: ignore[no-untyped-def]
    return ingest_once(config, sessions=cast(Any, sessions), store=cast(Any, store), run=run)


def _entry(**overrides: object) -> dict[str, object]:
    entry: dict[str, object] = {
        "sample_key": "npm_left-pad_1.0.0",
        "ecosystem": "npm",
        "name": "left-pad",
        "version": "1.0.0",
        "member": "samples/npm_left-pad_1.0.0.tgz",
        "sha256": DIGEST,
        "size_bytes": len(ARCHIVE),
        "media_type": "application/gzip",
        "category": "benign_control",
        "distribution_type": "sdist",
    }
    entry.update(overrides)
    return entry


def _bundle(path: Path, entries: list[dict[str, object]], payloads: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as bundle:
        for member, payload in payloads.items():
            info = tarfile.TarInfo(member)
            info.size = len(payload)
            bundle.addfile(info, io.BytesIO(payload))
        manifest = ("\n".join(json.dumps(entry) for entry in entries) + "\n").encode("utf-8")
        info = tarfile.TarInfo("manifest.jsonl")
        info.size = len(manifest)
        bundle.addfile(info, io.BytesIO(manifest))
    return path


def _config(tmp_path: Path, **overrides: object) -> IngestConfig:
    defaults: dict[str, object] = {
        "inbox": str(tmp_path / "inbox"),
        "passphrase_file": tmp_path / "passphrase",
        "cycle_id": "benign-control",
        "state_path": tmp_path / "ingest-state.json",
    }
    defaults.update(overrides)
    return IngestConfig(**defaults)  # type: ignore[arg-type]


def test_an_ssh_inbox_is_told_apart_from_a_local_directory(tmp_path: Path) -> None:
    assert _config(tmp_path).remote is None
    remote = _config(tmp_path, inbox="hyena-dast:/home/hyena/inbox").remote
    assert remote is not None
    assert remote[0] == "hyena-dast"
    assert str(remote[1]) == "/home/hyena/inbox"
    # A Windows path is not an ssh destination, whatever the colon suggests.
    assert _config(tmp_path, inbox="C:/staging/inbox").remote is None


def test_import_stores_the_archive_and_queues_one_prepare_job(
    tmp_path: Path, patched_writes: FakeSessions
) -> None:
    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        [_entry()],
        {"samples/npm_left-pad_1.0.0.tgz": ARCHIVE},
    )
    store = FakeStore()

    stored, queued, adopted = _import(
        archive, _config(tmp_path), sessions=patched_writes, store=store
    )

    assert (stored, queued, adopted) == (1, 1, 0)
    # Named after the package, not the member: the member carries the sample key.
    assert store.stored == [("left-pad-1.0.0.tgz", DIGEST, len(ARCHIVE))]
    manifest = patched_writes.recorded[0]
    assert manifest.package.name == "left-pad"
    assert manifest.sha256 == DIGEST
    # Nothing was fetched, and the recorded source has to say so plainly.
    assert manifest.download_url.startswith("urn:hyena:offline-artifact:")
    key, job_type, artifact_id, input_ref = patched_writes.queued[0]
    assert job_type is JobType.PREPARE
    assert key == "import:benign-control:npm_left-pad_1.0.0"
    assert artifact_id == manifest.artifact_id
    # The job carries the manifest: the analysis worker parses it from there and refuses
    # a job without it.
    assert input_ref is not None
    assert json.loads(input_ref)["sha256"] == DIGEST
    # A research dataset records no registry publish time, and none is made up.
    assert manifest.published_at is None


def test_a_publish_time_the_bundle_recorded_reaches_the_manifest(
    tmp_path: Path, patched_writes: FakeSessions
) -> None:
    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        [_entry(published_at="2026-09-13T17:10:05.123Z")],
        {"samples/npm_left-pad_1.0.0.tgz": ARCHIVE},
    )

    _import(archive, _config(tmp_path), sessions=patched_writes, store=FakeStore())

    manifest = patched_writes.recorded[0]
    assert manifest.published_at is not None
    assert manifest.published_at.isoformat() == "2026-09-13T17:10:05.123000+00:00"


def test_the_same_cycle_and_key_always_derive_the_same_artifact_id(
    tmp_path: Path, patched_writes: FakeSessions
) -> None:
    """Re-importing a cycle has to land on the same ids, or the queue's key does nothing."""

    archive = _bundle(
        tmp_path / "bundle.tar.gz", [_entry()], {"samples/npm_left-pad_1.0.0.tgz": ARCHIVE}
    )
    first = _config(tmp_path)
    _import(archive, first, sessions=patched_writes, store=FakeStore())
    _import(archive, first, sessions=patched_writes, store=FakeStore())
    assert patched_writes.recorded[0].artifact_id == patched_writes.recorded[1].artifact_id

    other_cycle = _config(tmp_path, cycle_id="benign-control-2")
    _import(archive, other_cycle, sessions=patched_writes, store=FakeStore())
    assert patched_writes.recorded[2].artifact_id != patched_writes.recorded[0].artifact_id


def test_bytes_that_disagree_with_the_manifest_are_refused(
    tmp_path: Path, patched_writes: FakeSessions
) -> None:
    """The manifest is what the operator vouched for; other bytes are another package."""

    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        [_entry()],
        {"samples/npm_left-pad_1.0.0.tgz": b"different bytes"},
    )

    with pytest.raises(IngestRefused, match="digest"):
        _import(archive, _config(tmp_path), sessions=patched_writes, store=FakeStore())


def test_a_member_nobody_declared_is_refused(tmp_path: Path) -> None:
    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        [_entry()],
        {
            "samples/npm_left-pad_1.0.0.tgz": ARCHIVE,
            "samples/npm_smuggled_9.9.9.tgz": b"undeclared",
        },
    )

    with pytest.raises(IngestRefused, match="sample not in the manifest"):
        read_manifest(archive)


def test_a_member_outside_the_samples_directory_is_refused(tmp_path: Path) -> None:
    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        [_entry(member="run/hyena/export-passphrase")],
        {"run/hyena/export-passphrase": ARCHIVE},
    )

    with pytest.raises(IngestRefused, match="neither a manifest nor a sample"):
        read_manifest(archive)


def test_a_member_that_is_not_an_archive_is_refused(tmp_path: Path) -> None:
    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        [_entry(member="samples/notes.txt")],
        {"samples/notes.txt": ARCHIVE},
    )

    with pytest.raises(IngestRefused, match="is not a package archive"):
        read_manifest(archive)


def test_a_link_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "bundle.tar.gz"
    with tarfile.open(path, "w:gz") as bundle:
        link = tarfile.TarInfo("samples/evil.tgz")
        link.type = tarfile.SYMTYPE
        link.linkname = "/run/hyena/export-passphrase"
        bundle.addfile(link)

    with pytest.raises(IngestRefused, match="link"):
        read_manifest(path)


def test_an_oversized_archive_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("hyena_worker.ingest.MAX_ARCHIVE_BYTES", 4)
    archive = _bundle(
        tmp_path / "bundle.tar.gz", [_entry()], {"samples/npm_left-pad_1.0.0.tgz": ARCHIVE}
    )

    with pytest.raises(IngestRefused, match="exceeds the limit"):
        read_manifest(archive)


def test_a_bundle_without_a_manifest_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "bundle.tar.gz"
    with tarfile.open(path, "w:gz") as bundle:
        info = tarfile.TarInfo("samples/npm_left-pad_1.0.0.tgz")
        info.size = len(ARCHIVE)
        bundle.addfile(info, io.BytesIO(ARCHIVE))

    with pytest.raises(IngestRefused):
        read_manifest(path)


def test_a_prebuilt_binary_the_size_of_the_kept_set_is_accepted(tmp_path: Path) -> None:
    """A prebuilt binary far above source-file size must not refuse its bundle."""

    from hyena_worker.ingest import MAX_EXTRACTED_BYTES

    assert MAX_EXTRACTED_BYTES >= 111 * 1024 * 1024


def test_one_refused_bundle_does_not_hold_back_the_ones_behind_it(
    tmp_path: Path, patched_writes: FakeSessions
) -> None:
    """Bundles import in order. A refusal must not end the pass, or bundles that
    contain nothing wrong would wait on a fix to a file they do not carry."""

    inbox = tmp_path / "inbox"
    inbox.mkdir()
    for name in ("samples-a-001.tar.gz.enc", "samples-a-002.tar.gz.enc"):
        (inbox / name).write_bytes(b"ciphertext")
    good = _bundle(
        tmp_path / "good.tar.gz", [_entry()], {"samples/npm_left-pad_1.0.0.tgz": ARCHIVE}
    )
    bad = _bundle(tmp_path / "bad.tar.gz", [_entry()], {"samples/notes.txt": ARCHIVE})
    config = _config(tmp_path)

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        if "enc" in args:
            source = args[args.index("-in") + 1]
            chosen = bad if "001" in source else good
            Path(args[args.index("-out") + 1]).write_bytes(chosen.read_bytes())
        return subprocess.CompletedProcess(args, 0, b"", b"")

    with pytest.raises(IngestRefused, match="rejected 1 bundle"):
        _ingest(config, sessions=patched_writes, store=FakeStore(), run=fake_run)

    # The second bundle landed and is remembered; the refused one is not, so it is
    # retried once the operator replaces it.
    assert len(patched_writes.recorded) == 1
    assert json.loads(config.state_path.read_text(encoding="utf-8")) == ["samples-a-002.tar.gz.enc"]


def test_pending_bundles_skips_what_was_already_imported(tmp_path: Path) -> None:
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    for name in ("samples-a-001.tar.gz.enc", "samples-a-002.tar.gz.enc"):
        (inbox / name).write_bytes(b"ciphertext")
    (tmp_path / "other.tar.gz.enc").write_bytes(b"not a bundle")
    config = _config(tmp_path)
    config.state_path.write_text(json.dumps(["samples-a-001.tar.gz.enc"]), encoding="utf-8")

    assert pending_bundles(config) == ["samples-a-002.tar.gz.enc"]


def test_ingest_once_decrypts_imports_and_remembers(
    tmp_path: Path, patched_writes: FakeSessions
) -> None:
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    (inbox / "samples-a-001.tar.gz.enc").write_bytes(b"ciphertext")
    plain = _bundle(
        tmp_path / "plain.tar.gz", [_entry()], {"samples/npm_left-pad_1.0.0.tgz": ARCHIVE}
    )
    config = _config(tmp_path)
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(args)
        if "enc" in args:
            Path(args[args.index("-out") + 1]).write_bytes(plain.read_bytes())
        return subprocess.CompletedProcess(args, 0, b"", b"")

    result = _ingest(config, sessions=patched_writes, store=FakeStore(), run=fake_run)

    assert result.artifacts == 1
    assert result.bundles == ("samples-a-001.tar.gz.enc",)
    assert json.loads(config.state_path.read_text(encoding="utf-8")) == ["samples-a-001.tar.gz.enc"]
    decrypt = next(args for args in calls if "enc" in args)
    assert "-pbkdf2" in decrypt and "600000" in decrypt

    # A second pass has nothing to do, and must not re-queue the same package.
    again = _ingest(config, sessions=patched_writes, store=FakeStore(), run=fake_run)
    assert again.artifacts == 0


def test_an_ssh_inbox_is_listed_and_pulled_over_ssh(
    tmp_path: Path, patched_writes: FakeSessions
) -> None:
    plain = _bundle(
        tmp_path / "plain.tar.gz", [_entry()], {"samples/npm_left-pad_1.0.0.tgz": ARCHIVE}
    )
    config = _config(tmp_path, inbox="hyena-dast:/home/hyena/inbox")
    calls: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(args)
        # The programs are looked up on PATH, so match on what the command says rather
        # than on the resolved binary's name.
        if any("ls -1" in part for part in args):
            return subprocess.CompletedProcess(
                args, 0, b"/home/hyena/inbox/samples-a-001.tar.gz.enc\n", b""
            )
        if "enc" in args:
            Path(args[args.index("-out") + 1]).write_bytes(plain.read_bytes())
        return subprocess.CompletedProcess(args, 0, b"", b"")

    result = _ingest(config, sessions=patched_writes, store=FakeStore(), run=fake_run)

    assert result.artifacts == 1
    pull = next(args for args in calls if "-q" in args)
    assert pull[2] == "hyena-dast:/home/hyena/inbox/samples-a-001.tar.gz.enc"


def test_a_carried_extraction_is_written_and_named_for_adoption(
    tmp_path: Path, patched_writes: FakeSessions
) -> None:
    """A research dataset's archive cannot be opened downstream, so its tree travels.

    The importer writes that tree and names it on the artifact; the analysis worker
    adopts it rather than trying to unpack a password-protected archive.
    """

    inventory = {"pkg/package.json": 5, "pkg/index.js": 3}
    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        [_entry(inventory=inventory)],
        {
            "samples/npm_left-pad_1.0.0.tgz": ARCHIVE,
            "extracted/npm_left-pad_1.0.0/pkg/package.json": b"{}\n\n",
            "extracted/npm_left-pad_1.0.0/pkg/index.js": b"x\n",
        },
    )
    extracted_root = tmp_path / "data" / "extracted"
    config = _config(tmp_path, extracted_root=extracted_root)

    stored, queued, adopted = _import(archive, config, sessions=patched_writes, store=FakeStore())

    assert (stored, queued, adopted) == (1, 1, 1)
    tree = extracted_root / "npm_left-pad_1.0.0"
    assert (tree / "pkg" / "package.json").read_bytes() == b"{}\n\n"
    manifest = patched_writes.recorded[0]
    adoption = manifest.metadata["adopted_extraction"]
    assert Path(adoption["root"]) == tree
    assert adoption["inventory"] == inventory
    # The same value the batch runner records, so a report says how the tree was obtained.
    assert manifest.metadata["preparation_mode"] == "adopted_verified_extraction"


def test_a_carried_extraction_needs_somewhere_to_go(
    tmp_path: Path, patched_writes: FakeSessions
) -> None:
    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        [_entry(inventory={"pkg/index.js": 3})],
        {
            "samples/npm_left-pad_1.0.0.tgz": ARCHIVE,
            "extracted/npm_left-pad_1.0.0/pkg/index.js": b"x\n",
        },
    )

    with pytest.raises(IngestRefused, match="no destination was specified"):
        _import(archive, _config(tmp_path), sessions=patched_writes, store=FakeStore())


def test_an_extracted_member_the_inventory_does_not_mention_is_refused(tmp_path: Path) -> None:
    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        [_entry(inventory={"pkg/index.js": 3})],
        {
            "samples/npm_left-pad_1.0.0.tgz": ARCHIVE,
            "extracted/npm_left-pad_1.0.0/pkg/index.js": b"x\n",
            "extracted/npm_left-pad_1.0.0/pkg/smuggled.js": b"y\n",
        },
    )

    with pytest.raises(IngestRefused, match="sample not in the manifest"):
        read_manifest(archive)


def test_an_extracted_member_outside_its_directory_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "bundle.tar.gz"
    payload = b"x\n"
    with tarfile.open(path, "w:gz") as bundle:
        info = tarfile.TarInfo("extracted/../../escaped.js")
        info.size = len(payload)
        bundle.addfile(info, io.BytesIO(payload))
        manifest = (json.dumps(_entry()) + "\n").encode("utf-8")
        info = tarfile.TarInfo("manifest.jsonl")
        info.size = len(manifest)
        bundle.addfile(info, io.BytesIO(manifest))

    with pytest.raises(IngestRefused, match="outside the extraction directory"):
        read_manifest(path)


def test_an_empty_inventory_is_refused(tmp_path: Path) -> None:
    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        [_entry(inventory={})],
        {"samples/npm_left-pad_1.0.0.tgz": ARCHIVE},
    )

    with pytest.raises(IngestRefused, match="inventory"):
        read_manifest(archive)


def test_the_stored_filename_never_carries_the_evaluation_sample_key(
    tmp_path: Path, patched_writes: FakeSessions
) -> None:
    """The model input must not see `npm_malicious_intent_...` as a filename."""

    labelled = "npm_malicious_intent_left-pad_1.0.0"
    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        [
            _entry(sample_key=labelled, member=f"samples/{labelled}.tgz"),
            _entry(
                sample_key="npm_benign_control_left-pad_1.0.1",
                member="samples/npm_benign_control_left-pad_1.0.1.tgz",
                version="1.0.1",
                filename="left-pad-1.0.1.tgz",
            ),
        ],
        {
            f"samples/{labelled}.tgz": ARCHIVE,
            "samples/npm_benign_control_left-pad_1.0.1.tgz": ARCHIVE,
        },
    )
    store = FakeStore()

    _import(archive, _config(tmp_path), sessions=patched_writes, store=store)

    names = [name for name, _, _ in store.stored]
    assert names == ["left-pad-1.0.0.tgz", "left-pad-1.0.1.tgz"]
    for manifest in patched_writes.recorded:
        assert "malicious" not in manifest.filename and "benign" not in manifest.filename


def test_neutral_filename_keeps_multi_part_archive_suffixes() -> None:
    from hyena_worker.ingest import neutral_filename

    entry = {
        "member": "samples/pypi_malicious_intent_x_1.2.3.tar.gz",
        "name": "x",
        "version": "1.2.3",
    }
    assert neutral_filename(entry) == "x-1.2.3.tar.gz"
    scoped = {
        "member": "samples/npm_compromised_lib_@a@b_19.4.9.9.zip",
        "name": "@a/b",
        "version": "19.4.9",
    }
    assert neutral_filename(scoped) == "a_b-19.4.9.zip"
    # A recorded name with a path in it is not trusted as a name.
    assert neutral_filename({**entry, "filename": "../evil.tar.gz"}).startswith("x-1.2.3")


class CappedStore(FakeStore):
    """The real store's size cap, at a size a test can reach."""

    def __init__(self, cap: int) -> None:
        super().__init__()
        self.cap = cap

    def store_stream(self, **kwargs: object):  # type: ignore[no-untyped-def]
        from hyena_pipeline import ArtifactLimitError

        size = kwargs.get("expected_size")
        if isinstance(size, int) and size > self.cap:
            raise ArtifactLimitError("artifact exceeds maximum size")
        return super().store_stream(**kwargs)


def test_an_archive_the_store_will_not_keep_leaves_out_that_sample_only(
    tmp_path: Path, patched_writes: FakeSessions
) -> None:
    """The bundle's member cap is above the store's. An archive between the two passes
    every bundle check and would escape `ingest_once` uncaught, so the daemon would die
    on the same member every pass and every bundle behind it would wait."""

    big = b"x" * 64
    big_digest = hashlib.sha256(big).hexdigest()
    archive = _bundle(
        tmp_path / "bundle.tar.gz",
        [
            _entry(
                sample_key="npm_big_1.0.0",
                name="big",
                member="samples/npm_big_1.0.0.tgz",
                sha256=big_digest,
                size_bytes=len(big),
            ),
            _entry(),
        ],
        {"samples/npm_big_1.0.0.tgz": big, "samples/npm_left-pad_1.0.0.tgz": ARCHIVE},
    )
    store = CappedStore(cap=len(ARCHIVE))
    assert len(big) > store.cap

    stored, queued, _ = _import(archive, _config(tmp_path), sessions=patched_writes, store=store)

    assert (stored, queued) == (1, 1)
    assert [name for name, _, _ in store.stored] == ["left-pad-1.0.0.tgz"]
    assert [key for key, *_ in patched_writes.queued] == [
        "import:benign-control:npm_left-pad_1.0.0"
    ]
