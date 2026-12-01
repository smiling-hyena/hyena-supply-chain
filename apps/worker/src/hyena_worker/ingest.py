"""Bring collected packages onto the analysis plane without a registry fetch.

A cycle replays packages that were collected once and kept. The collect worker cannot
produce them again -- most are gone from the registries, which is what makes a kept set
worth keeping -- and a Pod has no shell, so an operator cannot put them there by hand
either. This module is that missing door: an encrypted bundle of archives plus a
manifest, staged on the analysis VM, pulled in over the ssh route the DAST transport
already uses.

Why that route and not the bucket: the deployment plan keeps collected packages out of
Cloud Storage, and the analysis VM is a machine we chose, already receives every sample
for its sandbox runs, and is reachable from the Pod with a key the Pod already holds.
Nothing here puts a package in a bucket.

What it does not do:

* **It does not fetch.** No registry, no network beyond the ssh pull. The bytes are the
  ones the bundle carries, checked against the digest the manifest declares.
* **It does not run or extract package code.** Bytes go into the quarantine store and a
  PREPARE job is queued -- the same two writes the collect worker makes. The preparer
  and the sandbox stay the only things that open a package.
* **It does not trust the bundle's paths.** Members are checked before extraction and
  each archive is written under a name derived from its sample key, never from a path
  inside the bundle.

The bundle is built by ``scripts/bundle_samples.py`` on the operator's machine.
"""

from __future__ import annotations

import hashlib
import json
import logging
import subprocess
import tarfile
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from uuid import NAMESPACE_URL, UUID, uuid5

from hyena_collector import registry_time
from hyena_contracts import ArtifactManifest, ArtifactStatus, Ecosystem, JobType, PackageRef
from hyena_pipeline import ArtifactLimitError, ArtifactStore
from hyena_pipeline.queue import enqueue_job
from hyena_pipeline.repositories import record_artifact
from sqlalchemy.orm import Session, sessionmaker

from hyena_worker.export import PBKDF2_ITERATIONS, resolve
from hyena_worker.restore import decrypt_command

LOGGER = logging.getLogger("hyena.worker.ingest")

MANIFEST_MEMBER = "manifest.jsonl"
SAMPLE_PREFIX = "samples/"
# Some kept packages cannot be opened here: a research dataset ships them as
# password-protected archives, so the bytes are kept as they arrived and a trusted
# boundary's extraction travels with them. Those members live under this prefix and are
# adopted rather than unpacked (hyena_preparer.adopt_extracted_artifact).
EXTRACTED_PREFIX = "extracted/"
ADOPTION_KEY = "adopted_extraction"

# Suffixes a collected package arrives as. Unlike the report path, archives are what this
# bundle is *for*; the list is here to refuse a member that is not one.
ARCHIVE_SUFFIXES = (".tgz", ".tar.gz", ".whl", ".zip", ".egg", ".tar.bz2", ".tar.xz")

# One package. Large enough for the biggest archive in the kept sets (a few tens of MB)
# and small enough that a malformed bundle cannot fill a Pod's disk from one member.
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
# One file inside a carried extraction. Some packages ship prebuilt binaries, so a
# source-file-sized cap would refuse a whole bundle (and, because bundles import in
# order, every bundle behind it). Same ceiling as an archive.
MAX_EXTRACTED_BYTES = 256 * 1024 * 1024


class IngestRefused(RuntimeError):
    """A bundle held something the quarantine must not receive."""


@dataclass(frozen=True, slots=True)
class IngestConfig:
    """Where the bundles are staged, and what this deployment calls the work."""

    # ``<ssh alias>:<directory>`` -- the Pod's ssh_config alias for the analysis VM and
    # the directory bundles are staged in. A local directory is accepted too, which is
    # how the tests and a single-machine deployment run.
    inbox: str
    passphrase_file: Path
    # Namespaces the derived ids. Two cycles replaying the same package must not collide
    # on artifact_id, and re-importing the same cycle must land on the same ids so the
    # queue's idempotency key does the work it exists for.
    cycle_id: str
    state_path: Path
    # Where a carried extraction is written. Below ``data/`` because the preparer refuses
    # to adopt a tree outside the approved boundary, which is the same rule the artifact
    # store keeps for collected bytes.
    extracted_root: Path | None = None
    # Recorded on every artifact so a report says where the bytes came from.
    origin: str = "kept-collection-replay"

    @property
    def remote(self) -> tuple[str, PurePosixPath] | None:
        """The ssh destination and directory, or None when the inbox is a local path."""

        alias, separator, directory = self.inbox.partition(":")
        # A Windows drive letter is not an ssh alias. Length one is the tell.
        if not separator or len(alias) < 2:
            return None
        return alias, PurePosixPath(directory or ".")


@dataclass(frozen=True, slots=True)
class IngestResult:
    bundles: tuple[str, ...]
    artifacts: int
    queued: int
    adopted: int = 0


def _load_state(path: Path) -> set[str]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()
    return set(value) if isinstance(value, list) else set()


def _save_state(path: Path, names: set[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(sorted(names)), encoding="utf-8")


def list_command(config: IngestConfig) -> list[str]:
    """How the staged bundles are listed. ``ssh`` when the inbox is on the VM."""

    remote = config.remote
    assert remote is not None
    alias, directory = remote
    # -f keeps the glob from expanding to a literal when the directory is empty, and the
    # listing is one name per line either way.
    return resolve(("ssh", alias, f"ls -1 {directory}/samples-*.tar.gz.enc 2>/dev/null || true"))


def pull_command(config: IngestConfig, name: str, destination: Path) -> list[str]:
    remote = config.remote
    assert remote is not None
    alias, directory = remote
    return resolve(("scp", "-q", f"{alias}:{directory}/{name}", str(destination)))


def pending_bundles(config: IngestConfig, *, run: object = subprocess.run) -> list[str]:
    """Bundle names staged for this deployment that it has not imported yet."""

    done = _load_state(config.state_path)
    remote = config.remote
    if remote is None:
        names = sorted(path.name for path in Path(config.inbox).glob("samples-*.tar.gz.enc"))
    else:
        listing = run(list_command(config), check=True, capture_output=True)  # type: ignore[operator]
        names = sorted(
            PurePosixPath(line.strip()).name
            for line in listing.stdout.decode("utf-8", "replace").splitlines()
            if line.strip()
        )
    return [name for name in names if name not in done]


def read_manifest(archive: Path) -> list[dict[str, object]]:
    """The bundle's manifest, refusing a bundle that carries anything else.

    Checked before extraction. The bundle was built by our own tool, but this one is
    unlike the report bundles: it carries package archives on purpose, so the checks are
    what keep a malformed one from writing outside the quarantine or dropping a member
    nothing declared.
    """

    entries: list[dict[str, object]] = []
    declared: set[str] = set()
    with tarfile.open(archive, "r:gz") as bundle:
        members = bundle.getmembers()
        for member in members:
            if member.issym() or member.islnk():
                raise IngestRefused(f"{member.name} in the bundle is a link")
            if member.isdir():
                continue
            if not member.isfile():
                raise IngestRefused(f"{member.name} in the bundle is not a regular file")
            name = member.name
            if name == MANIFEST_MEMBER:
                continue
            if name.startswith(EXTRACTED_PREFIX):
                relative = name[len(EXTRACTED_PREFIX) :]
                if ".." in PurePosixPath(relative).parts or PurePosixPath(relative).is_absolute():
                    raise IngestRefused(
                        f"{name} in the bundle points outside the extraction directory"
                    )
                if member.size > MAX_EXTRACTED_BYTES:
                    raise IngestRefused(
                        f"{name} in the bundle exceeds the limit of {MAX_EXTRACTED_BYTES} bytes"
                    )
                continue
            if not name.startswith(SAMPLE_PREFIX):
                raise IngestRefused(f"{name} in the bundle is neither a manifest nor a sample")
            relative = name[len(SAMPLE_PREFIX) :]
            if ".." in PurePosixPath(relative).parts or PurePosixPath(relative).is_absolute():
                raise IngestRefused(f"{name} in the bundle points outside the sample directory")
            if not relative.casefold().endswith(ARCHIVE_SUFFIXES):
                raise IngestRefused(f"{name} in the bundle is not a package archive")
            if member.size > MAX_ARCHIVE_BYTES:
                raise IngestRefused(
                    f"{name} in the bundle exceeds the limit of {MAX_ARCHIVE_BYTES} bytes"
                )
        try:
            handle = bundle.extractfile(MANIFEST_MEMBER)
        except KeyError as missing:
            # A bundle with no manifest is a bundle nothing vouched for: there is no
            # digest to check the archives against and no package identity to record.
            raise IngestRefused(f"The bundle has no {MANIFEST_MEMBER}") from missing
        if handle is None:
            raise IngestRefused(f"The bundle has no {MANIFEST_MEMBER}")
        with handle:
            for line in handle.read().decode("utf-8").splitlines():
                if not line.strip():
                    continue
                entry = json.loads(line)
                for field in ("sample_key", "ecosystem", "name", "version", "member", "sha256"):
                    if not entry.get(field):
                        raise IngestRefused(f"Manifest entry is missing {field}: {line[:120]}")
                declared.add(str(entry["member"]))
                inventory = entry.get("inventory")
                if inventory is not None:
                    if not isinstance(inventory, dict) or not inventory:
                        raise IngestRefused(
                            f"The inventory of {entry['sample_key']} is empty or malformed"
                        )
                    prefix = f"{EXTRACTED_PREFIX}{entry['sample_key']}/"
                    for path in inventory:
                        declared.add(f"{prefix}{path}")
                entries.append(entry)
        undeclared = {
            member.name for member in members if member.isfile() and member.name != MANIFEST_MEMBER
        } - declared
        if undeclared:
            # A member nobody declared is a member nobody checked the digest of, and for a
            # carried extraction it is a file the inventory does not account for -- which
            # is exactly what the preparer's adoption check exists to refuse.
            raise IngestRefused(
                f"The bundle has a sample not in the manifest: {sorted(undeclared)[:3]}"
            )
    return entries


def _artifact_id(config: IngestConfig, sample_key: str) -> UUID:
    return uuid5(NAMESPACE_URL, f"hyena:{config.cycle_id}:artifact:{sample_key}")


def write_extraction(
    bundle: tarfile.TarFile,
    sample_key: str,
    inventory: dict[str, object],
    root: Path,
) -> Path:
    """Write one carried extraction under ``root/<sample key>`` and return that directory.

    Files are written by the inventory's own relative paths, joined and then checked to
    still be inside the destination: the inventory came in the bundle, and a path that
    escapes the directory must fail here rather than at the filesystem.
    """

    destination = root / sample_key
    destination.mkdir(parents=True, exist_ok=True)
    for relative in inventory:
        target = (destination / relative).resolve()
        if not target.is_relative_to(destination.resolve()):
            raise IngestRefused(
                f"The inventory path of {sample_key} is outside the extraction directory: "
                f"{relative}"
            )
        handle = bundle.extractfile(f"{EXTRACTED_PREFIX}{sample_key}/{relative}")
        if handle is None:
            raise IngestRefused(f"Cannot read {relative} of {sample_key} from the bundle")
        target.parent.mkdir(parents=True, exist_ok=True)
        with handle, target.open("wb") as output:
            while chunk := handle.read(1024 * 1024):
                output.write(chunk)
    return destination


def neutral_filename(entry: Mapping[str, object]) -> str:
    """The name the stored artifact carries -- never the evaluation sample key.

    The bundle member is named after the sample key because that key is unique and safe as a
    path. The key is also an evaluation label (`npm_malicious_intent_...`), and the artifact
    filename travels on: into DAST error text, into reports, and
    possibly into model input. The archive's original name is used when the bundle recorded
    it; otherwise a name built from the package itself.
    """

    original = entry.get("filename")
    if isinstance(original, str) and original and "/" not in original and "\\" not in original:
        return original
    member = PurePosixPath(str(entry["member"])).name.casefold()
    suffix = next(
        (
            known
            for known in (".tar.gz", ".tgz", ".whl", ".zip", ".tar.bz2", ".egg")
            if member.endswith(known)
        ),
        PurePosixPath(member).suffix,
    )
    name = str(entry["name"]).replace("/", "_").replace("@", "")
    return f"{name}-{entry['version']}{suffix}"


def import_bundle(
    archive: Path,
    config: IngestConfig,
    *,
    sessions: sessionmaker[Session],
    store: ArtifactStore,
) -> tuple[int, int, int]:
    """Store one bundle's archives and queue a PREPARE job for each.

    Returns (stored, queued, adopted). An artifact whose manifest entry carries an
    inventory also carries the extraction a trusted boundary already validated; that tree
    is written out and named on the artifact, and the analysis worker adopts it instead of
    unpacking bytes it cannot open.
    """

    entries = read_manifest(archive)
    stored = 0
    queued = 0
    adopted = 0
    with tarfile.open(archive, "r:gz") as bundle:
        for entry in entries:
            sample_key = str(entry["sample_key"])
            member = str(entry["member"])
            handle = bundle.extractfile(member)
            if handle is None:
                raise IngestRefused(f"Cannot read {member} in the bundle")
            with handle:
                payload = handle.read()
            digest = hashlib.sha256(payload).hexdigest()
            if digest != str(entry["sha256"]).casefold():
                # The manifest is what the operator vouched for. Bytes that disagree with
                # it are not the sample that was approved for this cycle.
                raise IngestRefused(f"The digest of {sample_key} differs from the manifest")
            artifact_id = _artifact_id(config, sample_key)
            package = PackageRef(
                ecosystem=Ecosystem(str(entry["ecosystem"])),
                name=str(entry["name"]),
                version=str(entry["version"]),
            )
            filename = neutral_filename(entry)
            try:
                reference = store.store_stream(
                    analysis_id=artifact_id,
                    package=package,
                    filename=filename,
                    media_type=str(entry.get("media_type") or "application/octet-stream"),
                    chunks=[payload],
                    expected_sha256=digest,
                    expected_size=len(payload),
                    source_metadata={
                        "origin": config.origin,
                        "category": entry.get("category"),
                        "fetched": False,
                    },
                )
            except ArtifactLimitError as error:
                # One sample the store will not keep, not a bad bundle. This bundle's own
                # member cap is higher than the store's default, so an archive between
                # the two passes every check above and would escape `ingest_once`
                # uncaught: the daemon would die, the bundle would never be marked done,
                # and the next pass would die on the same member, holding every bundle
                # behind it. The sample is left out and the rest of the bundle goes on.
                LOGGER.error(
                    "%s left out of %s: %d bytes, the artifact store refused it (%s)",
                    sample_key,
                    archive.name,
                    len(payload),
                    error,
                )
                continue
            metadata: dict[str, object] = {"import_bundle": archive.name}
            inventory = entry.get("inventory")
            if isinstance(inventory, dict) and inventory:
                if config.extracted_root is None:
                    raise IngestRefused(
                        f"{sample_key} brought an extraction tree but no destination was specified"
                    )
                tree = write_extraction(bundle, sample_key, inventory, config.extracted_root)
                metadata[ADOPTION_KEY] = {
                    "root": str(tree),
                    "inventory": inventory,
                }
                # The same value the batch runner records, so a report from either path
                # says how the tree was obtained.
                metadata["preparation_mode"] = "adopted_verified_extraction"
                adopted += 1
            manifest = ArtifactManifest(
                artifact_id=artifact_id,
                source_event_id=str(
                    uuid5(NAMESPACE_URL, f"hyena:{config.cycle_id}:source-event:{sample_key}")
                ),
                package=package,
                filename=filename,
                distribution_type=str(entry.get("distribution_type") or "sdist"),
                # Not a URL anything resolves: these bytes came from a kept collection,
                # and a fabricated source has to be obviously fabricated.
                download_url=f"urn:hyena:offline-artifact:{artifact_id}",
                size_bytes=len(payload),
                sha256=digest,
                artifact_reference=reference,
                status=ArtifactStatus.AVAILABLE,
                collected_at=reference.collected_at,
                # A kept collection says when the version was published only if whoever
                # built the bundle recorded it; most research datasets do not.
                published_at=registry_time(entry.get("published_at")),
                metadata=metadata,
            )
            stored += 1
            with sessions() as session, session.begin():
                # Artifact row first: jobs.artifact_id has a foreign key to it. Same two
                # writes, same order, as the collect worker.
                record_artifact(session, manifest)
                _, created = enqueue_job(
                    session,
                    idempotency_key=f"import:{config.cycle_id}:{sample_key}",
                    job_type=JobType.PREPARE,
                    artifact_id=artifact_id,
                    # The manifest travels in the job. The analysis worker parses it from
                    # here and refuses a job without it, so queueing only the artifact id
                    # produced a queue of jobs nothing could run.
                    input_ref=manifest.model_dump_json(),
                )
            queued += int(created)
    return stored, queued, adopted


def ingest_once(
    config: IngestConfig,
    *,
    sessions: sessionmaker[Session],
    store: ArtifactStore,
    run: object = subprocess.run,
    bundles: list[str] | None = None,
) -> IngestResult:
    """Pull, decrypt and import every staged bundle this deployment has not seen."""

    names = bundles if bundles is not None else pending_bundles(config, run=run)
    if not names:
        return IngestResult(bundles=(), artifacts=0, queued=0)
    done = _load_state(config.state_path)
    artifacts = 0
    queued = 0
    adopted = 0
    taken: list[str] = []
    refused: list[str] = []
    remote = config.remote
    with tempfile.TemporaryDirectory(prefix="hyena-ingest-") as scratch:
        for name in names:
            encrypted = Path(scratch) / name
            if remote is None:
                encrypted.write_bytes((Path(config.inbox) / name).read_bytes())
            else:
                run(pull_command(config, name, encrypted), check=True, capture_output=True)  # type: ignore[operator]
            archive = Path(scratch) / f"{name}.tar.gz"
            run(  # type: ignore[operator]
                decrypt_command(encrypted, archive, config.passphrase_file),
                check=True,
                capture_output=True,
            )
            try:
                stored, added, taken_trees = import_bundle(
                    archive, config, sessions=sessions, store=store
                )
            except IngestRefused as error:
                # Refused loudly, and only this bundle. One bad member used to stop the
                # pass, and every bundle queued behind it waited on a fix to a file it
                # did not contain. The refusal is raised again once the rest are in.
                LOGGER.error("bundle %s refused: %s", name, error)
                refused.append(f"{name}: {error}")
                encrypted.unlink(missing_ok=True)
                archive.unlink(missing_ok=True)
                continue
            artifacts += stored
            queued += added
            adopted += taken_trees
            encrypted.unlink(missing_ok=True)
            archive.unlink(missing_ok=True)
            taken.append(name)
            done.add(name)
            # Written per bundle, not at the end: a failure on the fifth bundle should
            # not re-import the four that already landed.
            _save_state(config.state_path, done)
    LOGGER.info(
        "imported %d package(s) from %d bundle(s), %d newly queued, %d with a carried extraction",
        artifacts,
        len(taken),
        queued,
        adopted,
    )
    if refused:
        raise IngestRefused(
            f"Ingest rejected {len(refused)} bundle(s) (the other {len(taken)} were loaded): "
            + "; ".join(refused)
        )
    return IngestResult(bundles=tuple(taken), artifacts=artifacts, queued=queued, adopted=adopted)


__all__ = [
    "PBKDF2_ITERATIONS",
    "IngestConfig",
    "IngestRefused",
    "IngestResult",
    "import_bundle",
    "ingest_once",
    "pending_bundles",
    "read_manifest",
]
