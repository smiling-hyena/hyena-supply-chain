"""Build an encrypted bundle of kept packages and stage it for the analysis plane.

Runs on the operator's machine, where the kept collections live. The analysis plane
cannot fetch these packages again -- most are gone from the registries -- and a Pod has
no shell, so this is how a cycle's input reaches it: a tar of the archives plus a
manifest, AES-encrypted with the same passphrase the report export uses, copied to the
analysis VM's inbox over the tunnel that is already open for DAST.

    uv run python scripts/bundle_samples.py \\
        --manifest data/benign-control-v1/extraction-manifest.json \\
        --case-root data/benign-control-v1 \\
        --cycle-id benign-control \\
        --passphrase-file <dir>/export-passphrase.txt \\
        --out <dir>/bundles \\
        --stage <dast-vm>:/home/hyena/inbox

Nothing here opens a package. Archives are read as bytes, digested, and written into the
tar as they are; the manifest records what the extraction boundary already recorded.

**The bundle never goes to a bucket.** The deployment plan keeps collected packages out
of Cloud Storage; the staging destination is a machine chosen by the operator, reached by ssh.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from hyena_worker.export import PBKDF2_ITERATIONS, encrypt_command, resolve  # noqa: E402

# Keep each bundle small enough to re-send after a Pod is reclaimed without re-sending
# the whole set.
DEFAULT_BATCH = 200


def _media_type(filename: str) -> str:
    lowered = filename.casefold()
    if lowered.endswith(".zip"):
        return "application/zip"
    if lowered.endswith((".tgz", ".tar.gz")):
        return "application/gzip"
    if lowered.endswith(".whl"):
        return "application/zip"
    return "application/octet-stream"


def entries(
    manifest_path: Path, case_root: Path, *, carry_extraction: bool
) -> Iterator[dict[str, object]]:
    """One record per package, as the extraction manifest already describes it.

    ``carry_extraction`` decides whether the validated extraction travels with the
    archive. It has to for a research dataset: those archives are password-protected, so
    nothing downstream can open them, and the analysis plane adopts the extraction a
    trusted boundary already made instead. For an ordinary ``.tgz``/``.whl`` it is waste
    -- the preparer unpacks those itself, and the tree is three times the archive.
    """

    records = json.loads(manifest_path.read_text(encoding="utf-8"))
    for record in records:
        archive = case_root / record["local_path"]
        payload = archive.read_bytes()
        sample_key = record.get("sample_key") or (
            f"{record['ecosystem']}_{record['package']}_{record['version']}"
        )
        # The member name comes from the sample key, not from the archive's own path: a
        # scoped npm name carries a slash, and a path out of the manifest is a path the
        # importer would have to trust.
        safe_key = str(sample_key).replace("/", "_").replace("\\", "_")
        yield {
            "sample_key": str(sample_key),
            "ecosystem": record["ecosystem"],
            "name": record["package"],
            "version": record["version"],
            "member": f"samples/{safe_key}{''.join(Path(archive.name).suffixes[-2:])}",
            # The archive's own name, for the stored artifact. The member is named after the
            # sample key, which is an evaluation label and must not become the filename.
            "filename": archive.name,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "size_bytes": len(payload),
            "media_type": _media_type(archive.name),
            "category": record.get("category"),
            "distribution_type": record.get("distribution_type") or "sdist",
            # Only when the extraction manifest recorded it; never filled in here.
            **({"published_at": record["published_at"]} if record.get("published_at") else {}),
            "_path": str(archive),
            # The inventory the extraction boundary recorded. Its presence is what tells
            # the importer to carry the tree and the worker to adopt it.
            **(
                {"inventory": record["inventory"], "_extracted": record["extracted_root"]}
                if carry_extraction and record.get("inventory") and record.get("extracted_root")
                else {}
            ),
        }


def write_bundle(batch: list[dict[str, object]], archive: Path) -> None:
    with tarfile.open(archive, "w:gz") as bundle:
        manifest_lines = []
        for entry in batch:
            source = Path(str(entry.pop("_path")))
            bundle.add(source, arcname=str(entry["member"]), recursive=False)
            extracted = entry.pop("_extracted", None)
            if extracted is not None:
                root = Path(str(extracted))
                inventory = dict(entry["inventory"])  # type: ignore[arg-type]
                for relative in inventory:
                    # Added by the inventory's own paths rather than by walking the tree:
                    # the inventory is what the importer checks the members against, and
                    # a file the record does not mention must not travel.
                    path = str(relative)
                    bundle.add(
                        root / path,
                        arcname=f"extracted/{entry['sample_key']}/{path}",
                        recursive=False,
                    )
            manifest_lines.append(json.dumps(entry, ensure_ascii=False))
        payload = ("\n".join(manifest_lines) + "\n").encode("utf-8")
        info = tarfile.TarInfo("manifest.jsonl")
        info.size = len(payload)
        import io

        bundle.addfile(info, io.BytesIO(payload))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True, help="extraction manifest JSON")
    parser.add_argument(
        "--case-root", type=Path, required=True, help="directory local_path is relative to"
    )
    parser.add_argument("--cycle-id", required=True, help="recorded in the bundle name")
    parser.add_argument("--passphrase-file", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="where the bundles are written")
    parser.add_argument(
        "--stage",
        default=None,
        help="ssh destination to copy the bundles to, e.g. <dast-vm>:/home/hyena/inbox",
    )
    parser.add_argument("--batch", type=int, default=DEFAULT_BATCH, help="packages per bundle")
    parser.add_argument(
        "--carry-extraction",
        action="store_true",
        help=(
            "send the validated extraction with each archive. Required for a dataset "
            "whose archives are password-protected: nothing downstream can open those, "
            "so the analysis plane adopts the extraction instead"
        ),
    )
    parser.add_argument("--limit", type=int, default=None, help="stop after this many packages")
    args = parser.parse_args(argv)

    if shutil.which("openssl") is None:
        parser.error("openssl is required to encrypt the bundle")
    args.out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")

    batch: list[dict[str, object]] = []
    written: list[Path] = []
    total = 0

    def flush(index: int) -> None:
        if not batch:
            return
        name = f"samples-{args.cycle_id}-{stamp}-{index:03d}.tar.gz.enc"
        with tempfile.TemporaryDirectory(prefix="hyena-bundle-") as scratch:
            plain = Path(scratch) / "bundle.tar.gz"
            write_bundle(batch, plain)
            encrypted = args.out / name
            subprocess.run(
                encrypt_command(plain, encrypted, args.passphrase_file),
                check=True,
                capture_output=True,
            )
        written.append(args.out / name)
        print(f"{name}: {len(batch)} items, {(args.out / name).stat().st_size / 1e6:.1f}MB")
        batch.clear()

    for entry in entries(args.manifest, args.case_root, carry_extraction=args.carry_extraction):
        batch.append(entry)
        total += 1
        if len(batch) >= args.batch:
            flush(len(written) + 1)
        if args.limit is not None and total >= args.limit:
            break
    flush(len(written) + 1)

    print(f"Samples: {total}, bundles: {len(written)}, PBKDF2 iterations: {PBKDF2_ITERATIONS}")

    if args.stage:
        destination = args.stage
        for path in written:
            subprocess.run(
                resolve(("scp", "-q", str(path), f"{destination}/{path.name}")),
                check=True,
            )
        print(f"Delivered {len(written)} bundles to {destination}")
    else:
        print("Nothing was delivered (set a destination with --stage)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
