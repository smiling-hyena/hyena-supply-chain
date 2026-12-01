"""Build a benign control set that the full pipeline can process like any other cycle.

A cycle that runs on malicious-only data can show recall and
nothing else: a rule that escalates everything scores perfectly there. The verified
adjudication thresholds, the DAST eligibility combination rule, and the SAST severities
all need a corpus of packages that are *not* malicious before any of them can be called
tuned rather than guessed.

This downloads popular npm and PyPI releases into a case directory under ``data/``,
extracts them through the shared preparer (same limits, same link/traversal refusals as a
real artifact), and writes an ``extraction-manifest.json`` with the same shape a
malicious-sample cycle uses, so the same runner can drive both.

Nothing here installs, imports, builds, or executes a downloaded package. Only the
approved DAST sandbox may execute one, later, through the normal pipeline.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from hyena_contracts import ArtifactManifest, ArtifactStatus, Ecosystem, PackageRef
from hyena_pipeline import LocalArtifactStore
from hyena_preparer import PreparationError, prepare_artifact

CATEGORY = "benign_control"
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024
HTTP_TIMEOUT_SECONDS = 30
USER_AGENT = "hyena-benign-control/0.1"


class ControlSetError(RuntimeError):
    """A control-set package could not be collected."""


@dataclass(frozen=True)
class Candidate:
    ecosystem: Ecosystem
    package: str
    version: str
    filename: str
    url: str

    @property
    def sample_key(self) -> str:
        return f"{self.ecosystem.value}_{CATEGORY}_{self.package}_{self.version}"


def _request_json(url: str) -> dict[str, Any]:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            payload = json.load(response)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise ControlSetError(f"metadata request failed for {url}: {exc}") from exc
    if not isinstance(payload, dict):
        raise ControlSetError(f"metadata for {url} is not a JSON object")
    return payload


def _download(url: str, destination: Path) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            payload = response.read(MAX_DOWNLOAD_BYTES + 1)
    except (urllib.error.URLError, TimeoutError) as exc:
        raise ControlSetError(f"download failed for {url}: {exc}") from exc
    if len(payload) > MAX_DOWNLOAD_BYTES:
        raise ControlSetError(f"artifact exceeds {MAX_DOWNLOAD_BYTES} bytes: {url}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(payload)
    return payload


def npm_candidate(package: str) -> Candidate:
    metadata = _request_json(f"https://registry.npmjs.org/{urllib.parse.quote(package, safe='@')}")
    latest = (metadata.get("dist-tags") or {}).get("latest")
    versions = metadata.get("versions") or {}
    if not isinstance(latest, str) or latest not in versions:
        raise ControlSetError(f"npm package {package} has no resolvable latest version")
    tarball = ((versions[latest].get("dist") or {}).get("tarball")) if versions[latest] else None
    if not isinstance(tarball, str):
        raise ControlSetError(f"npm package {package}@{latest} has no tarball URL")
    return Candidate(
        ecosystem=Ecosystem.NPM,
        package=package,
        version=latest,
        filename=Path(urllib.parse.urlparse(tarball).path).name,
        url=tarball,
    )


def pypi_candidate(package: str) -> Candidate:
    metadata = _request_json(f"https://pypi.org/pypi/{urllib.parse.quote(package)}/json")
    info = metadata.get("info") or {}
    version = info.get("version")
    urls = metadata.get("urls") or []
    if not isinstance(version, str) or not isinstance(urls, list):
        raise ControlSetError(f"pypi package {package} has no resolvable release")
    # sdist first: it carries setup.py / pyproject.toml, which is where install-time
    # behavior lives and therefore what the pipeline's PyPI path actually analyzes.
    chosen = next((item for item in urls if item.get("packagetype") == "sdist"), None)
    chosen = chosen or next(
        (item for item in urls if item.get("packagetype") == "bdist_wheel"), None
    )
    if chosen is None:
        raise ControlSetError(f"pypi package {package}=={version} has no downloadable file")
    return Candidate(
        ecosystem=Ecosystem.PYPI,
        package=package,
        version=version,
        filename=str(chosen["filename"]),
        url=str(chosen["url"]),
    )


def _media_type(filename: str) -> str:
    lowered = filename.lower()
    if lowered.endswith(".zip"):
        return "application/zip"
    if lowered.endswith((".tgz", ".tar.gz")):
        return "application/gzip"
    if lowered.endswith(".whl"):
        return "application/zip"
    return "application/octet-stream"


def collect(candidate: Candidate, case_root: Path, store: LocalArtifactStore) -> dict[str, Any]:
    """Download, verify, and extract one control package; return its manifest record."""

    relative_archive = Path("archives") / candidate.ecosystem.value / candidate.package
    archive_path = case_root / relative_archive / candidate.version / candidate.filename
    payload = _download(candidate.url, archive_path)

    artifact_id = uuid5(NAMESPACE_URL, f"hyena:benign-control:artifact:{candidate.sample_key}")
    package_ref = PackageRef(
        ecosystem=candidate.ecosystem, name=candidate.package, version=candidate.version
    )
    reference = store.store_stream(
        analysis_id=artifact_id,
        package=package_ref,
        filename=candidate.filename,
        media_type=_media_type(candidate.filename),
        chunks=[payload],
        source_metadata={"origin": "public-registry-benign-control", "category": CATEGORY},
    )
    artifact = ArtifactManifest(
        artifact_id=artifact_id,
        source_event_id=str(
            uuid5(NAMESPACE_URL, f"hyena:benign-control:source-event:{candidate.sample_key}")
        ),
        package=package_ref,
        filename=candidate.filename,
        distribution_type=CATEGORY,
        download_url=candidate.url,
        size_bytes=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        artifact_reference=reference,
        status=ArtifactStatus.AVAILABLE,
        metadata={"preparation_mode": "adopted_verified_extraction"},
    )
    prepared = prepare_artifact(artifact, case_root / "extracted", store=store)
    if prepared.extracted_root is None:
        raise ControlSetError(f"preparer returned no extracted root for {candidate.sample_key}")
    extracted_root = Path(
        urllib.request.url2pathname(urllib.parse.urlparse(prepared.extracted_root).path)
    )
    return {
        "ecosystem": candidate.ecosystem.value,
        "category": CATEGORY,
        "package": candidate.package,
        "version": candidate.version,
        "sample_key": candidate.sample_key,
        "local_path": (relative_archive / candidate.version / candidate.filename).as_posix(),
        "extracted_root": str(extracted_root),
        # Same shape the malicious-sample manifests use: the inventory the
        # extraction boundary recorded, which adopt_extracted_artifact rechecks.
        "inventory": {entry.path: entry.size_bytes for entry in prepared.files},
        "download_url": candidate.url,
        "sha256": artifact.sha256,
    }


def _names(list_path: Path, limit: int) -> list[str]:
    names: list[str] = []
    for line in list_path.read_text(encoding="utf-8").splitlines():
        name = line.strip()
        if name and not name.startswith("#"):
            names.append(name)
        if len(names) >= limit:
            break
    return names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-root", required=True, type=Path, help="output directory in data/")
    parser.add_argument("--npm-list", type=Path, default=None, help="one npm package name per line")
    parser.add_argument("--pypi-list", type=Path, default=None, help="one PyPI project per line")
    parser.add_argument("--npm-count", type=int, default=100)
    parser.add_argument("--pypi-count", type=int, default=100)
    args = parser.parse_args(argv)

    if args.npm_list is None and args.pypi_list is None:
        parser.error("give at least one of --npm-list / --pypi-list")

    case_root: Path = args.case_root.resolve()
    case_root.mkdir(parents=True, exist_ok=True)
    store = LocalArtifactStore(case_root / "artifact-store")
    manifest_path = case_root / "extraction-manifest.json"
    errors_path = case_root / "collection-errors.json"

    records: list[dict[str, Any]] = []
    if manifest_path.exists():
        records = json.loads(manifest_path.read_text(encoding="utf-8"))
    done = {record["sample_key"] for record in records}
    errors: list[dict[str, str]] = []

    candidates: list[tuple[Path, int, Any]] = []
    if args.npm_list is not None:
        candidates.append((args.npm_list, args.npm_count, npm_candidate))
    if args.pypi_list is not None:
        candidates.append((args.pypi_list, args.pypi_count, pypi_candidate))

    for list_path, limit, resolver in candidates:
        for name in _names(list_path, limit):
            try:
                candidate = resolver(name)
                if candidate.sample_key in done:
                    print(f"skip (already collected): {candidate.sample_key}", flush=True)
                    continue
                record = collect(candidate, case_root, store)
            except (ControlSetError, PreparationError, OSError) as exc:
                errors.append({"package": name, "error": str(exc)})
                print(f"error: {name}: {exc}", flush=True)
                continue
            records.append(record)
            done.add(record["sample_key"])
            print(f"collected {record['sample_key']}", flush=True)
            manifest_path.write_text(
                json.dumps(records, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )

    errors_path.write_text(
        json.dumps(errors, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"collected={len(records)} errors={len(errors)} manifest={manifest_path}")
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(main())
