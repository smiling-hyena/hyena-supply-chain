"""Scan popular PyPI releases as a benign-proxy corpus without installing package code."""

from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from hyena_contracts import (
    ArtifactManifest,
    ArtifactStatus,
    Ecosystem,
    PackageRef,
    SignalBundle,
)
from hyena_pipeline import LocalArtifactStore
from hyena_preparer import PreparationError, PreparationLimits, prepare_artifact
from hyena_sast import analyze

MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024
HTTP_CHUNK_BYTES = 64 * 1024
USER_AGENT = "hyena-sast-research/0.1 (+https://github.com/smiling-hyena)"


@dataclass(frozen=True)
class Distribution:
    project: str
    version: str
    filename: str
    packagetype: str
    url: str
    size: int
    sha256: str


def select_distribution(project: str, metadata: dict[str, Any]) -> Distribution | None:
    info = metadata.get("info")
    urls = metadata.get("urls")
    if not isinstance(info, dict) or not isinstance(urls, list):
        return None
    version = info.get("version")
    if not isinstance(version, str) or not version:
        return None
    candidates = [
        value
        for value in urls
        if isinstance(value, dict)
        and not value.get("yanked", False)
        and isinstance(value.get("size"), int)
        and 0 <= value["size"] <= MAX_DOWNLOAD_BYTES
        and isinstance(value.get("url"), str)
        and isinstance(value.get("filename"), str)
        and isinstance(value.get("digests"), dict)
        and isinstance(value["digests"].get("sha256"), str)
    ]
    sdists = [value for value in candidates if value.get("packagetype") == "sdist"]
    wheels = [value for value in candidates if value.get("packagetype") == "bdist_wheel"]
    wheels.sort(
        key=lambda value: (
            not str(value["filename"]).endswith(("py3-none-any.whl", "py2.py3-none-any.whl")),
            value["size"],
        )
    )
    selected = sdists[0] if sdists else wheels[0] if wheels else None
    if selected is None:
        return None
    return Distribution(
        project=project,
        version=version,
        filename=Path(selected["filename"]).name,
        packagetype=selected["packagetype"],
        url=selected["url"],
        size=selected["size"],
        sha256=selected["digests"]["sha256"],
    )


def _request_json(url: str) -> dict[str, Any]:
    request = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": USER_AGENT}
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        value = json.load(response)
    if not isinstance(value, dict):
        raise ValueError("API response is not an object")
    return value


def _download(distribution: Distribution, destination: Path) -> int:
    request = urllib.request.Request(distribution.url, headers={"User-Agent": USER_AGENT})
    digest = hashlib.sha256()
    written = 0
    with urllib.request.urlopen(request, timeout=60) as response, destination.open("xb") as output:
        while chunk := response.read(HTTP_CHUNK_BYTES):
            written += len(chunk)
            if written > MAX_DOWNLOAD_BYTES or written > distribution.size:
                raise ValueError("distribution exceeds declared or configured size")
            output.write(chunk)
            digest.update(chunk)
    if written != distribution.size:
        raise ValueError("download size does not match PyPI metadata")
    if digest.hexdigest().lower() != distribution.sha256.lower():
        raise ValueError("download SHA-256 does not match PyPI metadata")
    return written


def bundle_verdict(bundle: SignalBundle) -> str:
    tiers = {str(signal.payload.get("tier", "")) for signal in bundle.signals}
    if "high_confidence" in tiers:
        return "high_confidence_malicious"
    if "exfil" in tiers or "evasion" in tiers:
        return "escalate_to_dast"
    if any(
        signal.payload.get("tier") == "credential" and signal.payload.get("entry_point") == "build"
        for signal in bundle.signals
    ):
        return "escalate_to_dast"
    return "benign"


def analyze_project(project: str, rank: int, work_root: Path) -> dict[str, Any]:
    started = time.monotonic()
    record: dict[str, Any] = {"project": project, "rank": rank}
    try:
        metadata = _request_json(
            f"https://pypi.org/pypi/{urllib.parse.quote(project, safe='')}/json"
        )
        distribution = select_distribution(project, metadata)
        if distribution is None:
            raise ValueError("latest release has no supported distribution under the size limit")
        with tempfile.TemporaryDirectory(prefix="pypi-benign-", dir=work_root) as temporary:
            temporary_root = Path(temporary)
            archive = temporary_root / distribution.filename
            _download(distribution, archive)
            artifact_id = uuid4()
            package = PackageRef(
                ecosystem=Ecosystem.PYPI,
                name=project,
                version=distribution.version,
            )
            store = LocalArtifactStore(work_root / "data" / "benchmark-artifacts")
            reference = store.store_stream(
                analysis_id=artifact_id,
                package=package,
                filename=distribution.filename,
                media_type="application/zip",
                chunks=[archive.read_bytes()],
                expected_sha256=distribution.sha256,
                expected_size=distribution.size,
            )
            artifact = ArtifactManifest(
                artifact_id=artifact_id,
                source_event_id=f"benign-benchmark:{rank}:{project}",
                package=package,
                filename=distribution.filename,
                distribution_type=distribution.packagetype,
                download_url=distribution.url,
                size_bytes=distribution.size,
                sha256=distribution.sha256,
                artifact_reference=reference,
                status=ArtifactStatus.AVAILABLE,
            )
            prepared = prepare_artifact(
                artifact,
                temporary_root / "prepared",
                store=store,
                limits=PreparationLimits(),
            )
            bundle = analyze(prepared)
        record.update(
            {
                "version": distribution.version,
                "filename": distribution.filename,
                "packagetype": distribution.packagetype,
                "size_bytes": distribution.size,
                "verdict": bundle_verdict(bundle),
                "signals": sorted({signal.signal_type for signal in bundle.signals}),
                "findings": [
                    {
                        "signal_type": signal.signal_type,
                        "tier": signal.payload.get("tier"),
                        "entry_point": signal.payload.get("entry_point"),
                        "severity": signal.severity.value,
                        "evidence": [
                            {
                                "location": evidence.location,
                                "line": evidence.line_start,
                                "excerpt": evidence.excerpt,
                            }
                            for evidence in signal.evidence
                        ],
                    }
                    for signal in bundle.signals
                ],
                "error": None,
            }
        )
    except (
        OSError,
        RuntimeError,
        ValueError,
        PreparationError,
        urllib.error.HTTPError,
        urllib.error.URLError,
    ) as error:
        record.update(
            {
                "verdict": "analysis_error",
                "signals": [],
                "findings": [],
                "error": f"{type(error).__name__}: {error}",
            }
        )
    record["elapsed_ms"] = round((time.monotonic() - started) * 1000, 3)
    return record


def _projects(list_path: Path, offset: int, limit: int) -> list[tuple[int, str]]:
    value = json.loads(list_path.read_text(encoding="utf-8"))
    rows = value.get("rows", [])
    selected: list[tuple[int, str]] = []
    for rank, row in enumerate(rows, 1):
        project = row.get("project") if isinstance(row, dict) else None
        if isinstance(project, str) and project:
            selected.append((rank, project))
    return selected[offset : offset + limit]


def _completed(output: Path) -> set[str]:
    if not output.exists():
        return set()
    completed: set[str] = set()
    with output.open(encoding="utf-8") as handle:
        for line in handle:
            try:
                project = json.loads(line).get("project")
            except json.JSONDecodeError:
                continue
            if isinstance(project, str):
                completed.add(project)
    return completed


def summarize(output: Path) -> dict[str, Any]:
    records = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    verdicts = Counter(record["verdict"] for record in records)
    analyzed = len(records) - verdicts["analysis_error"]
    false_positives = verdicts["escalate_to_dast"] + verdicts["high_confidence_malicious"]
    return {
        "total": len(records),
        "analyzed": analyzed,
        "analysis_errors": verdicts["analysis_error"],
        "false_positives": false_positives,
        "false_positive_rate": false_positives / analyzed if analyzed else 0.0,
        "verdicts": dict(verdicts),
        "signals": dict(
            Counter(signal for record in records for signal in record["signals"]).most_common()
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package_list", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--limit", type=int, default=500)
    parser.add_argument("--progress", type=int, default=25)
    args = parser.parse_args()

    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    work_root = output.parent / "benign-work"
    work_root.mkdir(parents=True, exist_ok=True)
    completed = _completed(output)
    projects = [
        (rank, project)
        for rank, project in _projects(args.package_list, args.offset, args.limit)
        if project not in completed
    ]
    print(f"selected={len(projects)} completed={len(completed)}")
    with output.open("a", encoding="utf-8") as handle:
        for index, (rank, project) in enumerate(projects, 1):
            record = analyze_project(project, rank, work_root)
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            handle.flush()
            if index % args.progress == 0 or index == len(projects):
                print(f"progress={index}/{len(projects)} project={project}", flush=True)
    summary = summarize(output)
    output.with_suffix(".summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
