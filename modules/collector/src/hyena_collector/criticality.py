"""Load a fixed OpenSSF Criticality Score snapshot for exact repository lookups."""

from __future__ import annotations

import csv
import gzip
import hashlib
import math
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit


def normalize_repository(value: str) -> str:
    """Return an exact GitHub ``host/owner/repository`` key.

    Subdirectory URLs, credentials, query strings and lookalike hosts are rejected.
    """

    if not isinstance(value, str):
        raise ValueError("repository must be a string")
    value = value.strip()
    if value.startswith("git+"):
        value = value[4:]
    if value.startswith("github.com/"):
        value = "https://" + value
    if "://" not in value:
        value = "https://github.com/" + value
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or parsed.netloc.casefold() != "github.com"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("expected an exact HTTPS GitHub repository")
    slug = parsed.path.strip("/")
    if slug.endswith(".git"):
        slug = slug[:-4]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+", slug):
        raise ValueError("invalid repository slug")
    if slug.split("/")[1] in {".", ".."}:
        raise ValueError("invalid repository slug")
    return "github.com/" + slug.casefold()


@dataclass(frozen=True, slots=True)
class CriticalityRecord:
    score: float
    dataset_version: str
    dataset_sha256: str
    score_as_of: str


@dataclass(frozen=True, slots=True)
class CriticalitySnapshot:
    """An immutable, process-local view of one CSV snapshot."""

    records: dict[str, CriticalityRecord]
    dataset_version: str
    dataset_sha256: str

    @classmethod
    def load(cls, path: Path, dataset_version: str) -> CriticalitySnapshot:
        if not dataset_version.strip():
            raise ValueError("criticality dataset version is required")
        with path.open("rb") as raw:
            digest = hashlib.file_digest(raw, "sha256").hexdigest()
        opener = gzip.open if path.suffix == ".gz" else open
        records: dict[str, CriticalityRecord] = {}
        rows = 0
        with opener(path, "rt", encoding="utf-8-sig", newline="") as source:
            reader = csv.DictReader(source)
            required = {"repo.url", "default_score", "collection_date"}
            if not required.issubset(reader.fieldnames or []):
                raise ValueError(
                    "expected OpenSSF score CSV: repo.url, default_score, collection_date"
                )
            for row in reader:
                rows += 1
                try:
                    repository = normalize_repository(row["repo.url"])
                except ValueError:
                    continue
                raw_score = row["default_score"]
                score_as_of = row["collection_date"]
                if not raw_score or not score_as_of:
                    continue
                score = float(raw_score)
                if not math.isfinite(score) or not 0 <= score <= 1:
                    raise ValueError(f"invalid criticality score on CSV row {rows + 1}")
                datetime.fromisoformat(score_as_of.replace("Z", "+00:00"))
                record = CriticalityRecord(
                    score=score,
                    dataset_version=dataset_version,
                    dataset_sha256=digest,
                    score_as_of=score_as_of,
                )
                current = records.get(repository)
                # Duplicate rows are resolved conservatively. A later row cannot
                # accidentally promote a repository above the policy threshold.
                if current is None or score < current.score:
                    records[repository] = record
        if not rows or not records:
            raise ValueError("criticality snapshot contains no usable scores")
        return cls(records=records, dataset_version=dataset_version, dataset_sha256=digest)

    def lookup(self, repository: str) -> CriticalityRecord | None:
        return self.records.get(normalize_repository(repository))
