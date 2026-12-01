"""Apply trusted-publishing evidence only to collection queue order."""

from __future__ import annotations

import csv
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from packaging.utils import canonicalize_name

from hyena_collector.criticality import CriticalitySnapshot
from hyena_collector.policy import (
    DEFAULT_CRITICALITY_THRESHOLD,
    DEFAULT_DEMOTION,
    DEFAULT_UNKNOWN_SCORE,
    decide,
    demote,
)
from hyena_collector.trust import TrustReader, npm_trust, pypi_trust, read_trust_json

PYPI_INDEX_ACCEPT = "application/vnd.pypi.simple.v1+json"


@dataclass(frozen=True, slots=True)
class TrustedPublishingPriority:
    snapshot: CriticalitySnapshot
    threshold: float = DEFAULT_CRITICALITY_THRESHOLD
    demotion: int = DEFAULT_DEMOTION
    unknown_score: int = DEFAULT_UNKNOWN_SCORE
    read: TrustReader = field(default=read_trust_json, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not 0 <= self.threshold <= 1:
            raise ValueError("criticality threshold must be between 0 and 1")
        if not 0 <= self.demotion <= 100:
            raise ValueError("trusted-publishing demotion must be between 0 and 100")
        if not 0 <= self.unknown_score <= 100:
            raise ValueError("unknown priority score must be between 0 and 100")

    def _apply(
        self,
        score: int | None,
        reasons: tuple[str, ...],
        evidence: dict[str, Any],
    ) -> tuple[int | None, tuple[str, ...]]:
        criticality = None
        if evidence.get("verification_status") == "verified":
            try:
                criticality = self.snapshot.lookup(evidence["repository"])
            except (KeyError, ValueError):
                criticality = None
        decision = decide(
            evidence,
            criticality,
            threshold=self.threshold,
            demotion=self.demotion,
        )
        return demote(score, reasons, decision, unknown_score=self.unknown_score)

    def npm(
        self,
        release: dict[str, Any],
        package_name: str,
        version: str,
        score: int | None,
        reasons: tuple[str, ...],
    ) -> tuple[int | None, tuple[str, ...]]:
        evidence = npm_trust(release, self.read, package_name, version)
        return self._apply(score, reasons, evidence)

    def pypi(
        self,
        item: dict[str, Any],
        package_name: str,
        version: str,
        score: int | None,
        reasons: tuple[str, ...],
    ) -> tuple[int | None, tuple[str, ...]]:
        canonical_name = canonicalize_name(package_name)
        try:
            index = self.read(
                f"https://pypi.org/simple/{quote(canonical_name, safe='')}/",
                PYPI_INDEX_ACCEPT,
            )
            files = index.get("files")
            index_file = (
                next(
                    (
                        {
                            **entry,
                            "sha256": (entry.get("hashes") or {}).get("sha256"),
                        }
                        for entry in files
                        if isinstance(entry, dict) and entry.get("filename") == item.get("filename")
                    ),
                    None,
                )
                if isinstance(files, list)
                else None
            )
        except Exception:
            index_file = None
        evidence = pypi_trust(
            self.read,
            canonical_name,
            version,
            item,
            index_file,
        )
        return self._apply(score, reasons, evidence)


def trusted_priority_from_env() -> TrustedPublishingPriority | None:
    """The demotion, or None when it is off or its configuration cannot be used.

    It only orders the queue, so a missing snapshot or a bad number logs a warning and
    leaves the metadata score alone; it never stops the worker that builds it.
    """

    path_value = os.getenv("HYENA_CRITICALITY_SNAPSHOT")
    if not path_value:
        return None
    try:
        return _from_env(Path(path_value))
    except (OSError, ValueError, UnicodeError, csv.Error) as error:
        logging.getLogger(__name__).warning(
            "trusted-publishing demotion disabled: %s: %s", type(error).__name__, error
        )
        return None


def _from_env(path: Path) -> TrustedPublishingPriority:
    version = os.getenv("HYENA_CRITICALITY_DATASET_VERSION", path.stem.removesuffix(".csv"))
    return TrustedPublishingPriority(
        snapshot=CriticalitySnapshot.load(path, version),
        threshold=float(
            os.getenv("HYENA_CRITICALITY_THRESHOLD", str(DEFAULT_CRITICALITY_THRESHOLD))
        ),
        demotion=int(os.getenv("HYENA_TRUSTED_PUBLISHING_DEMOTION", str(DEFAULT_DEMOTION))),
        unknown_score=int(os.getenv("HYENA_PRIORITY_UNKNOWN_SCORE", str(DEFAULT_UNKNOWN_SCORE))),
    )
