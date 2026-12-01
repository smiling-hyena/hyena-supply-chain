"""The names discovery read and did not queue, kept on disk for a while.

When a package turns up on OSV as malicious, the first question is whether the
collector missed it or saw it and passed it over -- and if passed over, why. Without
this record nothing could answer that: rows past the per-pass limit vanished.

One gzip file per UTC day, one JSON line per name. A busy day for npm is tens of thousands of lines,
about a megabyte compressed. Files older than ``keep_days`` are removed on the next write.
"""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from hyena_collector import PassedOver

KEEP_DAYS = 30
_SUFFIX = ".jsonl.gz"


@dataclass(frozen=True, slots=True)
class PassedOverLog:
    directory: Path
    keep_days: int = KEEP_DAYS

    def write(self, entries: Iterable[PassedOver], *, now: datetime | None = None) -> int:
        moment = now or datetime.now(UTC)
        lines = [
            json.dumps(
                {
                    "at": moment.isoformat(timespec="seconds"),
                    "ecosystem": entry.ecosystem.value,
                    "name": entry.name,
                    "position": entry.source_position,
                    "reason": entry.reason,
                },
                separators=(",", ":"),
            )
            for entry in entries
        ]
        self.directory.mkdir(parents=True, exist_ok=True)
        if lines:
            path = self.directory / f"{moment:%Y-%m-%d}{_SUFFIX}"
            # Appending adds a gzip member; gzip and zcat read the members as one stream.
            with gzip.open(path, "at", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
        self._prune(moment)
        return len(lines)

    def _prune(self, moment: datetime) -> None:
        oldest = (moment - timedelta(days=self.keep_days)).strftime("%Y-%m-%d")
        for path in self.directory.glob(f"*{_SUFFIX}"):
            if path.name[: -len(_SUFFIX)] < oldest:
                path.unlink(missing_ok=True)
