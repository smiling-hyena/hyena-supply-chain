"""Bounded, viewer-only DAST details embedded in a summary signal payload."""

from __future__ import annotations

import json
import math
from typing import Any, Literal, cast
from uuid import UUID

from hyena_contracts.models import ContractModel, Ecosystem

DAST_DETAILS_KEY = "dast_details_snapshot"
DAST_DETAIL_SECTIONS = (
    "process",
    "filesystem",
    "network",
    "env",
    "code",
    "coverage",
    "timing",
    "evasion",
    "reputation",
    "correlations",
)

_MAX_ITEM_CHARS = 4000
_MAX_COLLECTION_ITEMS = 2000
_MAX_DEPTH = 8
_MAX_JSON_BYTES = 1024 * 1024
_MAX_PATHS = 48
_MAX_PATH_CHARS = 160
_MAX_KEY_CHARS = 256
_SECTION_KEYS = frozenset(DAST_DETAIL_SECTIONS)
_SectionName = Literal[
    "process",
    "filesystem",
    "network",
    "env",
    "code",
    "coverage",
    "timing",
    "evasion",
    "reputation",
    "correlations",
]


class DastDetailsSection(ContractModel):
    status: Literal["available", "partial", "unavailable"]
    data: dict[str, Any] | None = None
    totals: dict[str, int]
    truncated_paths: list[str]
    reason: str | None = None


class DastDetailsSnapshot(ContractModel):
    artifact_id: UUID
    ecosystem: Ecosystem
    source_run_id: str | None
    bundle_run_id: UUID
    sections: dict[
        Literal[
            "process",
            "filesystem",
            "network",
            "env",
            "code",
            "coverage",
            "timing",
            "evasion",
            "reputation",
            "correlations",
        ],
        DastDetailsSection,
    ]


class _Truncation:
    def __init__(self) -> None:
        self.paths: list[str] = []
        self.seen: set[str] = set()
        self.omitted = 0

    def add(self, path: str) -> None:
        path = path or "/"
        if len(path) > _MAX_PATH_CHARS:
            path = path[:_MAX_PATH_CHARS]
        if path in self.seen:
            return
        self.seen.add(path)
        if len(self.paths) < _MAX_PATHS:
            self.paths.append(path)
        else:
            self.omitted += 1

    def values(self) -> list[str]:
        return [*self.paths, *([f"/... ({self.omitted} additional paths)"] if self.omitted else [])]


def _escape_pointer(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")


def _bounded_value(
    value: Any,
    path: str,
    truncation: _Truncation,
    *,
    string_limit: int,
    collection_limit: int,
    key_limit: int,
    depth: int = 0,
) -> Any:
    if isinstance(value, str):
        if len(value) > string_limit:
            truncation.add(path)
            return value[:string_limit]
        return value
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        truncation.add(path)
        return None
    if isinstance(value, dict):
        if depth >= _MAX_DEPTH:
            truncation.add(path)
            return None
        result: dict[str, Any] = {}
        for index, (key, child) in enumerate(value.items()):
            if index >= collection_limit:
                truncation.add(path)
                break
            original_key = str(key)
            bounded_key = original_key[:key_limit]
            if bounded_key != original_key:
                truncation.add(f"{path}/{_escape_pointer(original_key)}")
            if bounded_key in result:
                suffix = f"#{index}"
                bounded_key = bounded_key[: max(1, key_limit - len(suffix))] + suffix
            result[bounded_key] = _bounded_value(
                child,
                f"{path}/{_escape_pointer(original_key)}",
                truncation,
                string_limit=string_limit,
                collection_limit=collection_limit,
                key_limit=key_limit,
                depth=depth + 1,
            )
        return result
    if isinstance(value, (list, tuple)):
        if depth >= _MAX_DEPTH:
            truncation.add(path)
            return None
        bounded_list: list[Any] = [
            _bounded_value(
                child,
                f"{path}/{index}",
                truncation,
                string_limit=string_limit,
                collection_limit=collection_limit,
                key_limit=key_limit,
                depth=depth + 1,
            )
            for index, child in enumerate(value[:collection_limit])
        ]
        if len(value) > collection_limit:
            truncation.add(path)
        return bounded_list
    # Inputs are JSON-shaped, but a non-JSON value should remain displayable and bounded.
    return _bounded_value(
        str(value),
        path,
        truncation,
        string_limit=string_limit,
        collection_limit=collection_limit,
        key_limit=key_limit,
        depth=depth,
    )


def _totals(data: dict[str, Any], collection_limit: int, truncation: _Truncation) -> dict[str, int]:
    collections = [
        (str(key), value) for key, value in data.items() if isinstance(value, (dict, list, tuple))
    ]
    totals: dict[str, int] = {}
    key_limit = min(_MAX_PATH_CHARS // 2, _MAX_ITEM_CHARS)
    for index, (key, value) in enumerate(collections[:collection_limit]):
        bounded_key = key[:key_limit]
        if bounded_key != key:
            truncation.add(f"/totals/{_escape_pointer(key)}")
        if bounded_key in totals:
            suffix = f"#{index}"
            bounded_key = bounded_key[: max(0, key_limit - len(suffix))] + suffix
        totals[bounded_key] = len(value)
    if len(collections) > collection_limit:
        truncation.add("/totals")
    return totals


def _snapshot_data(
    artifact_id: UUID,
    ecosystem: Ecosystem,
    source_run_id: str | None,
    bundle_run_id: UUID,
    sections: dict[str, dict[str, Any] | None],
    unavailable: dict[str, str],
    *,
    string_limit: int,
    collection_limit: int,
    key_limit: int,
) -> DastDetailsSnapshot:
    output: dict[_SectionName, DastDetailsSection] = {}
    bounded_source_run_id = (
        source_run_id[: min(string_limit, _MAX_ITEM_CHARS)] if source_run_id is not None else None
    )
    source_run_id_truncated = source_run_id is not None and bounded_source_run_id != source_run_id
    for raw_name in DAST_DETAIL_SECTIONS:
        name = cast(_SectionName, raw_name)
        raw = sections.get(name)
        reason = unavailable.get(name)
        if raw is None:
            output[name] = DastDetailsSection(
                status="unavailable",
                data=None,
                totals={},
                truncated_paths=[],
                reason=(reason or "section not recorded")[:string_limit],
            )
            continue
        if not isinstance(raw, dict):
            output[name] = DastDetailsSection(
                status="unavailable",
                data=None,
                totals={},
                truncated_paths=[],
                reason=(reason or "section data is not an object")[:string_limit],
            )
            continue
        truncation = _Truncation()
        if source_run_id_truncated:
            truncation.add("/source_run_id")
        totals = _totals(raw, collection_limit, truncation)
        bounded = _bounded_value(
            raw,
            f"/{name}",
            truncation,
            string_limit=string_limit,
            collection_limit=collection_limit,
            key_limit=key_limit,
        )
        assert isinstance(bounded, dict)
        truncated_paths = truncation.values()
        status: Literal["available", "partial", "unavailable"] = (
            "partial" if truncated_paths or reason else "available"
        )
        output[name] = DastDetailsSection(
            status=status,
            data=bounded,
            totals=totals,
            truncated_paths=truncated_paths,
            reason=(reason or ("bounded to viewer limits" if truncated_paths else None)),
        )
    return DastDetailsSnapshot(
        artifact_id=artifact_id,
        ecosystem=ecosystem,
        source_run_id=bounded_source_run_id,
        bundle_run_id=bundle_run_id,
        sections=output,
    )


def bounded_dast_snapshot(
    artifact_id: UUID,
    ecosystem: Ecosystem,
    source_run_id: str | None,
    bundle_run_id: UUID,
    sections: dict[str, dict[str, Any] | None],
    unavailable: dict[str, str] | None = None,
) -> DastDetailsSnapshot:
    """Make a deterministic viewer snapshot without mutating or reinterpreting source data."""
    reasons = {
        key: str(value)[:_MAX_ITEM_CHARS]
        for key, value in (unavailable or {}).items()
        if key in _SECTION_KEYS and value is not None
    }
    # Preserve useful values first, then narrow keys/collections before ever
    # reducing strings to zero. Keys are metadata identifiers and have their
    # own budget so values can be omitted without destroying lookup names.
    # Lists shrink before keys do: the viewer looks sections up by name
    # (`dns_queries`, `outside_package_dir`), and a key cut to eight characters
    # hides its whole list, where a shorter list keeps the name and its total.
    plans = [
        (limit, _MAX_COLLECTION_ITEMS, _MAX_KEY_CHARS)
        for limit in (4000, 2000, 1000, 500, 250, 100)
    ]
    plans.extend((100, count, _MAX_KEY_CHARS) for count in (1000, 500, 250, 100, 50, 10, 1))
    plans.extend((100, 1, limit) for limit in (128, 64, 32, 16, 8))
    plans.extend((limit, 1, 8) for limit in (32, 8, 0))
    snapshot: DastDetailsSnapshot | None = None
    for string_limit, collection_limit, key_limit in plans:
        snapshot = _snapshot_data(
            artifact_id,
            ecosystem,
            source_run_id,
            bundle_run_id,
            sections,
            reasons,
            string_limit=string_limit,
            collection_limit=collection_limit,
            key_limit=key_limit,
        )
        encoded = json.dumps(
            snapshot.model_dump(mode="json"), ensure_ascii=False, separators=(",", ":")
        )
        if len(encoded.encode("utf-8")) <= _MAX_JSON_BYTES:
            return snapshot
    # The fixed section/metadata envelope itself is well below the total limit;
    # if the source contained pathological keys/totals, the tightest plan above
    # has already retained a bounded indication of each section.
    assert snapshot is not None
    return snapshot
