"""Bounded, independently cached projection for the collector score tab."""

from __future__ import annotations

import gzip
import json
from collections import OrderedDict
from pathlib import Path
from threading import Event, Lock
from typing import Any

import ijson


def _keep(path: tuple[str, ...]) -> bool:
    if not path:
        return True
    if path[0] != "artifact":
        return False
    if len(path) == 1:
        return True
    if path[1] == "metadata":
        return len(path) == 2 or path[2] == "collector_priority_details"
    return path[1] in {"package", "metadata_risk_score", "priority_reasons"}


def project(path: Path) -> bytes:
    """Stop at artifact end; never parse later SAST/DAST evidence into objects."""
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as stream:
        events = iter(ijson.basic_parse(stream, use_float=True))
        budget = [8192, 256 * 1024]

        def read(event: str, value: Any, field: tuple[str, ...], depth: int = 0) -> Any:
            if depth > 32:
                raise ValueError("priority nesting limit")
            budget[0] -= 1
            budget[1] -= len(value) if isinstance(value, str) else 0
            if min(budget) < 0:
                raise ValueError("priority size limit")
            if event == "start_map":
                result = {}
                for kind, item in events:
                    if kind == "end_map":
                        break
                    if kind != "map_key":
                        raise ValueError("invalid priority object")
                    child = (*field, item)
                    next_kind, next_item = next(events)
                    if _keep(child):
                        result[item] = read(next_kind, next_item, child, depth + 1)
                    else:
                        skip(next_kind)
                    if field == () and item == "artifact":
                        break
                return result
            if event == "start_array":
                result = []
                for kind, item in events:
                    if kind == "end_array":
                        break
                    result.append(read(kind, item, field, depth + 1))
                return result
            return value

        def skip(event: str) -> None:
            depth = int(event in {"start_map", "start_array"})
            while depth:
                kind, _ = next(events)
                depth += int(kind in {"start_map", "start_array"})
                depth -= int(kind in {"end_map", "end_array"})

        kind, item = next(events)
        if kind != "start_map":
            raise ValueError("invalid report")
        result = read(kind, item, ())
        if not isinstance(result.get("artifact"), dict):
            raise ValueError("missing artifact")
        encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode()
        if len(encoded) > 512 * 1024:
            raise ValueError("priority response limit")
        return encoded


class _Pending:
    """A slot that concurrent readers of the same key wait on."""

    __slots__ = ("error", "payload", "ready")

    def __init__(self) -> None:
        self.ready = Event()
        self.payload: bytes | None = None
        self.error: Exception | None = None


class PriorityView:
    """At most 4 MiB; concurrent repeated requests share the cached result.

    File I/O (``project()``) runs outside the lock so that a slow parse does
    not block cache hits for unrelated reports. Concurrent requests for the
    *same* key share a single parse through a :class:`_Pending` slot.
    """

    def __init__(self) -> None:
        self.cache: OrderedDict[tuple[str, int, int], bytes] = OrderedDict()
        self.lock = Lock()
        self.size = 0
        self._pending: dict[tuple[str, int, int], _Pending] = {}

    def read(self, path: Path, expected: tuple[int, int]) -> bytes:
        def check() -> None:
            stamp = path.stat()
            if path.is_symlink() or (stamp.st_size, stamp.st_mtime_ns) != expected:
                raise OSError("report changed since validation")

        check()
        key = (str(path.resolve()), *expected)

        with self.lock:
            # Fast path: already cached.
            if key in self.cache:
                self.cache.move_to_end(key)
                return self.cache[key]
            # Another thread is already parsing this key — wait for it.
            pending = self._pending.get(key)
            if pending is not None:
                do_parse = False
            else:
                pending = _Pending()
                self._pending[key] = pending
                do_parse = True

        if not do_parse:
            pending.ready.wait()
            if pending.error is not None:
                raise pending.error
            assert pending.payload is not None
            return pending.payload

        # Parse outside the lock — other keys remain servable.
        try:
            try:
                payload = project(path)
            except (StopIteration, ijson.JSONError) as exc:
                raise ValueError("invalid priority data") from exc
            check()
        except Exception as exc:
            pending.error = exc
            pending.ready.set()
            with self.lock:
                self._pending.pop(key, None)
            raise

        # Store in cache under the lock.
        with self.lock:
            self.cache[key] = payload
            self.size += len(payload)
            while self.size > 4 * 1024 * 1024 or len(self.cache) > 128:
                _, old = self.cache.popitem(last=False)
                self.size -= len(old)
            self._pending.pop(key, None)

        pending.payload = payload
        pending.ready.set()
        return payload
