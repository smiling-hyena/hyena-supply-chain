"""Bounded display projections, keyed by the validated report file version."""

from __future__ import annotations

import json
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

from .report_projection import load_overview_report


class ReportViews:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.build_lock = threading.Lock()
        self.entries: OrderedDict[tuple[str, int, int], tuple[dict[str, Any], int]] = OrderedDict()
        self.bytes = 0

    def overview(self, path: Path, expected: tuple[int, int]) -> dict[str, Any]:
        before = path.stat()
        if (before.st_size, before.st_mtime_ns) != expected:
            raise OSError("report changed since validation")
        key = (str(path), before.st_size, before.st_mtime_ns)
        with self.lock:
            known = self.entries.get(key)
            if known is not None:
                self.entries.move_to_end(key)
                return known[0]
        with self.build_lock:
            with self.lock:
                known = self.entries.get(key)
                if known is not None:
                    return known[0]
            result = load_overview_report(path)
            after = path.stat()
            if (after.st_size, after.st_mtime_ns) != key[1:]:
                raise OSError("report changed while reading its overview")
            size = len(json.dumps(result, ensure_ascii=False).encode()) * 4
            with self.lock:
                for old in [entry for entry in self.entries if entry[0] == key[0]]:
                    self.bytes -= self.entries.pop(old)[1]
                if size <= 8 * 1024 * 1024:
                    self.entries[key] = result, size
                    self.bytes += size
                    while len(self.entries) > 64 or self.bytes > 8 * 1024 * 1024:
                        _, removed = self.entries.popitem(last=False)
                        self.bytes -= removed[1]
            return result
