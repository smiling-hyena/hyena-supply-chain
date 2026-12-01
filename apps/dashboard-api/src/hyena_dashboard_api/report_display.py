"""Versioned, bounded files for the report screens; originals remain authoritative."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import tempfile
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any

from hyena_contracts import AnalysisReport

from .report_projection import _overview_keep

SCHEMA = 3
PARTS = frozenset({"overview", "metadata", "sast", "dast", "decision", "context"})
MAX_FILE_BYTES = 24 * 1024 * 1024
MAX_CACHE_BYTES = 512 * 1024 * 1024
MAX_REPORTS = 128


class DisplayPending(Exception):
    """A background builder is preparing this file version."""


def _json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def _overview(value: Any, path: tuple[str, ...] = ()) -> Any:
    if isinstance(value, dict):
        return {
            key: _overview(item, (*path, key))
            for key, item in value.items()
            if _overview_keep((*path, key))
        }
    return value


def _compact_signal(signal: dict[str, Any], kind: str) -> dict[str, Any]:
    if kind != "sast":
        return signal
    result = dict(signal)
    payload = signal.get("payload", {})
    result["payload"] = {
        key: value
        for key, value in payload.items()
        if key not in {"code_contexts", "code_context_unavailable", "guard_context"}
    }
    result["evidence"] = [{**evidence, "excerpt": None} for evidence in signal.get("evidence", [])]
    if signal.get("signal_type") != "sast-summary":
        result["display_details"] = True
    return result


def _selected_signal(signal: dict[str, Any], shared: dict[str, Any]) -> dict[str, Any]:
    """Resolve SAST shared excerpts only for the selected display item.

    Newer analyzers store code once on the summary and refer to it from each
    signal. Keep that wire format in the original report while serving the same
    selected-code shape to both old and new dashboard clients.
    """
    payload = signal.get("payload", {})
    if "code_contexts" in payload or not isinstance(payload.get("context_highlights"), list):
        return signal
    contexts = []
    for highlight in payload["context_highlights"]:
        if not isinstance(highlight, dict):
            continue
        identifier = highlight.get("id")
        context = shared.get(identifier) if isinstance(identifier, str) else None
        if not isinstance(context, dict):
            continue
        contexts.append(
            {
                **context,
                **{
                    key: highlight.get(key)
                    for key in ("match_start", "match_end", "highlight_start", "highlight_end")
                },
            }
        )
    return {**signal, "payload": {**payload, "code_contexts": contexts}}


class ReportDisplay:
    def __init__(self, path: Path | None, loader: Callable[[Path], AnalysisReport]) -> None:
        self.temporary = (
            tempfile.TemporaryDirectory(prefix="hyena-display-") if path is None else None
        )
        self.root = path if path is not None else Path(self.temporary.name)  # type: ignore[union-attr]
        self.loader = loader
        self.lock = threading.Lock()
        self.executor: ThreadPoolExecutor | None = None
        self.pending: dict[str, Future[None]] = {}
        self.failures: dict[str, tuple[float, str]] = {}

    def close(self) -> None:
        if self.executor is not None:
            self.executor.shutdown(wait=False, cancel_futures=True)

    @staticmethod
    def _key(path: Path, expected: tuple[int, int]) -> str:
        stamp = path.stat()
        if path.is_symlink() or (stamp.st_size, stamp.st_mtime_ns) != expected:
            raise OSError("report changed since validation")
        return hashlib.sha256(f"{SCHEMA}:{path.resolve()}:{expected}".encode()).hexdigest()

    def _ready(self, key: str) -> bool:
        marker = self.root / key / "ready.json"
        return marker.is_file() and not marker.is_symlink()

    def request(self, path: Path, expected: tuple[int, int], basis: Any = None) -> None:
        key = self._key(path, expected)
        if self._ready(key):
            return
        with self.lock:
            failure = self.failures.get(key)
            if failure and time.monotonic() - failure[0] < 60:
                if failure[1] == "large":
                    raise ValueError("report display exceeds its budget")
                raise OSError("report display could not be prepared")
            if key in self.pending or len(self.pending) >= 12:
                return
            if self.executor is None:
                self.executor = ThreadPoolExecutor(
                    max_workers=1, thread_name_prefix="report-display"
                )
            future = self.executor.submit(self.prepare, path, expected, basis)
            self.pending[key] = future

        def finished(task: Future[None]) -> None:
            with self.lock:
                self.pending.pop(key, None)
                error = task.exception() if not task.cancelled() else None
                if error is not None:
                    self.failures[key] = (
                        time.monotonic(),
                        "large"
                        if isinstance(error, ValueError)
                        or getattr(error, "status_code", None) == 413
                        else "failed",
                    )
                    while len(self.failures) > MAX_REPORTS:
                        self.failures.pop(next(iter(self.failures)))
                    logging.getLogger(__name__).warning(
                        "report display preparation failed: %s", type(error).__name__
                    )

        future.add_done_callback(finished)

    def read(
        self,
        path: Path,
        expected: tuple[int, int],
        part: str,
        basis: Any = None,
        *,
        signal_id: str | None = None,
    ) -> bytes:
        key = self._key(path, expected)
        if not self._ready(key):
            self.request(path, expected, basis)
            raise DisplayPending
        name = "signal-" + hashlib.sha256(signal_id.encode()).hexdigest() if signal_id else part
        if signal_id is None and part not in PARTS:
            raise KeyError(part)
        target = self.root / key / (name + ".json")
        if not target.is_file() or target.is_symlink():
            if (self.root / key / (name + ".large")).is_file():
                raise ValueError("display part exceeds its budget")
            raise KeyError("display item not found")
        if target.stat().st_size > MAX_FILE_BYTES:
            raise ValueError("display part exceeds its budget")
        body = target.read_bytes()
        self._key(path, expected)
        return body

    def prepare(self, path: Path, expected: tuple[int, int], basis: Any = None) -> None:
        key = self._key(path, expected)
        if self._ready(key):
            return
        started = time.monotonic()
        report = self.loader(path).model_dump(mode="json")
        self._key(path, expected)
        common = {
            name: value
            for name, value in report.items()
            if name not in {"sast_signals", "dast_signals", "adjudication_records"}
        }
        common["evidence_basis"] = basis
        compact = {}
        for kind in ("sast", "dast"):
            bundle = report[kind + "_signals"]
            signals = bundle.get("signals", [])
            compact[kind] = {
                **bundle,
                "signals": [_compact_signal(signal, kind) for signal in signals],
            }
            common[kind + "_signals"] = {
                name: value for name, value in bundle.items() if name != "signals"
            }
            common[kind + "_signals"]["finding_count"] = sum(
                signal["signal_type"] not in {"sast-summary", "dast-summary"} for signal in signals
            )
        common["display_version"] = key
        shared = {
            context["id"]: context
            for signal in report["sast_signals"].get("signals", [])
            if signal["signal_type"] == "sast-summary"
            for context in signal.get("payload", {}).get("code_contexts", [])
            if isinstance(context, dict) and isinstance(context.get("id"), str)
        }
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.TemporaryDirectory(prefix=".building-", dir=self.root) as temporary:
            stage = Path(temporary)
            total = 0

            def write(name: str, value: Any) -> None:
                nonlocal total
                raw = _json(value)
                # An oversized part is skipped alone so the rest of the report stays readable.
                if len(raw) > MAX_FILE_BYTES:
                    (stage / (name + ".large")).touch()
                    return
                total += len(raw)
                (stage / (name + ".json")).write_bytes(raw)

            write(
                "overview", {**_overview(report), "evidence_basis": basis, "display_version": key}
            )
            write(
                "metadata",
                {**common, "adjudication_records": report.get("adjudication_records", [])},
            )
            write("sast", {**common, "sast_signals": compact["sast"]})
            # The DAST view says which rule, if any, decided on what the sandbox saw.
            write(
                "dast",
                {
                    **common,
                    "dast_signals": compact["dast"],
                    "adjudication_records": report.get("adjudication_records", []),
                },
            )
            write(
                "decision",
                {
                    **common,
                    "sast_signals": compact["sast"],
                    "dast_signals": compact["dast"],
                    "adjudication_records": report.get("adjudication_records", []),
                },
            )
            # Supplemental context only needs the original summary signal and identity.
            context = {
                **common,
                "dast_signals": {
                    **report["dast_signals"],
                    "signals": [
                        signal
                        for signal in report["dast_signals"].get("signals", [])
                        if signal["signal_type"] == "dast-summary"
                    ],
                },
            }
            write("context", context)
            for kind in ("sast", "dast"):
                for signal in report[kind + "_signals"].get("signals", []):
                    write(
                        "signal-" + hashlib.sha256(signal["signal_id"].encode()).hexdigest(),
                        {
                            **(_selected_signal(signal, shared) if kind == "sast" else signal),
                            "display_version": key,
                            "display_source": kind,
                        },
                    )
            write("ready", {"schema": SCHEMA, "bytes": total, "created_at": time.time()})
            self._key(path, expected)
            destination = self.root / key
            if not destination.exists():
                os.replace(stage, destination)
        self._trim(key)
        logging.getLogger(__name__).info(
            "display_build_ms=%.1f display_bytes=%d", (time.monotonic() - started) * 1000, total
        )

    def _trim(self, keep: str) -> None:
        entries = []
        for directory in self.root.iterdir():
            if len(directory.name) != 64 or directory.is_symlink() or not directory.is_dir():
                continue
            try:
                marker = directory / "ready.json"
                value = json.loads(marker.read_bytes())
                entries.append((float(value["created_at"]), int(value["bytes"]), directory))
            except (OSError, ValueError, KeyError, TypeError):
                continue
        count, size = len(entries), sum(entry[1] for entry in entries)
        for _, amount, directory in sorted(entries):
            if count <= MAX_REPORTS and size <= MAX_CACHE_BYTES:
                break
            if directory.name != keep:
                shutil.rmtree(directory)
                count -= 1
                size -= amount
