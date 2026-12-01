"""Record analyzer implementation once per bundle, independently of package evidence."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from hyena_contracts import SignalBundle

RuleOrigin = tuple[tuple[str, int], ...]
_SOURCE_PREFIX = Path(__file__).resolve().parent.as_posix() + "/"


def capture_rule_origin() -> RuleOrigin:
    """Record analyzer call sites only; no locals, arguments or package paths."""
    sites = []
    frame = sys._getframe(1)
    try:
        for _ in range(32):
            if frame is None or len(sites) >= 8:
                break
            filename = frame.f_code.co_filename.replace("\\", "/")
            if filename.startswith(_SOURCE_PREFIX):
                sites.append((filename.removeprefix(_SOURCE_PREFIX), frame.f_lineno))
            frame = frame.f_back
    finally:
        del frame
    return tuple(sites)


def origin_payload(origin: RuleOrigin) -> list[dict[str, Any]]:
    return [{"file": filename, "line": line} for filename, line in origin]


def capture_rule_source(root: Path | None = None) -> dict[str, Any] | None:
    root = root or Path(__file__).parent
    try:
        files = {path.name: path.read_text(encoding="utf-8") for path in sorted(root.glob("*.py"))}
        raw = json.dumps(files, ensure_ascii=False, sort_keys=True).encode("utf-8")
        if not files or len(raw) > 4_000_000:
            return None
        return {
            "schema": "hyena.sast.rule-source.v1",
            "codec": "gzip+base64",
            "sha256": hashlib.sha256(raw).hexdigest(),
            "data": base64.b64encode(gzip.compress(raw, mtime=0)).decode("ascii"),
        }
    except (OSError, UnicodeError):
        return None


def attach_rule_source(
    bundle: SignalBundle, snapshot: dict[str, Any] | None, *, include_data: bool = False
) -> SignalBundle:
    """Attach a content-addressed reference to metadata, not detection evidence."""
    target = next(
        (signal for signal in bundle.signals if signal.signal_type == "sast-summary"),
        None,
    )
    if snapshot and target:
        target.payload["rule_source_snapshot"] = {
            key: value for key, value in snapshot.items() if key != "data" or include_data
        }
    return bundle


def export_rule_source(directory: Path, snapshot: dict[str, Any] | None = None) -> Path:
    """Write the source JSON once per digest; the gzip bytes are deterministic."""
    snapshot = capture_rule_source() if snapshot is None else snapshot
    if snapshot is None:
        raise ValueError("analyzer source is unavailable")
    compressed = base64.b64decode(snapshot["data"], validate=True)
    digest = hashlib.sha256(gzip.decompress(compressed)).hexdigest()
    if digest != snapshot["sha256"]:
        raise ValueError("rule source digest does not match its content")
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{digest}.json.gz"
    if target.exists():
        if target.read_bytes() != compressed:
            raise ValueError(f"existing rule source does not match: {target}")
        return target
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(compressed)
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return target
