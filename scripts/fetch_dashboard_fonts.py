"""Materialize the pinned, checksum-verified Pretendard subsets for the dashboard."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

FONT_ROOT = Path(__file__).resolve().parents[1] / "apps/dashboard/assets/fonts"
PREFIX = (
    "https://raw.githubusercontent.com/orioncactus/pretendard/v1.3.9/"
    "packages/pretendard/dist/web/variable/woff2-dynamic-subset/"
)


def materialize(root: Path = FONT_ROOT, *, check: bool = False) -> int:
    manifest = json.loads((root / "font-manifest.json").read_text())
    entries = [
        (name, value)
        for name, value in manifest["files"].items()
        if name.startswith("woff2-dynamic-subset/")
    ]
    if not entries:
        raise ValueError("font manifest has no Unicode subsets")

    def fetch(entry: tuple[str, dict]) -> None:
        name, expected = entry
        target = root / name
        if target.parent != root / "woff2-dynamic-subset" or target.suffix != ".woff2":
            raise ValueError("invalid font destination")
        if expected["url"] != PREFIX + target.name:
            raise ValueError("unexpected font source")
        if not 0 < expected["bytes"] <= 2 * 1024 * 1024:
            raise ValueError("invalid font size")

        def valid(raw: bytes) -> bool:
            return len(raw) == expected["bytes"] and (
                hashlib.sha256(raw).hexdigest() == expected["sha256"]
            )

        if target.is_file() and valid(target.read_bytes()):
            return
        if check:
            raise ValueError(f"missing or changed font: {name}")
        with urllib.request.urlopen(expected["url"], timeout=30) as response:
            raw = response.read(expected["bytes"] + 1)
        if not valid(raw):
            raise ValueError(f"font checksum mismatch: {name}")
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as temporary:
            temporary.write(raw)
        pending = Path(temporary.name)
        try:
            pending.chmod(0o644)
            os.replace(pending, target)
        finally:
            pending.unlink(missing_ok=True)

    with ThreadPoolExecutor(max_workers=4) as workers:
        list(workers.map(fetch, entries))
    return len(entries)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="validate without downloading")
    args = parser.parse_args()
    print(f"Verified {materialize(check=args.check)} Pretendard Unicode subsets")


if __name__ == "__main__":
    main()
