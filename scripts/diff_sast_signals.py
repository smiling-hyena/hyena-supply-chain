"""Read-only: for named stored packages, show which SAST signals (type, tier, entry, file) the
old bundle had that the re-scan with the current analyzer no longer produces, and vice versa."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from hyena_contracts import ArtifactManifest  # noqa: E402
from hyena_pipeline import LocalArtifactStore  # noqa: E402
from hyena_preparer import adopt_extracted_artifact  # noqa: E402
from hyena_sast import analyze as run_sast  # noqa: E402


def keyset(signals):
    out = set()
    for s in signals:
        p = s.get("payload") or {}
        loc = (s.get("evidence") or [{}])[0].get("location")
        out.add((s["signal_type"], p.get("tier"), p.get("entry_point"), loc))
    return out


data = Path(sys.argv[1])
results, source = sys.argv[2], sys.argv[3]
records = {
    r["sample_key"]: r
    for r in json.loads((data / source / "extraction-manifest.json").read_text(encoding="utf-8"))
}
store = LocalArtifactStore(data / results / "artifact-store")
for needle in sys.argv[4:]:
    for path in sorted((data / results / "results").glob(f"*{needle}*.json")):
        report = json.loads(path.read_text(encoding="utf-8"))
        rec = records[path.stem]
        prepared = adopt_extracted_artifact(
            ArtifactManifest.model_validate(report["artifact"]),
            Path(rec["extracted_root"]),
            store=store,
            data_root=data,
            expected_files=rec["inventory"],
        )
        new = json.loads(run_sast(prepared).model_dump_json())["signals"]
        old = report["sast_signals"]["signals"]
        a, b = keyset(old), keyset(new)
        print(f"=== {path.stem}")
        for k in sorted(a - b, key=str):
            print("  - gone ", k)
        for k in sorted(b - a, key=str):
            print("  + new  ", k)
