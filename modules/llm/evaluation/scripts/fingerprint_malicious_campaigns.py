"""Campaign fingerprinting for locally available, already-extracted malicious samples.

Adapts the normalized payload-fingerprint method used in prior
work on malicious-package corpora: DataDog
malicious samples are dominated by campaign variants that differ only in package name,
version, and per-distribution random tokens (C2 subdomains, generated identifiers) while
the actual payload is byte-identical or near-identical. Evaluating on a random sample of
such variants inflates apparent coverage -- 40 "different" malicious samples might really
be 3-4 campaigns.

This only reads already-extracted, already safety-validated local files as bytes (same
trust boundary SAST already operates in). It never opens an encrypted archive, executes,
imports, or contacts anything. No new samples are downloaded or extracted.

Unlike a very large corpus (which needs MinHash/LSH to avoid an O(n^2) blowup),
the local malicious pool is small, so this uses exact Jaccard clustering directly.
Revisit with MinHash/LSH if the local pool grows into the thousands.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterable
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(REPOSITORY_ROOT))

DATA_ROOT = REPOSITORY_ROOT / "data"
DATADOG_METADATA_ROOT = DATA_ROOT / "llm" / "datasets" / "datadog-metadata"
PILOT100_ROOT = DATA_ROOT / "integration-pilot" / "pilot-100"

JACCARD_THRESHOLD = 0.8
MAX_FILE_BYTES = 2_000_000
MIN_FINGERPRINT_FILE_BYTES = 32
IGNORE_BASENAMES = frozenset(
    {
        "package.json",
        "pkg-info",
        "setup.cfg",
        "sources.txt",
        "top_level.txt",
        "dependency_links.txt",
        "requires.txt",
        "license",
        "license.md",
        "license.txt",
        "notice",
        ".npmignore",
        ".gitignore",
        "metadata",
        "wheel",
        "record",
        "entry_points.txt",
    }
)
TEXT_SUFFIXES = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".json",
        ".py",
        ".txt",
        ".md",
        ".sh",
        ".yml",
        ".yaml",
        ".cfg",
        ".ini",
    }
)

_WS = re.compile(r"[ \t]+")
_BLANK = re.compile(r"\n{2,}")
_HEX = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_SEMVERISH = re.compile(r"\b\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.\-]+)?\b")
_RAND = re.compile(r"\b(?![0-9]+\b)(?![A-Za-z]+\b)[A-Za-z0-9]{16,}\b")


def _name_variants(name: str) -> list[str]:
    base = name.split("/")[-1].lstrip("@")
    out = {name, base}
    for sep in ("-", "_", "."):
        out.add(base.replace(sep, ""))
        for other in ("-", "_", "."):
            if sep != other:
                out.add(base.replace(sep, other))
    parts = re.split(r"[-_.]", base)
    if len(parts) > 1:
        out.add(parts[0] + "".join(p.capitalize() for p in parts[1:]))
    return sorted((v for v in out if len(v) >= 3), key=len, reverse=True)


def normalize_text(text: str, name: str, version: str) -> str:
    for variant in _name_variants(name):
        text = re.sub(re.escape(variant), "<PKG>", text, flags=re.IGNORECASE)
    text = _UUID.sub("<UUID>", text)
    text = _HEX.sub("<HEX>", text)
    if version and len(version) >= 3:
        text = re.sub(r"(?<![\w.])" + re.escape(version) + r"(?![\w.])", "<VER>", text)
    text = _SEMVERISH.sub("<VER>", text)
    text = _RAND.sub("<RAND>", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _WS.sub(" ", text)
    text = _BLANK.sub("\n\n", text)
    return text.strip()


def _sha(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def _is_texty(path: str, data: bytes) -> bool:
    if Path(path).suffix.lower() in TEXT_SUFFIXES:
        return True
    return b"\x00" not in data[:4096]


def _scripts_fingerprint(data: bytes, name: str, version: str) -> str | None:
    try:
        parsed = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    scripts = parsed.get("scripts")
    if not isinstance(scripts, dict) or not scripts:
        return None
    blob = json.dumps(scripts, sort_keys=True, ensure_ascii=False)
    return _sha(normalize_text(blob, name, version).encode("utf-8"))


def build_fingerprint(
    files: Iterable[tuple[str, bytes]], name: str, version: str
) -> frozenset[str]:
    """Build a normalized-content fingerprint set for one extracted package."""

    prints: set[str] = set()
    fallback: set[str] = set()
    for path, data in files:
        capped = data[:MAX_FILE_BYTES]
        if _is_texty(path, capped):
            norm_hash = _sha(
                normalize_text(capped.decode("utf-8", errors="replace"), name, version).encode(
                    "utf-8"
                )
            )
        else:
            norm_hash = _sha(capped)
        base = path.rsplit("/", 1)[-1].lower()
        fallback.add(norm_hash)
        if base == "package.json":
            scripts_hash = _scripts_fingerprint(capped, name, version)
            if scripts_hash:
                prints.add(scripts_hash)
            continue
        if base in IGNORE_BASENAMES:
            continue
        if len(capped) < MIN_FINGERPRINT_FILE_BYTES:
            continue
        prints.add(norm_hash)
    return frozenset(prints or fallback)


def _walk_files(root: Path) -> Iterable[tuple[str, bytes]]:
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        yield path.relative_to(root).as_posix(), data


class UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))
        self.rank = [0] * n

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if self.rank[ra] < self.rank[rb]:
            ra, rb = rb, ra
        self.parent[rb] = ra
        if self.rank[ra] == self.rank[rb]:
            self.rank[ra] += 1


def _jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if not inter:
        return 0.0
    return inter / len(a | b)


def cluster(
    ids: list[str], sets: list[frozenset[str]], threshold: float = JACCARD_THRESHOLD
) -> dict[str, str]:
    n = len(ids)
    uf = UnionFind(n)
    exact: dict[frozenset[str], int] = {}
    for i, s in enumerate(sets):
        if not s:
            continue
        if s in exact:
            uf.union(exact[s], i)
        else:
            exact[s] = i
    for i in range(n):
        if not sets[i]:
            continue
        for j in range(i + 1, n):
            if not sets[j] or uf.find(i) == uf.find(j):
                continue
            if _jaccard(sets[i], sets[j]) >= threshold:
                uf.union(i, j)
    comps: dict[int, list[int]] = {}
    for i in range(n):
        comps.setdefault(uf.find(i), []).append(i)
    ordered = sorted(comps.values(), key=lambda members: min(ids[k] for k in members))
    mapping: dict[str, str] = {}
    for index, members in enumerate(ordered):
        campaign_id = f"c_{index:05d}"
        for member in members:
            mapping[ids[member]] = campaign_id
    return mapping


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _collect_samples() -> list[dict]:
    """Enumerate every locally extracted malicious sample across both known pilots."""

    samples: list[dict] = []

    dataset = _load(PILOT100_ROOT / "manifest" / "dataset-manifest-v3.json")
    extraction = _load(PILOT100_ROOT / "manifest" / "extraction-manifest-v1.json")
    destinations = {record["sample_id"]: record["destination"] for record in extraction["records"]}
    for record in dataset["records"]:
        if record["ground_truth"] != "MALICIOUS":
            continue
        destination = destinations.get(record["sample_id"])
        if destination is None:
            continue
        root = (REPOSITORY_ROOT / destination).resolve()
        if not root.is_dir():
            continue
        samples.append(
            {
                "sample_id": record["sample_id"],
                "source": "pilot100",
                "ecosystem": record["ecosystem"],
                "package_name": record["package_name"],
                "version": record.get("version") or "",
                "extracted_root": str(root),
            }
        )

    candidates = _load(DATADOG_METADATA_ROOT / "candidates-final.json")["candidates"]
    for candidate in candidates:
        root = (
            DATA_ROOT
            / "llm"
            / "datasets"
            / "extracted"
            / "datadog"
            / candidate["ecosystem"]
            / candidate["dataset_category"]
            / candidate["sample_id"]
        )
        if not root.is_dir():
            continue
        samples.append(
            {
                "sample_id": candidate["sample_id"],
                "source": "fixed40",
                "ecosystem": candidate["ecosystem"],
                "package_name": candidate["package_name"],
                "version": candidate.get("version") or "",
                "extracted_root": str(root),
            }
        )

    seen: set[str] = set()
    deduped = []
    for sample in samples:
        if sample["sample_id"] in seen:
            continue
        seen.add(sample["sample_id"])
        deduped.append(sample)
    return deduped


def main() -> int:
    samples = _collect_samples()
    if not samples:
        raise RuntimeError("no locally extracted malicious samples were found")

    ids = [s["sample_id"] for s in samples]
    sets = [
        build_fingerprint(_walk_files(Path(s["extracted_root"])), s["package_name"], s["version"])
        for s in samples
    ]
    mapping = cluster(ids, sets)

    sizes: dict[str, int] = {}
    for campaign_id in mapping.values():
        sizes[campaign_id] = sizes.get(campaign_id, 0) + 1

    representative_by_campaign: dict[str, str] = {}
    for sample_id, campaign_id in sorted(mapping.items()):
        representative_by_campaign.setdefault(campaign_id, sample_id)
    representatives = sorted(representative_by_campaign.values())

    hist: dict[int, int] = {}
    for size in sizes.values():
        hist[size] = hist.get(size, 0) + 1

    records = []
    for sample, fingerprint in zip(samples, sets, strict=True):
        records.append(
            {
                "sample_id": sample["sample_id"],
                "source": sample["source"],
                "ecosystem": sample["ecosystem"],
                "campaign_id": mapping[sample["sample_id"]],
                "fingerprint_size": len(fingerprint),
                "is_campaign_representative": sample["sample_id"] in representatives,
            }
        )

    summary = {
        "schema_version": "1.0",
        "jaccard_threshold": JACCARD_THRESHOLD,
        "method": "exact-Jaccard-union-find (no MinHash/LSH; local pool is small)",
        "samples": len(samples),
        "campaigns": len(sizes),
        "singleton_campaigns": hist.get(1, 0),
        "largest_campaign_size": max(sizes.values()) if sizes else 0,
        "campaign_size_histogram": dict(sorted(hist.items())),
        "representative_count": len(representatives),
        "by_source": {
            source: sum(1 for s in samples if s["source"] == source)
            for source in {"pilot100", "fixed40"}
        },
        "records": records,
    }

    output_path = DATADOG_METADATA_ROOT / "campaign-fingerprints-v1.json"
    output_path.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {k: v for k, v in summary.items() if k != "records"},
            indent=2,
            ensure_ascii=False,
        )
    )
    print(f"\nwrote {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
