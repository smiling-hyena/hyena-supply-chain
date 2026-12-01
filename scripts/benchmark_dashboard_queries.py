"""Measure dashboard queries using synthetic summaries; never open package artifacts.

Run: uv run python scripts/benchmark_dashboard_queries.py --counts 50000 100000
Results cover query calculation/serialization, not disk ingestion or network latency.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from hyena_dashboard_api.queries import QueryIndex

if sys.platform == "linux":
    import resource


def run(count: int) -> None:
    rows = [
        {
            "report_id": f"benchmark-{i:06}",
            "ecosystem": "npm" if i % 2 else "pypi",
            "name": f"synthetic-{i % 12000}",
            "version": str(i % 3),
            "filename": "synthetic.tgz",
            "sha256": "a" * 64,
            "dast_profile": "synthetic 1",
            "created_at": f"2026-09-{1 + i % 25:02}T00:00:00+00:00",
            "collected_at": "2026-09-01T00:00:00+00:00",
            "final_label": ["benign", "suspicious", "malicious"][i % 3],
            "raw_label": "suspicious",
            "risk_score": 0.9 if i % 2 else None,
            "review_status": "pending",
            "review_outcome": None,
            "sast_outcome": "succeeded",
            "dast_outcome": "skipped",
            "limitations": [],
            "error_stages": [],
        }
        for i in range(count)
    ]
    started = time.perf_counter()
    index = QueryIndex(rows)
    build_ms = (time.perf_counter() - started) * 1000
    for view in ("overview", "reports", "packages", "context"):

        def query(_: int, screen: str = view) -> tuple[float, int]:
            start = time.perf_counter()
            result = index.query(screen, {"period": "all"}, {}, 1, 10, "benchmark-000000")
            payload = json.dumps(result, separators=(",", ":")).encode()
            return (time.perf_counter() - start) * 1000, len(payload)

        cold, size = query(0)
        with ThreadPoolExecutor(max_workers=5) as pool:
            samples = list(pool.map(query, range(20)))
        times = sorted(duration for duration, _ in samples)
        peak_rss = None
        if sys.platform == "linux":
            peak_rss = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)
        print(
            json.dumps(
                dict(
                    reports=count,
                    view=view,
                    index_build_ms=round(build_ms, 1),
                    first_query_ms=round(cold, 1),
                    concurrent_cached_p95_ms=round(times[18], 1),
                    response_bytes=size,
                    peak_rss_mib=peak_rss,
                )
            ),
            flush=True,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--counts", type=int, nargs="+", default=[50000, 100000])
    args = parser.parse_args()
    if sys.platform == "linux":
        os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:2])
    for count in args.counts:
        if count < 1:
            parser.error("counts must be positive")
        run(count)


if __name__ == "__main__":
    main()
