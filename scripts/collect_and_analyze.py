"""Run the full pipeline starting at the collector: fetch -> analyze -> report.

Every other runner in this repository starts from artifacts someone already
downloaded. This one starts one step earlier and pulls each package through
``hyena_collector.fetch_artifact`` with the real pinned transport, so the
hardened path -- host allowlist, DNS pinning, size and media-type caps, redirect
limit, two-key activation -- is what actually carries the bytes.

Safety, in the order the checks fire:

* ``HYENA_COLLECTOR_MODE=artifact-fetch`` and
  ``HYENA_COLLECTOR_FETCH_CONFIRM=FETCH_APPROVED`` must both be set. Neither
  defaults to on and a truthy typo does not enable fetching.
* ``--max-packages`` and ``--max-total-bytes`` bound one run. The run stops at
  whichever comes first and records why.
* ``--delay-seconds`` spaces registry requests. Metadata and artifact are two
  requests per package.
* Downloaded bytes go straight into an ``ArtifactStore`` under ``data/``. This
  process never extracts, installs, imports, builds or executes them; the only
  execution is inside the approved DAST sandbox, and only when
  ``--dast-runtime-root`` is given.

Usage:
  collect_and_analyze.py --targets targets.json --root data/run \\
      --max-packages 20 --max-total-bytes 200000000

``--targets`` is a JSON list of {"ecosystem": "npm"|"pypi", "name": ..., optional
"version": ...}. Omitting a version takes the registry's current latest.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any
from uuid import uuid4

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from hyena_collector import (  # noqa: E402
    CollectorMode,
    CollectorSafetyError,
    FetchPolicy,
    FetchRequest,
    ResolvedArtifact,
    Target,
    fetch_artifact,
    registry,
)
from hyena_collector.transport import PinnedHttpsTransport, SystemAddressResolver  # noqa: E402
from hyena_contracts import (  # noqa: E402
    ArtifactManifest,
    ArtifactStatus,
    Ecosystem,
)
from hyena_contracts.io import dump_model  # noqa: E402
from hyena_dast import (  # noqa: E402
    DastExecutor,
    DastRuntimeConfig,
    DastSafetyProfile,
    MultipassNpmExecutor,
    MultipassPypiExecutor,
)
from hyena_orchestrator import analyze_batch  # noqa: E402
from hyena_pipeline import LocalArtifactStore  # noqa: E402

NPM_REGISTRY = "https://registry.npmjs.org"
PYPI_REGISTRY = "https://pypi.org"
METADATA_TIMEOUT_SECONDS = 20.0
# The registry publishes each artifact's own size; anything larger than this is not
# fetched at all, so the cap is enforced before a single byte moves.
DEFAULT_MAX_ARTIFACT_BYTES = 60 * 1024 * 1024

# Collected artifact sizes are extremely uneven: a handful of the largest carry most of
# all bytes. A per-artifact cap alone does not answer that: each of them can be under
# the cap. The three limits below bound what the tail can cost.
#
# What npm declares as the unpacked size, which is what the preparer, SAST and the
# sandbox actually work on. The compressed cap does not bound it -- the observed
# compression ratio varies widely, so a tarball at the compressed cap can unpack to
# many times that size.
DEFAULT_MAX_UNPACKED_BYTES = 100 * 1024 * 1024

# How many times its even share of the remaining budget one artifact may take. This
# is what keeps a run of large packages early on from spending the budget that the
# rest of the target list still needs: as the budget drains the cap tightens with it.
DEFAULT_ARTIFACT_SHARE_FACTOR = 8.0

# ...but never below this, so a budget that is merely tight cannot shrink the cap
# down onto ordinary packages. Well above the size of a typical package.
DEFAULT_ARTIFACT_SHARE_FLOOR_BYTES = 8 * 1024 * 1024


def _share_cap(remaining_budget: int, remaining_targets: int, args: Any) -> int:
    """The most one artifact may take of what is left of the budget.

    A per-artifact cap treats the first target and the last one alike, so a run of
    large packages early on can spend what the rest of the list still needs and end
    the run hundreds of targets short. This divides what is left evenly across the
    targets that are still to come and allows one of them a multiple of that share --
    generous while there is room, tighter as the budget drains.

    The floor is what keeps it from becoming the opposite problem: without it, a
    budget that is merely tight would shrink the cap down onto ordinary packages and
    quietly bias the sample towards small ones. Passing a factor of 0 turns the whole
    mechanism off.
    """

    if args.artifact_share_factor <= 0:
        return remaining_budget
    even_share = remaining_budget / max(1, remaining_targets)
    return max(args.artifact_share_floor_bytes, int(args.artifact_share_factor * even_share))


def _metadata(url: str) -> dict[str, Any]:
    """Read registry metadata. Kept here as the seam a test replaces."""

    return registry.read_metadata(url)


def resolve_npm(target: Target) -> ResolvedArtifact:
    return registry.resolve_npm(target, metadata=_metadata)


def resolve_pypi(target: Target) -> ResolvedArtifact:
    return registry.resolve_pypi(target, metadata=_metadata)


def load_targets(path: Path) -> list[Target]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise ValueError("targets file must be a JSON list")
    targets: list[Target] = []
    for entry in payload:
        if not isinstance(entry, dict):
            raise ValueError("each target must be a JSON object")
        ecosystem = Ecosystem(str(entry["ecosystem"]).lower())
        name = str(entry["name"]).strip()
        if not name:
            raise ValueError("target name must not be empty")
        version = entry.get("version")
        targets.append(Target(ecosystem, name, str(version) if version else None))
    return targets


def _dast_config(
    runtime_root: Path | None, work_root: Path, max_runs: int, *, ecosystem: Ecosystem
) -> DastRuntimeConfig | None:
    """Build the DAST config for one ecosystem, or None to stay static-only.

    The safety profile is the same one the measurement cycles run under. Its
    ``max_runs`` is what stops a live collection run from turning into an unbounded sandbox
    session: the orchestrator refuses to execute past it. Executor name and the
    approved-executor set are per ecosystem, which is why the batch is split by
    ecosystem before this is called -- one ``analyze_batch`` call carries one executor.
    """

    if runtime_root is None:
        return None
    executor_name = "multipass-npm" if ecosystem is Ecosystem.NPM else "multipass-pypi"
    profile = DastSafetyProfile(
        executor_name=executor_name,
        linux_runtime=True,
        isolation_runtime="gvisor",
        docker_socket_absent=True,
        mounts_restricted=True,
        artifact_read_only=True,
        non_root=True,
        capabilities_dropped=True,
        no_new_privileges=True,
        read_only_root=True,
        resource_limits=True,
        metadata_endpoint_blocked=True,
        credentials_absent=True,
        egress_blocked=True,
        sinkhole_only=True,
        per_run_network=True,
        per_run_workspace=True,
        cleanup_verified=True,
        synthetic_smoke_passed=True,
        approved_run_count=0,
        max_runs=max_runs,
    )
    return DastRuntimeConfig(
        runtime_root=runtime_root,
        work_root=work_root,
        execution_enabled=True,
        approved_executors=frozenset({executor_name}),
        safety_profile=profile,
        timeout_seconds=180,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets", required=True, type=Path)
    parser.add_argument("--root", required=True, type=Path, help="output root under data/")
    parser.add_argument("--reports-dir", type=Path, default=None, help="dashboard reports dir")
    parser.add_argument("--max-packages", type=int, default=10)
    parser.add_argument("--max-total-bytes", type=int, default=200 * 1024 * 1024)
    parser.add_argument("--max-artifact-bytes", type=int, default=DEFAULT_MAX_ARTIFACT_BYTES)
    parser.add_argument(
        "--max-unpacked-bytes",
        type=int,
        default=DEFAULT_MAX_UNPACKED_BYTES,
        help="skip an npm target the registry declares will unpack above this (0 disables)",
    )
    parser.add_argument(
        "--artifact-share-factor",
        type=float,
        default=DEFAULT_ARTIFACT_SHARE_FACTOR,
        help="how many times its even share of the remaining budget one artifact may take"
        " (0 disables)",
    )
    parser.add_argument(
        "--artifact-share-floor-bytes",
        type=int,
        default=DEFAULT_ARTIFACT_SHARE_FLOOR_BYTES,
        help="the share cap never falls below this, so a tight budget cannot shrink the"
        " cap down onto ordinary packages",
    )
    parser.add_argument("--delay-seconds", type=float, default=1.0)
    parser.add_argument("--dast-runtime-root", type=Path, default=None)
    parser.add_argument("--dast-max-runs", type=int, default=0)
    parser.add_argument("--llm-workers", type=int, default=2)
    parser.add_argument(
        "--collect-only",
        action="store_true",
        help="fetch and store artifacts, then stop before any analysis",
    )
    parser.add_argument(
        "--analyze-only",
        action="store_true",
        help=(
            "reuse the artifacts an earlier run of this --root already collected and "
            "contact no registry at all"
        ),
    )
    args = parser.parse_args(argv)

    if args.max_packages <= 0 or args.max_total_bytes <= 0:
        parser.error("collection limits must be positive")
    if args.collect_only and args.analyze_only:
        parser.error("--collect-only and --analyze-only are mutually exclusive")
    root = args.root.resolve()
    if "data" not in {part.casefold() for part in root.parts}:
        parser.error("output root must live under a data/ directory")

    # Analysis reads bytes this run already has. It needs no activation keys because
    # it opens no connection to a registry: re-running the analysis of an aborted run
    # must not mean fetching every package a second time.
    if args.analyze_only:
        store = LocalArtifactStore(
            root / "artifact-store", max_artifact_bytes=args.max_artifact_bytes
        )
        logs = root / "logs"
        manifest_path = logs / "manifests.json"
        if not manifest_path.is_file():
            parser.error(f"no collected manifests to analyze at {manifest_path}")
        collected = [
            (
                ArtifactManifest.model_validate(entry),
                root / "workspaces" / str(entry["artifact_id"]) / "prepared",
            )
            for entry in json.loads(manifest_path.read_text(encoding="utf-8"))
        ]
        print(f"reusing {len(collected)} collected artifacts ({manifest_path})")
        return _analyze(args, root, logs, store, collected)

    policy = FetchPolicy.from_env()
    if policy.mode is not CollectorMode.ARTIFACT_FETCH or not policy.fetch_approved:
        print(
            "collector is not activated: set HYENA_COLLECTOR_MODE=artifact-fetch and "
            "HYENA_COLLECTOR_FETCH_CONFIRM=FETCH_APPROVED",
            file=sys.stderr,
        )
        return 2
    policy = FetchPolicy(
        mode=policy.mode,
        fetch_approved=policy.fetch_approved,
        max_artifact_bytes=args.max_artifact_bytes,
    )

    targets = load_targets(args.targets)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    logs = root / "logs"
    logs.mkdir(mode=0o700, parents=True, exist_ok=True)
    store = LocalArtifactStore(root / "artifact-store", max_artifact_bytes=args.max_artifact_bytes)
    resolver = SystemAddressResolver()
    transport = PinnedHttpsTransport()

    collected: list[tuple[ArtifactManifest, Path]] = []
    ledger: list[dict[str, object]] = []
    total_bytes = 0
    stop_reason = "target list exhausted"

    for index, target in enumerate(targets):
        if len(collected) >= args.max_packages:
            stop_reason = f"max-packages reached ({args.max_packages})"
            break
        if index:
            time.sleep(args.delay_seconds)
        record: dict[str, object] = {"ecosystem": target.ecosystem.value, "name": target.name}
        try:
            resolve = resolve_npm if target.ecosystem is Ecosystem.NPM else resolve_pypi
            artifact = resolve(target)
            # Recorded before the fetch so a refusal still says which distribution was
            # being read: sdist and wheel come back from different paths and fail for
            # different reasons.
            record["version"] = artifact.package.version
            record["filename"] = artifact.filename
            record["distribution_type"] = artifact.distribution_type
            if artifact.unpacked_size_bytes is not None:
                record["unpacked_size_bytes"] = artifact.unpacked_size_bytes
                # The compressed cap does not bound what the preparer, SAST and the
                # sandbox have to work on: npm's declared unpacked size can be many
                # times the tarball. Skipping on the
                # declared figure costs one metadata read and no transfer at all.
                if 0 < args.max_unpacked_bytes < artifact.unpacked_size_bytes:
                    record["status"] = "skipped:unpacks-too-large"
                    ledger.append(record)
                    continue
            remaining_budget = args.max_total_bytes - total_bytes
            remaining_targets = max(
                1, min(args.max_packages - len(collected), len(targets) - index)
            )
            share_cap = _share_cap(remaining_budget, remaining_targets, args)
            per_fetch_cap = min(args.max_artifact_bytes, remaining_budget, share_cap)
            if artifact.size_bytes is not None:
                if artifact.size_bytes > args.max_artifact_bytes:
                    record["status"] = "skipped:artifact-too-large"
                    ledger.append(record)
                    continue
                if artifact.size_bytes > remaining_budget:
                    record["status"] = "skipped:budget"
                    ledger.append(record)
                    if remaining_budget < args.artifact_share_floor_bytes:
                        # Too little left for this to be about one large package: the
                        # budget is spent. Ending here is what stops the run from
                        # reading metadata for every remaining target to refuse it.
                        stop_reason = f"max-total-bytes reached ({args.max_total_bytes})"
                        break
                    # There is still room for a smaller package, so keep going rather
                    # than letting one large one end the run.
                    continue
                if artifact.size_bytes > share_cap:
                    # Not a refusal of this package as such -- it is larger than its
                    # share of what is left. Skipped, not ended on, so the rest of the
                    # list still gets its turn.
                    record["status"] = "skipped:over-share"
                    record["share_cap_bytes"] = share_cap
                    ledger.append(record)
                    continue
            elif remaining_budget <= 0:
                stop_reason = f"max-total-bytes reached ({args.max_total_bytes})"
                record["status"] = "skipped:budget"
                ledger.append(record)
                break
            analysis_id = uuid4()
            time.sleep(args.delay_seconds)
            # npm publishes no compressed size, so its artifacts cannot be weighed
            # against the budget or its share before the fetch. Handing the same cap to
            # the fetch is what makes those limits hold for npm too: fetch_artifact
            # refuses a Content-Length over the cap before reading a body byte, and the
            # streaming limit stops a response that understates its own length. So an
            # oversized npm tarball is refused at the header, exactly where a PyPI one
            # is refused at the metadata.
            fetch_policy = replace(policy, max_artifact_bytes=per_fetch_cap)
            reference = fetch_artifact(
                FetchRequest(
                    analysis_id=analysis_id,
                    package=artifact.package,
                    filename=artifact.filename,
                    media_type=artifact.media_type,
                    download_url=artifact.download_url,
                    expected_sha256=artifact.sha256,
                    expected_size=artifact.size_bytes,
                    source_metadata={"registry": target.ecosystem.value},
                ),
                policy=fetch_policy,
                resolver=resolver,
                transport=transport,
                store=store,
            )
            total_bytes += reference.size_bytes
            manifest = ArtifactManifest(
                artifact_id=analysis_id,
                source_event_id=f"collector:{target.ecosystem.value}:{artifact.package.name}",
                package=artifact.package,
                filename=reference.filename,
                distribution_type=artifact.distribution_type,
                download_url=f"urn:hyena:collected-artifact:{analysis_id}",
                size_bytes=reference.size_bytes,
                sha256=reference.sha256,
                artifact_reference=reference,
                status=ArtifactStatus.AVAILABLE,
                metadata={
                    "collected": True,
                    **(
                        {"collector_priority_details": artifact.priority_details}
                        if artifact.priority_details
                        else {}
                    ),
                },
                metadata_risk_score=artifact.metadata_risk_score,
                priority_reasons=list(artifact.priority_reasons),
            )
            workspace = root / "workspaces" / str(analysis_id) / "prepared"
            collected.append((manifest, workspace))
            record.update(
                status="collected", size_bytes=reference.size_bytes, sha256=reference.sha256
            )
        except (CollectorSafetyError, OSError, ValueError, KeyError) as error:
            record.update(status="failed", error=f"{type(error).__name__}: {error}")
        ledger.append(record)

    (logs / "collection-ledger.json").write_text(
        json.dumps(
            {
                "collected": len(collected),
                "total_bytes": total_bytes,
                "stop_reason": stop_reason,
                "entries": ledger,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    # Written so an aborted or amended analysis can be re-run against these same
    # bytes without asking the registries for them again (--analyze-only).
    (logs / "manifests.json").write_text(
        json.dumps([json.loads(manifest.model_dump_json()) for manifest, _ in collected], indent=2)
        + "\n",
        encoding="utf-8",
    )
    print(f"collected {len(collected)} artifacts, {total_bytes} bytes ({stop_reason})")

    if args.collect_only or not collected:
        return 0

    return _analyze(args, root, logs, store, collected)


def _analyze(
    args: argparse.Namespace,
    root: Path,
    logs: Path,
    store: LocalArtifactStore,
    collected: list[tuple[ArtifactManifest, Path]],
) -> int:
    """Everything past collection, shared by a full run and by --analyze-only."""

    reports_dir = (args.reports_dir or root / "reports").resolve()
    reports_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    written = 0
    # One analyze_batch call carries one DAST executor, so npm and PyPI run as
    # separate batches rather than interleaved. Inside a batch the safety profile's
    # own run budget cannot advance (analyze_batch takes one config for the whole
    # group), so the budget is enforced here instead: the first --dast-max-runs
    # artifacts run with DAST, and everything past it is analyzed statically. That
    # keeps the number of sandbox executions in a collection run exactly what was approved.
    factories: tuple[tuple[Ecosystem, Callable[[], DastExecutor]], ...] = (
        (Ecosystem.NPM, MultipassNpmExecutor),
        (Ecosystem.PYPI, MultipassPypiExecutor),
    )
    dast_budget = args.dast_max_runs if args.dast_runtime_root is not None else 0
    dast_outcomes: list[dict[str, object]] = []
    unanalyzed: list[dict[str, str]] = []

    def record_unanalyzed(artifact: ArtifactManifest, reason: str) -> None:
        """One artifact could not reach a report. Say so and keep going.

        An archive the preparer refuses has no SAST bundle, and the model is not
        asked about a package nobody could open. Skipping it costs one package;
        letting it raise cost the rest of the run.
        """

        unanalyzed.append(
            {
                "ecosystem": artifact.package.ecosystem.value,
                "name": artifact.package.name,
                "version": artifact.package.version or "",
                "reason": reason,
            }
        )
        print(f"not analyzed: {artifact.package.name} -- {reason}")

    for ecosystem, executor_factory in factories:
        group = [item for item in collected if item[0].package.ecosystem is ecosystem]
        if not group:
            continue
        executed = min(dast_budget, len(group))
        dast_budget -= executed
        slices: tuple[tuple[list[tuple[ArtifactManifest, Path]], bool], ...] = (
            (group[:executed], True),
            (group[executed:], False),
        )
        for items, with_dast in slices:
            if not items:
                continue
            dast_config = (
                _dast_config(
                    args.dast_runtime_root,
                    root / "dast-work",
                    len(items),
                    ecosystem=ecosystem,
                )
                if with_dast
                else None
            )
            for report in analyze_batch(
                items,
                artifact_store=store,
                dast_config=dast_config,
                dast_executor=executor_factory() if dast_config is not None else None,
                llm_workers=args.llm_workers,
                on_failure=record_unanalyzed,
            ):
                dump_model(reports_dir / f"{report.report_id}.json", report)
                written += 1
                dast = report.dast_signals
                # The outcome alone does not separate "the package has no entry point,
                # and what ran was observed" from "the probe failed". Both arrive as
                # PARTIAL, and only the reason string tells them apart -- so it is
                # printed and recorded, not dropped at the aggregation boundary.
                reason = (dast.error or "").split(";")[0].strip()
                dast_outcomes.append(
                    {
                        "ecosystem": report.artifact.package.ecosystem.value,
                        "name": report.artifact.package.name,
                        "outcome": dast.outcome.value,
                        "reason": reason,
                        "signals": len(dast.signals),
                    }
                )
                print(
                    f"{written}/{len(collected)} {report.artifact.package.name} "
                    f"raw={report.raw_llm_verdict.label.value} "
                    f"final={report.final_verdict.label.value} "
                    f"dast={dast.outcome.value}" + (f" ({reason})" if reason else "")
                )
    if unanalyzed:
        (logs / "unanalyzed.json").write_text(
            json.dumps(unanalyzed, indent=2) + "\n", encoding="utf-8"
        )
    (logs / "dast-outcomes.json").write_text(
        json.dumps(dast_outcomes, indent=2) + "\n", encoding="utf-8"
    )
    by_reason: dict[str, int] = {}
    for entry in dast_outcomes:
        key = f"{entry['outcome']}:{entry['reason']}" if entry["reason"] else str(entry["outcome"])
        by_reason[key] = by_reason.get(key, 0) + 1
    for key, count in sorted(by_reason.items(), key=lambda item: -item[1]):
        print(f"  dast {count:3d}  {key}")
    print(f"wrote {written} reports to {reports_dir}")
    # Collected but unanalyzable artifacts are named rather than folded into the
    # report count, so nothing reads the run as having analyzed more than it did.
    print(f"{len(collected)} collected, {written} analyzed, {len(unanalyzed)} not analyzed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
