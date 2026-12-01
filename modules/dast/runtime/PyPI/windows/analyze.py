"""The Windows analyzer: artifact in, report.json out.

Counterpart of `analyze_package()` in ../backend/app/package.py. The output is the same
`AnalysisReport`, saved by the same `storage.save_report`, so the downstream adapter, the
verdict rules and the LLM prompt see no difference except which runtime filled it in.

This lives inside PyPI rather than in a separate tree because the host is the same
machine: the Windows guest runs under KVM on the Linux DAST host, so the prerequisites,
the deployment and the network plumbing are all shared. Only the sandbox differs.

Reused from the Linux side, unchanged:

    signals.build_all()      the 8 signal categories + correlations + summary
    schemas.AnalysisReport   the report shape
    storage.save_report()    where it lands
    collectors.build_stage_resolver()

Windows-specific, and only this: where the events came from, the word lists the rules
match against, and one augmentation for registry persistence.

`collect` is injectable, so a stored run re-grades over exactly the same code path as a
live one. There is no separate "test mode" that could drift from production.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from PyPI.backend.app import signals as linux_signals
from PyPI.backend.app.collectors import build_stage_resolver
from PyPI.backend.app.schemas import AnalysisReport, StageResult
from PyPI.windows import collectors as win_collectors
from PyPI.windows import constants as win

RUNTIME = "kvm+sysmon"

# Linux constants whose *values* carry a platform assumption. Everything else is left
# alone on purpose -- see constants.PORTABLE_CONSTANTS.
_SWAPS = {
    "_SHELLS": "SHELLS",
    "_DOWNLOADERS": "DOWNLOADERS",
    "_AUTORUN_PATTERNS": "AUTORUN_PATTERNS",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class GuestOutcome:
    """Everything one guest run hands back.

    Flat and serialisable: it crosses the VM boundary as JSON over a Hyper-V socket, so
    it must not carry live objects.
    """

    sysmon_records: list[dict] = field(default_factory=list)
    stages: list[dict] = field(default_factory=list)
    harness_pids: list[int] = field(default_factory=list)
    file_read_records: list[dict] = field(default_factory=list)
    fs_diff: dict = field(default_factory=lambda: {"created": [], "modified": [], "deleted": []})
    env_log: list[dict] = field(default_factory=list)
    code_log: list[dict] = field(default_factory=list)
    declared_deps: list[str] = field(default_factory=list)
    discovered_modules: list[str] = field(default_factory=list)
    imported_modules: list[str] = field(default_factory=list)
    call_coverage: dict = field(default_factory=dict)
    sinkhole_records: list[dict] = field(default_factory=list)
    sinkhole_dns_records: list[dict] = field(default_factory=list)
    sinkhole_status: str | None = None
    infra_ips: set[str] = field(default_factory=set)
    attestation: dict = field(default_factory=dict)
    # hostname/user/home as the analysis user saw them (guest_agent._identity).
    guest_identity: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


class windows_rules:
    """Point the shared rules at the Windows word lists, then put them back.

    A context manager rather than a one-way call: the Linux constants live at module
    scope in the shared `signals`, so leaving them swapped would change how anything
    else in the process grades. Dast-win is a separate host from Dast, but a test runner
    or a batch worker can still import both.
    """

    def __enter__(self):
        self._saved = {name: getattr(linux_signals, name) for name in _SWAPS}
        for target, source in _SWAPS.items():
            value = getattr(win, source)
            current = getattr(linux_signals, target)
            # Container type is load-bearing: _SHELLS is membership-tested and
            # _AUTORUN_PATTERNS is iterated for substring matching.
            if isinstance(current, (set, frozenset)):
                value = set(value)
            elif isinstance(current, tuple):
                value = tuple(value)
            setattr(linux_signals, target, value)
        return self

    def __exit__(self, *exc):
        for name, value in self._saved.items():
            setattr(linux_signals, name, value)
        return False


def collector_constants() -> dict:
    """The constants the collector owns rather than the signal rules.

    Sensitive paths and VM markers never lived in `signals.py` on Linux either --
    `collectors.py` decides which opens become `file.read`/`file.write` and which become
    `evasion.probe`. The Windows translator takes them the same way.
    """
    return {
        "site_prefix": win.WORKSPACE_SITE,
        "autorun_paths": win.AUTORUN_PATTERNS,
        "autorun_registry_keys": win.AUTORUN_REGISTRY_KEYS,
        "sensitive_paths": win.SENSITIVE_PATHS,
        "vm_markers": win.VM_FINGERPRINT_MARKERS,
    }


def _add_registry_persistence(report_signals: dict, events: list[dict],
                              harness_pids: frozenset[int]) -> int:
    """Fold registry Run-key writes into the existing autorun signal.

    The shared `build_filesystem_signals` builds `autorun_location_write` from file
    writes only, because on Linux that is the only mechanism there is. On Windows the
    dominant one is a registry key, which is not a file -- so without this a Run-key
    dropper is structurally invisible while the identical Startup-folder dropper grades
    HIGH.

    Done here rather than by editing the shared rule so the Linux base stays untouched.
    The behaviour name and its severity are unchanged: this only adds evidence to a rule
    that already exists.
    """
    hits = [
        {"path": e["data"].get("key"), "stage": e["stage"], "mechanism": "registry"}
        for e in events
        if e["type"] == win_collectors.TYPE_REGISTRY_WRITE
        and e["data"].get("kind") == "autorun"
        and e.get("pid") not in harness_pids
    ]
    if not hits:
        return 0
    fs = report_signals["filesystem_signals"]
    fs["autorun_location_write"] = list(fs.get("autorun_location_write", [])) + hits
    # build_summary already ran, so its count is stale by exactly this many.
    report_signals["summary"]["counts"]["autostart_writes"] = len(fs["autorun_location_write"])
    report_signals["summary"].setdefault("notable", []).append(
        f"{len(hits)} registry autorun key(s) written -- persistence across reboot"
    )
    return len(hits)


def observation_gaps(outcome: GuestOutcome, channels: dict) -> list[str]:
    """Which channels were silent, phrased so the verdict layer can carry them.

    A silent channel is a gap, never a clean bill. On Linux a live `runsc` implied the
    whole syscall stream, so this had no equivalent; here isolation and observation are
    separate mechanisms and either can be dead while the other works.
    """
    gaps = [f"sysmon channel silent: {name}" for name, seen in channels.items() if not seen]
    if not outcome.attestation.get("ok", False):
        missing = ", ".join(outcome.attestation.get("missing") or ()) or "unknown"
        gaps.append(f"sandbox attestation incomplete: {missing}")
    if not any(s.get("name") == "install" and s.get("status") == "succeeded"
               for s in outcome.stages):
        gaps.append("install did not complete: later stages observed nothing")
    gaps.extend(identity_gaps(outcome.guest_identity))
    return gaps


# Names recon templates are known to test for, or that name the analysis outright.
# The Linux runtimes draw their hostnames from pools that leave these
# out (npm/collectors/sandbox-hostname.sh, PyPI/backend/app/sandbox.py); a Windows
# guest carries whatever its base image was provisioned with, so it is checked instead.
_ANALYSIS_NAME_MARKERS = ("dast", "sandbox", "analysis", "analyzer", "malware", "virus", "cuckoo")
_KNOWN_RECON_NAMES = {"box", "instance", "lili-pc"}


def identity_gaps(identity: dict) -> list[str]:
    """A guest whose hostname or user reads as an analysis environment is one a recon
    template can recognise and go quiet in -- so a quiet run there is not clean. Kept
    as an observation gap rather than a failure: the run still observed what it could."""
    gaps = []
    for key in ("hostname", "user"):
        value = str(identity.get(key) or "").strip().lower()
        if not value:
            continue
        if (
            value in _KNOWN_RECON_NAMES
            or any(marker in value for marker in _ANALYSIS_NAME_MARKERS)
            or re.fullmatch(r"[0-9a-f]+", value)
        ):
            gaps.append(f"guest identity looks like an analysis environment: {key}={value}")
    return gaps


def _stage_results(rows: list[dict]) -> list[StageResult]:
    return [
        StageResult(
            name=r.get("name", "unknown"), status=r.get("status", "failed"),
            started_at=r.get("started_at", ""), finished_at=r.get("finished_at", ""),
            duration_seconds=float(r.get("duration_seconds") or 0.0),
            exit_code=r.get("exit_code"), stdout=r.get("stdout", ""),
            stderr=r.get("stderr", ""), timeout=bool(r.get("timeout")),
        )
        for r in rows
    ]


def analyze(
    artifact: Path,
    *,
    collect: Callable[[Path], GuestOutcome],
    package: str | None = None,
    version: str | None = None,
    analysis_id: str | None = None,
    static_scan: dict | None = None,
    registry_meta: dict | None = None,
) -> AnalysisReport:
    """One Windows analysis, start to finish."""
    analysis_id = analysis_id or str(uuid.uuid4())
    started = _now()
    outcome = collect(artifact)

    # Sysmon's records plus the audit hook's synthetic reads, sorted by time: the shared
    # builder merges channels into one timeline and every adjacency rule compares
    # timestamps.
    raw = sorted(outcome.sysmon_records + outcome.file_read_records,
                 key=lambda r: str(r.get("UtcTime") or ""))
    stages = _stage_results(outcome.stages)
    resolver = build_stage_resolver(stages)
    harness_pids = frozenset(outcome.harness_pids)

    events = win_collectors.translate(
        raw, **collector_constants(), stage_resolver=resolver, harness_pids=harness_pids,
    )
    finished = _now()

    with windows_rules():
        # The same call the Linux runtime makes, with the same keys. Channels Windows
        # has no source for are passed empty rather than faked: an empty channel already
        # means "nothing here", and observation_gaps is what says whether that means
        # "quiet" or "not watched".
        report_signals = linux_signals.build_all({
            "events": events,
            "fs_diff": outcome.fs_diff,
            "resource_usage": {},
            "pcap_flows": [],
            "dns_domains": [],
            "env_log": outcome.env_log,
            "code_log": outcome.code_log,
            "sni_records": [],
            "sni_mismatch_records": [],
            "declared_deps": outcome.declared_deps,
            "workspace_root": win.WORKSPACE,
            "stages": stages,
            "finished_at": finished,
            "static_scan": static_scan or {},
            "registry_meta": registry_meta or {},
            "stage_resolver": resolver,
            "network_mode": "sinkhole",
            "sinkhole_records": outcome.sinkhole_records,
            "sinkhole_dns_records": outcome.sinkhole_dns_records,
            "sinkhole_status": outcome.sinkhole_status,
            "infra_ips": outcome.infra_ips,
        })
        registry_autoruns = _add_registry_persistence(report_signals, events, harness_pids)

    channels = win_collectors.observed_channels(outcome.sysmon_records)
    gaps = observation_gaps(outcome, channels)
    install_ok = any(s.name == "install" and s.status == "succeeded" for s in stages)
    import_ok = bool(outcome.imported_modules)
    dns_events = [e for e in events if e.get("category") == "dns"]
    dns_domains = sorted({
        str(domain)
        for event in dns_events
        if (domain := (event.get("data") or {}).get("query"))
    })
    # Keep the public AnalysisReport contract identical to the Linux analyzer.
    # Signal extraction has its own summary; ``behavior`` is the normalized raw
    # evidence grouped by channel, not a second copy of that summary.
    behavior = {
        "processes": [
            e for e in events
            if e.get("category") == "process" and not (e.get("data") or {}).get("harness")
        ],
        "files": [e for e in events if e.get("category") == "file"],
        "dns": dns_events,
        "dns_domains": dns_domains,
        "connections": [e for e in events if e.get("category") == "network"],
        "privilege": [e for e in events if e.get("category") == "privilege"],
        # Windows currently has no packet/host-boundary/syscall collector. Empty
        # values preserve the shape without inventing evidence; gaps below state
        # which observation channels were unavailable.
        "flows": [],
        "host_boundary": [],
        "syscall_totals": {},
    }

    attested = outcome.attestation.get("ok", False)
    attested_controls = outcome.attestation.get("controls") or {}
    run_status = (
        "completed"
        if attested and install_ok
        else ("partial" if attested and stages else "failed")
    )
    return AnalysisReport(
        analysis_id=analysis_id,
        package={
            "ecosystem": "pypi",
            "name": package or artifact.stem,
            "version": version,
            "distribution": {"type": "wheel" if artifact.suffix == ".whl" else "sdist",
                             "filename": artifact.name},
        },
        analysis={
            "started_at": started, "finished_at": finished, "duration_seconds": 0,
            "status": run_status, "platform": "windows",
            "artifact_source": "uploaded",
            "install_succeeded": install_ok,
            "import_or_require_succeeded": import_ok,
            "distribution_type": "wheel" if artifact.suffix == ".whl" else "sdist",
            "dist_info_present": install_ok,
            "import_candidates": outcome.discovered_modules,
            "import_module": outcome.imported_modules[0] if outcome.imported_modules else None,
            "import_sweep_modules": outcome.discovered_modules,
            "import_sweep": {
                "loaded": len(outcome.imported_modules),
                "attempted": len(outcome.discovered_modules),
            },
            "call_coverage": outcome.call_coverage,
            # Which word lists produced these signals. A Windows signal must never be
            # silently compared against one built under the Linux lists.
            "signal_profile": "windows",
            "signal_profile_swapped": sorted(_SWAPS),
            "registry_autorun_writes": registry_autoruns,
            "observation_gaps": gaps,
        },
        sandbox={
            "runtime": RUNTIME, "network_mode": "sinkhole",
            "hostname": outcome.guest_identity.get("hostname"),
            "user": outcome.guest_identity.get("user"),
            # Isolation and observation are separate here, so they are reported
            # separately. On Linux a live runsc implied both at once.
            "isolation_attested": outcome.attestation.get("ok", False),
            "attestation_missing": outcome.attestation.get("missing", []),
            "observation_channels": channels,
            # A quiet package need not emit every Sysmon event type.  Readiness is
            # established by the before/after service checks and the Python hook,
            # while `observation_channels` remains a factual event-type inventory.
            "observability_ok": (
                attested_controls.get("observation_sysmon") is True
                and attested_controls.get("observation_agent") is True
            ),
            "resource_limits_verified": attested_controls.get("resource_limits") is True,
        },
        summary={
            "process_events": len(behavior["processes"]),
            "file_events": len(behavior["files"]),
            "network_events": len(behavior["connections"]),
            "registry_events": sum(e["type"] == win_collectors.TYPE_REGISTRY_WRITE
                                   for e in events),
            "dns_queries": len(dns_events),
        },
        stages=stages,
        behavior=behavior,
        filesystem_diff=outcome.fs_diff,
        resource_usage={},
        collector_status={
            "sysmon": "success" if outcome.sysmon_records else "no events collected",
            "audit_hook": "success" if outcome.file_read_records else "no sensitive reads seen",
            "filesystem": "success" if any(outcome.fs_diff.values()) else "not collected",
            "sinkhole": outcome.sinkhole_status or "not started",
        },
        errors=outcome.errors,
        signals=report_signals,
    )
