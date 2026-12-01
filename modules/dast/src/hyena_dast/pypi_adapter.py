"""PyPI ecosystem adapter: runs the existing `PyPI/backend/app` analyzer
against a local artifact file and maps its output into a `SignalBundle`.

`analyze_package(local_artifact=...)` already exists and already skips the
registry round-trip (see `PyPI/backend/app/package.py`'s "No PyPI round-trip
at all" comment on the local-artifact path) -- this module only has to point it at
Collector's file and translate its report into hyena's contract shape.

Mirrors npm_adapter's raw-event-plus-rollup shape: package-attributed normalized
events from `report.signals["events"]` plus the merged rich/runtime summary.
Harness process events travel in the bundle too, graded `harness_behavior`
(observation): downstream attributes same-pid file and network records to the
harness by exactly these pids, and cannot if the records are missing.

The runtime dropped that analyzer and `AnalysisReport.findings` (report
schema 2.0): its facts now live in `report.signals` counters. The verdict policy still
reads two of the rule ids by name (`file.sensitive_read`, `process.shell_or_downloader`),
so `legacy_findings` re-derives the same matches from `report.signals["events"]` here
instead of letting those rules switch off without an error.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from hyena_contracts import (
    DAST_DETAIL_SECTIONS,
    DAST_DETAILS_KEY,
    CallCoverage,
    DependencyRequest,
    Ecosystem,
    EntryPointKind,
    Evidence,
    ExecutionReport,
    FailureReasonCode,
    ProducerInfo,
    SignalBundle,
    SignalEnvelope,
    SignalSeverity,
    StageAttempt,
    StageOutcome,
    StepStatus,
    bounded_dast_snapshot,
)

from hyena_dast.details import pypi_details_snapshot
from hyena_dast.network_iocs import network_ioc_signals, remote_payload_attempts
from hyena_dast.severity_policy import (
    POLICY_VERSION,
    BehaviorClass,
    BehaviorPolicy,
    ObservedBehavior,
    ReviewStatus,
    Rollup,
    roll_up,
)


def _policy(
    behavior_class: BehaviorClass,
    rationale: str,
    *,
    confidence: float = 1.0,
    review_required: bool = False,
) -> BehaviorPolicy:
    return BehaviorPolicy(
        behavior_class=behavior_class,
        confidence=confidence,
        review_required=review_required,
        rationale=rationale,
    )


# PyPI's own behavior->policy table. The severity_policy module owns only the vocabulary
# (BehaviorClass, roll_up); each adapter owns its mapping, exactly as npm_adapter does, so a grade
# means the same thing in both ecosystems while each keeps its native event/count names.
_BEHAVIOR_POLICIES: dict[str, BehaviorPolicy] = {
    # Direct observations: useful evidence, but no attack rationale by itself.
    "process_execution": _policy(BehaviorClass.OBSERVATION, "Process execution observed"),
    "process_fork": _policy(BehaviorClass.OBSERVATION, "Process creation observed"),
    "dns_observation": _policy(BehaviorClass.OBSERVATION, "DNS query and response observed"),
    "network_connection": _policy(BehaviorClass.OBSERVATION, "Network connection attempt observed"),
    "sinkholed_request": _policy(
        BehaviorClass.OBSERVATION, "Observed outbound request blocked by the sinkhole"
    ),
    "environment_key_read": _policy(
        BehaviorClass.OBSERVATION, "Single environment variable read observed"
    ),
    "module_load": _policy(BehaviorClass.OBSERVATION, "Module load observed"),
    "file_write": _policy(BehaviorClass.OBSERVATION, "File write observed"),
    "harness_behavior": _policy(
        BehaviorClass.OBSERVATION, "Action by the harness or install tool itself"
    ),
    "unattributed_behavior": _policy(
        BehaviorClass.OBSERVATION, "This observation has no confirmed acting process"
    ),
    "permission_change_result": _policy(
        BehaviorClass.OBSERVATION, "Permission change result observed"
    ),
    # Weak leads: retained in evidence and never promoted by accumulation.
    "environment_enumeration": _policy(
        BehaviorClass.SUPPLEMENTAL,
        "Enumerating all environment variables is context only and is not used alone for a verdict",
    ),
    "payload_decode": _policy(BehaviorClass.SUPPLEMENTAL, "A decode alone is weak context"),
    "sleep": _policy(
        BehaviorClass.SUPPLEMENTAL, "A short sleep request is context, not strong evidence"
    ),
    "permission_change": _policy(
        BehaviorClass.SUPPLEMENTAL, "A permission change alone is weak context"
    ),
    "shell_spawns": _policy(
        BehaviorClass.SUPPLEMENTAL, "Spawning a shell is routine behavior for install scripts"
    ),
    "chmod_successes": _policy(BehaviorClass.SUPPLEMENTAL, "Permission change applied"),
    "sensitive_requires": _policy(BehaviorClass.SUPPLEMENTAL, "Sensitive-capability module loaded"),
    "ci_env_var_checks": _policy(BehaviorClass.SUPPLEMENTAL, "CI environment variable check"),
    "vm_fingerprint_file_access": _policy(
        BehaviorClass.SUPPLEMENTAL, "Access to virtualization-detection paths"
    ),
    "loaded_not_declared": _policy(BehaviorClass.SUPPLEMENTAL, "Loading of an undeclared module"),
    "env_enum_near_network": _policy(
        BehaviorClass.SUPPLEMENTAL,
        (
            "Environment variable access and network activity were close in time, but the acting "
            "process was not confirmed"
        ),
        confidence=0.5,
    ),
    "unverified_behavior_chain": _policy(
        BehaviorClass.SUPPLEMENTAL,
        "Chain that did not pass the timing and actor checks",
        confidence=0.4,
    ),
    # Suspicious behavior: MEDIUM and, where marked, requires review.
    "dynamic_code_execution": _policy(
        BehaviorClass.SUSPICIOUS, "Dynamic code execution during install", review_required=True
    ),
    "function_constructor": _policy(
        BehaviorClass.SUSPICIOUS, "Dynamic code constructor called", review_required=True
    ),
    "long_sleep": _policy(
        BehaviorClass.SUSPICIOUS,
        "Sleeping for a minute or more is a sandbox evasion pattern",
        confidence=0.8,
        review_required=True,
    ),
    "dropped_then_executed": _policy(
        BehaviorClass.SUSPICIOUS,
        (
            "A file created during install was executed later. Check who created and ran it, and "
            "the build context"
        ),
        review_required=True,
    ),
    "outside_package_dir": _policy(
        BehaviorClass.SUSPICIOUS, "Write to a path outside the package install directory"
    ),
    "exfil_pattern_requests": _policy(
        BehaviorClass.SUSPICIOUS,
        (
            "The request body or path matched a sensitive data pattern (external delivery not "
            "confirmed)"
        ),
        confidence=0.6,
        review_required=True,
    ),
    "exfil_channel_matches": _policy(
        BehaviorClass.SUSPICIOUS,
        "The destination matched a known data exfiltration channel pattern",
        confidence=0.6,
        review_required=True,
    ),
    "downloader_invocations": _policy(
        BehaviorClass.SUSPICIOUS,
        "Downloader executed (check whether a remote payload was brought in)",
        review_required=True,
    ),
    "eval_calls": _policy(BehaviorClass.SUSPICIOUS, "eval call during install"),
    "function_ctor_calls": _policy(
        BehaviorClass.SUSPICIOUS, "Dynamic code generation through the Function constructor"
    ),
    "sleep_then_activity": _policy(
        BehaviorClass.SUSPICIOUS, "Activity resumed after a sleep", confidence=0.8
    ),
    "ip_hardcode_bypass_attempts": _policy(
        BehaviorClass.SUSPICIOUS,
        "Attempted connection to a hardcoded IP without a DNS lookup",
        confidence=0.7,
        review_required=True,
    ),
    "sni_mismatches": _policy(
        BehaviorClass.SUSPICIOUS,
        "TLS SNI does not match the resolved IP (suspected domain fronting)",
        confidence=0.7,
        review_required=True,
    ),
    "privilege_change_attempt": _policy(
        BehaviorClass.SUSPICIOUS,
        "Attempt to change process privileges",
        confidence=0.8,
        review_required=True,
    ),
    "verified_behavior_chain": _policy(
        BehaviorClass.SUSPICIOUS,
        "Behavior chain with verified timing and actor",
        confidence=0.8,
        review_required=True,
    ),
    "shell_or_downloader_execution": _policy(
        BehaviorClass.SUSPICIOUS,
        "Legacy combined shell and downloader detection (check the executable)",
        confidence=0.8,
        review_required=True,
    ),
    # Concrete attacks: HIGH. Attempts are not CRITICAL confirmation.
    "autostart_writes": _policy(
        BehaviorClass.ATTACK,
        "Write to an autorun location (persistence installation)",
        review_required=True,
    ),
    "sensitive_path_hits": _policy(
        BehaviorClass.ATTACK,
        "Access to sensitive paths such as SSH keys and cloud credentials",
        review_required=True,
    ),
    "base64_decode_then_exec": _policy(
        BehaviorClass.ATTACK, "Code executed right after deobfuscation"
    ),
    "verified_exfil_chain": _policy(
        BehaviorClass.ATTACK,
        (
            "A verified behavior chain was observed together with suspected sensitive-data access "
            "or exfiltration"
        ),
        confidence=0.8,
        review_required=True,
    ),
    "runtime_package_install": _policy(
        BehaviorClass.ATTACK,
        "The analyzed package tried to install additional packages at run time",
        review_required=True,
    ),
    "restricted_network_attempt": _policy(
        BehaviorClass.ATTACK,
        "Attempt to reach metadata or restricted network",
        review_required=True,
    ),
    "sandbox_escape_attempt": _policy(
        BehaviorClass.ATTACK,
        "Attempted system call related to sandbox escape (success not confirmed)",
        confidence=0.85,
        review_required=True,
    ),
    # Reserved for evidence that confirms the severe action actually succeeded.
    "confirmed_sandbox_escape": _policy(
        BehaviorClass.CONFIRMED_ATTACK,
        "Sandbox boundary escape was directly confirmed",
        review_required=True,
    ),
}

_UNMAPPED_POLICY = _policy(
    BehaviorClass.OBSERVATION,
    "Behavior not registered in the policy. Recorded only as an observed fact",
)


def policy_for_behavior(behavior: str) -> BehaviorPolicy:
    """Return PyPI's policy for a canonical behavior key (same grades as npm's own table)."""
    return _BEHAVIOR_POLICIES.get(behavior, _UNMAPPED_POLICY)


PYPI_ADAPTER_VERSION = "0.3.1"
_SUMMARY_CONFIDENCE = 0.6
_ENABLED_ENV_VALUES = frozenset({"1", "true", "yes", "on"})


def _windows_runtime_enabled() -> bool:
    """Keep the optional KVM runtime dormant until deployment opts in."""
    return os.environ.get("PYPI_WINDOWS_RUNTIME_ENABLED", "").strip().lower() in _ENABLED_ENV_VALUES


def windows_runtime_enabled() -> bool:
    """Whether a Windows-only PyPI package may be sent to the KVM runtime (public for executors)."""
    return _windows_runtime_enabled()


# NormalizedEvent.type -> the same canonical behaviors npm maps to. Grades live
# only in severity_policy.py; this table translates collector vocabulary.
_EVENT_BEHAVIORS: dict[str, str] = {
    "process.exec": "process_execution",
    "process.fork": "process_fork",
    "process.sleep": "sleep",
    # PyPI emits file.read only for its sensitive-path allow-list.
    "file.read": "sensitive_path_hits",
    "file.write": "file_write",
    "file.chmod": "permission_change",
    "file.write_outside_site": "outside_package_dir",
    "network.connect": "network_connection",
    "network.sinkholed_request": "sinkholed_request",
    "dns.query": "dns_observation",
    "dns.reply": "dns_observation",
    "dns.domain_resolved": "dns_observation",
    "env.bulk_access": "environment_enumeration",
    "env.key_access": "environment_key_read",
    "code.compile": "dynamic_code_execution",
    "code.import": "module_load",
    "privilege.change": "privilege_change_attempt",
    "sandbox.escape_syscall": "sandbox_escape_attempt",
}

# behavior dict keys that hold plain NormalizedEvent.model_dump() lists. "dns" also holds pcap
# flow-summary dicts (see package.py's `dns_events` -- a NormalizedEvent dump list plus
# `dict(source="pcap", **f)` entries with a different shape); those are filtered out by the
# `"type" in event` check in build_pypi_signal_bundle rather than mapped incorrectly.
# "flows"/"host_boundary"/"syscall_totals" aren't event-shaped at all and stay out entirely.
_BEHAVIOR_EVENT_KEYS = ("processes", "files", "connections", "privilege", "dns")


_SUMMARY_BEHAVIORS: dict[str, str] = {
    "commands": "process_execution",
    "shell_spawns": "shell_spawns",
    "downloader_invocations": "downloader_invocations",
    # Counters the runtime added when it folded its analyzer's findings into signals
    # (upstream adapter); the finding-derived max() below keeps them from counting twice.
    "runtime_package_installs": "runtime_package_install",
    "sensitive_path_access": "sensitive_path_hits",
    "outside_package_dir_writes": "outside_package_dir",
    "autostart_writes": "autostart_writes",
    "loaded_undeclared_modules": "loaded_not_declared",
    "exfil_pattern_requests": "exfil_pattern_requests",
    "exfil_channel_matches": "exfil_channel_matches",
    "sni_ip_mismatches": "sni_mismatches",
    "ip_hardcode_bypass_attempts": "ip_hardcode_bypass_attempts",
    "restricted_network_attempts": "restricted_network_attempt",
    "sinkholed_requests": "sinkholed_request",
    "env_bulk_iterations": "environment_enumeration",
    "eval_exec_calls": "eval_calls",
    "base64_decode_then_exec": "base64_decode_then_exec",
    "ci_env_checks": "ci_env_var_checks",
    "virtualization_probes": "vm_fingerprint_file_access",
    "long_sleep_requests": "long_sleep",
    "sleep_then_activity": "sleep_then_activity",
    "sandbox_escape_attempts": "sandbox_escape_attempt",
    "privilege_change_attempts": "privilege_change_attempt",
}

_FINDING_BEHAVIORS: dict[str, str] = {
    "process.shell": "shell_spawns",
    "process.downloader": "downloader_invocations",
    # Backward compatibility for reports produced before shell/downloader split.
    "process.shell_or_downloader": "shell_or_downloader_execution",
    "file.sensitive_read": "sensitive_path_hits",
    "network.metadata_or_blocked": "restricted_network_attempt",
    "python.runtime_install": "runtime_package_install",
    "privilege.change_attempt": "privilege_change_attempt",
    "sandbox.escape_syscall": "sandbox_escape_attempt",
}


@dataclass(frozen=True)
class LegacyFinding:
    """One rule match of the runtime's former `analyzer.analyze()`, same ids and values."""

    rule_id: str
    title: str
    confidence: float
    stage: str
    evidence: list[dict] = field(default_factory=list)
    repeat_count: int = 1


_LEGACY_SHELLS = frozenset({"bash", "sh", "dash", "zsh", "ksh"})
_LEGACY_DOWNLOADERS = frozenset({"curl", "wget"})
# Stages in which the harness itself invokes pip; its own `python -m pip` is not a
# runtime install. A retried interpreter's stages are spelled `py311:install` etc.
_LEGACY_HARNESS_PIP_STAGES = frozenset({"build", "build_retry", "install", "dependency_install"})


def _legacy_exec_info(data: Mapping[str, Any]) -> tuple[str, str]:
    """(exe basename, argv text), matched exactly -- the former analyzer's `_exec_info`."""
    if "executable" in data:
        exe = str(data["executable"])
        argv = " ".join(str(part) for part in data.get("args") or [])
    else:
        exe = str(data.get("exe", data.get("comm", "")))
        argv = str(data.get("argv", data.get("args", "")))
    return exe.rsplit("/", 1)[-1].lower(), argv.lower()


def _legacy_rule(
    event_type: object, stage: str, data: Mapping[str, Any]
) -> tuple[str, str, float] | None:
    if event_type == "process.exec" and (
        _legacy_exec_info(data)[0] in _LEGACY_SHELLS | _LEGACY_DOWNLOADERS
    ):
        return ("process.shell_or_downloader", "Shell or downloader process executed", 0.86)
    if event_type == "file.read":
        # collection restricts file.read events to sensitive paths
        return ("file.sensitive_read", "Sensitive path read", 0.9)
    if event_type == "network.connect" and (
        "169.254.169.254" in str(data).lower() or data.get("blocked")
    ):
        return (
            "network.metadata_or_blocked",
            "Cloud metadata or restricted network access attempted",
            0.92,
        )
    if event_type == "process.exec" and stage.rsplit(":", 1)[-1] not in _LEGACY_HARNESS_PIP_STAGES:
        exe, argv = _legacy_exec_info(data)
        if exe in ("pip", "pip3") or (exe in ("python", "python3") and "pip" in argv):
            return ("python.runtime_install", "Runtime package installation attempted", 0.84)
        return None
    if event_type == "privilege.change":
        return ("privilege.change_attempt", "Privilege change syscall attempted", 0.8)
    if event_type == "sandbox.escape_syscall":
        return ("sandbox.escape_syscall", "Sandbox escape-related syscall attempted", 0.85)
    return None


def legacy_findings(events: list[dict]) -> list[LegacyFinding]:
    """The former analyzer's rules over the normalized events, unchanged.

    Rule ids, titles and confidences are the ones `analyzer.analyze()` produced, because
    the verdict policy and the stored reports read them by name. The harness's own
    process records (`data.harness`, the stage launches the runtime now marks) are
    skipped: none of them is a shell, a downloader or a runtime pip, so this only keeps
    a future harness change from turning into a finding.
    """
    findings: list[LegacyFinding] = []
    for event in events:
        if not isinstance(event, Mapping):
            continue
        data = event.get("data")
        if not isinstance(data, Mapping):
            data = {}
        if event.get("category") == "process" and data.get("harness"):
            continue
        stage = str(event.get("stage") or "unknown")
        rule = _legacy_rule(event.get("type"), stage, data)
        if rule is not None:
            rule_id, title, confidence = rule
            findings.append(LegacyFinding(rule_id, title, confidence, stage, [dict(event)]))
    return findings


def _event_behavior(event: dict) -> str:
    event_type = event.get("type", "unknown")
    detail = event.get("data") or {}
    if detail.get("harness") or detail.get("installer_bin_link") or detail.get("relay"):
        return "harness_behavior"
    if event_type in {"file.write_outside_site", "code.compile"}:
        if detail.get("owner") in {"harness", "build_tool"}:
            return "harness_behavior"
        if detail.get("owner") != "package":
            return "unattributed_behavior"
    if event_type == "code.compile" and str(detail.get("filename") or "").endswith(".py"):
        return "module_load"
    if event_type == "network.sinkholed_request" and detail.get("exfil_pattern_hits"):
        return "exfil_pattern_requests"
    if event_type == "process.sleep":
        try:
            if float(detail.get("duration_s", 0) or 0) >= 60:
                return "long_sleep"
        except (TypeError, ValueError):
            pass
    return _EVENT_BEHAVIORS.get(event_type, "unknown")


def _policy_payload(behavior: str, policy: BehaviorPolicy, *, mapped: bool) -> dict:
    return {
        "version": POLICY_VERSION,
        "scored": False,
        "behavior": behavior,
        "behavior_class": policy.behavior_class.value,
        "review_required": policy.review_required,
        "rationale": policy.rationale,
        "mapped": mapped,
    }


# The Linux runtime says "completed"; the Windows runtime (PyPI/windows) says "succeeded".
# Both mean the stage ran to the end (_STAGE_STATUS_MAP maps them the same way).
_STAGE_DONE = frozenset({"completed", "succeeded"})


def _required_stage_error(report) -> str | None:
    """Reject a nominally completed report when installation never succeeded.

    The runtime uses ``analysis.status=completed`` to mean that the analyzer
    itself finished, even if pip failed. At the pipeline boundary, however,
    such a run did not dynamically exercise the package and must not be
    represented as a successful DAST result.
    """

    install_stages = [stage for stage in report.stages if _base_stage_name(stage.name) == "install"]
    if not install_stages:
        return "pypi analysis produced no install stage"
    # The runtime retries an explicit Python-compatibility failure on another interpreter
    # (upstream adapter), naming those stages `py311:build`, `py311:install`, ... The last
    # attempt is the one that counts; the build that fed it is the one to check.
    install = install_stages[-1]
    final_build = install.name[: -len("install")] + "build"
    if install.status not in _STAGE_DONE or getattr(install, "exit_code", None) != 0:
        detail = install.stderr.strip()[-500:] if install.stderr else "no stderr"
        return f"pypi install stage {install.status}: {detail}"
    for stage in report.stages:
        # The runtime now tries each import candidate as its own stage, named
        # "import:<candidate>", so matching only the bare "import" would leave
        # every import result unchecked.
        if (
            stage.name in {final_build, "import"}
            or stage.name.startswith(("import:", "probe:", "call:"))
        ) and (stage.status not in _STAGE_DONE or getattr(stage, "exit_code", None) != 0):
            # Without the stage's own stderr this reason cannot be acted on: a package
            # whose module raises on import and a sandbox missing a build dependency
            # both arrive as "import:failed", and only the message separates them.
            detail = stage.stderr.strip()[-500:] if getattr(stage, "stderr", None) else "no stderr"
            exit_code = getattr(stage, "exit_code", None)
            return (
                f"pypi execution stage incomplete:{stage.name}:{stage.status}"
                f" exit={exit_code}: {detail}"
            )
    # "import" was one stage; it is now one per candidate ("import:<name>"), so a
    # run that imported successfully under the new naming must not read as a run
    # that never tried to import at all.
    if not any(
        stage.name == "import" or stage.name.startswith("import:") for stage in report.stages
    ):
        return "pypi import stage missing"
    return None


def _repo_root(runtime_root: Path | None = None) -> Path:
    """Walk up from this file until a directory containing both `npm/` and
    `PyPI/` is found -- that's the repo root `PyPI.backend.app` needs on
    `sys.path` to import as a namespace package."""
    configured = runtime_root or (
        Path(value) if (value := os.environ.get("HYENA_DAST_RUNTIME_ROOT")) else None
    )
    if configured is not None:
        resolved = configured.resolve()
        if (resolved / "npm").is_dir() and (resolved / "PyPI").is_dir():
            return resolved
        raise RuntimeError("configured DAST runtime root has no npm/ and PyPI/ directories")
    here = Path(__file__).resolve()
    for candidate in (here, *here.parents):
        if (candidate / "npm").is_dir() and (candidate / "PyPI").is_dir():
            return candidate
    raise RuntimeError("could not locate Dast repo root (expected npm/ and PyPI/ siblings)")


def _import_analyze_package(runtime_root: Path | None = None):
    root = str(_repo_root(runtime_root))
    if root not in sys.path:
        sys.path.insert(0, root)
    from PyPI.backend.app.package import analyze_package  # type: ignore[import-not-found]

    return analyze_package


def _import_analysis_report(runtime_root: Path | None = None):
    """Same sys.path trick as `_import_analyze_package`, for the pure-pydantic report
    schema instead -- lets a caller reconstruct an `AnalysisReport` from JSON (e.g. one
    produced by a *different* process, such as a remote VM's offline analyzer) without
    depending on fastapi/docker/anything else the schema module itself doesn't need."""
    root = str(_repo_root(runtime_root))
    if root not in sys.path:
        sys.path.insert(0, root)
    from PyPI.backend.app.schemas import AnalysisReport  # type: ignore[import-not-found]

    return AnalysisReport


@dataclass(frozen=True)
class _LinuxOnlyRoute:
    """The route taken when classification itself could not run.

    Classification only chooses a runtime. The Linux runtime is the one every PyPI
    package ran on before routing existed, so a classifier that cannot load (no runtime
    tree on this host, a broken import) must not turn every PyPI analysis into a
    failure -- the deployment's DAST-plane guard stops analysis after a run of those.
    """

    reason: str
    target: str = "linux"
    tier: str | None = None
    signal_type: str | None = None

    def as_payload(self) -> dict:
        return {"target": self.target, "tier": self.tier, "reason": self.reason}


def _platform_verdict(
    artifact_path: Path,
    *,
    artifact_name: str | None = None,
    runtime_root: Path | None = None,
):
    """Classify locally supplied artifacts before choosing a sandbox runtime."""
    root = str(_repo_root(runtime_root))
    if root not in sys.path:
        sys.path.insert(0, root)
    from dast_common.platform_target import classify, classify_wheel_name
    from PyPI.backend.app.static_scan import extract_source_tree

    original_name = artifact_name or artifact_path.name
    if tagged := classify_wheel_name(original_name):
        return tagged
    try:
        with tempfile.TemporaryDirectory(prefix="dast-pypi-route-") as temp_dir:
            source_root = extract_source_tree(artifact_path, Path(temp_dir) / "source")
            return classify(original_name, source_root)
    except Exception:
        # The analyzer will produce the authoritative malformed-artifact failure.
        # Routing must not turn a parsing problem into a Windows classification.
        return classify(original_name, None)


def platform_verdict_from_payload(payload: dict, runtime_root: Path | None = None):
    """Rebuild the shared route type from a trusted DAST-host JSON response.

    The representation still lives in ``runtime/dast_common``.  This helper only
    validates and rehydrates it so the analysis plane does not invent a second route
    model when classification runs on the Linux DAST host.
    """

    root = str(_repo_root(runtime_root))
    if root not in sys.path:
        sys.path.insert(0, root)
    from dast_common.platform_target import Evidence, PlatformVerdict

    target = payload.get("target")
    if target not in {"linux", "windows", "both"}:
        raise ValueError(f"invalid remote PyPI platform target: {target!r}")
    raw_evidence = payload.get("evidence") or []
    if not isinstance(raw_evidence, list):
        raise ValueError("remote PyPI platform evidence must be a list")
    evidence = []
    for item in raw_evidence[:10]:
        if not isinstance(item, dict):
            raise ValueError("remote PyPI platform evidence entries must be objects")
        evidence.append(
            Evidence(
                file=str(item.get("file", "")),
                line=int(item.get("line", 0)),
                marker=str(item.get("marker", "")),
                excerpt=str(item.get("excerpt", "")),
            )
        )
    return PlatformVerdict(
        target=target,
        tier=str(payload["tier"]) if payload.get("tier") is not None else None,
        reason=str(payload.get("reason", "")),
        evidence=evidence,
        signal_type=(
            str(payload["signal_type"]) if payload.get("signal_type") is not None else None
        ),
    )


def _analyze_windows_package(
    *,
    artifact_path: Path,
    artifact_id: UUID,
    package_name: str,
    package_version: str | None,
    network: str,
    timeout: int = 540,
    runtime_root: Path | None = None,
):
    """Run a Windows-only artifact in the transient KVM/Sysmon runtime."""
    del timeout  # the local collector owns its per-stage and guest boot caps
    if network != "sinkhole":
        raise RuntimeError("the Windows runtime currently requires network='sinkhole'")

    root = _repo_root(runtime_root)
    root_text = str(root)
    if root_text not in sys.path:
        sys.path.insert(0, root_text)
    from PyPI.windows import analyze as windows_analyzer
    from PyPI.windows import collect as windows_collect

    data_root = Path(os.environ.get("PYPI_WIN_DATA", root / "PyPI" / "data" / "windows")).resolve()
    base_image = Path(
        os.environ.get("PYPI_WIN_BASE", "/var/lib/libvirt/images/dast-win-base.qcow2")
    ).resolve()
    domain = os.environ.get("PYPI_WIN_DOMAIN", "dast-win")
    connect = os.environ.get("LIBVIRT_DEFAULT_URI", "qemu:///system")
    attestation_path = os.environ.get("PYPI_WIN_ATTESTATION")
    controls = (
        json.loads(Path(attestation_path).read_text(encoding="utf-8")) if attestation_path else {}
    )
    analysis_id = str(artifact_id)
    run_dir = data_root / "raw" / analysis_id
    overlay = base_image.parent / "dast-win-overlays" / f"{analysis_id}.qcow2"
    guest_agent = root / "PyPI" / "windows" / "guest_agent.py"

    return windows_analyzer.analyze(
        artifact_path,
        package=package_name,
        version=package_version,
        analysis_id=analysis_id,
        collect=lambda path: windows_collect.from_vm(
            path,
            domain=domain,
            base_image=base_image,
            overlay=overlay,
            controls=controls,
            analysis_id=analysis_id,
            run_dir=run_dir,
            agent_source=guest_agent,
            sysmon_out=run_dir / "sysmon-export.json",
            connect=connect,
            analysis_task=os.environ.get("PYPI_WIN_TASK", r"\Dast\Analyze"),
        ),
    )


_EXCERPT_CHARS = 500
# A process event carries its whole command, and the verdict rules read that command to
# tell a build tool's step from a dropper (hyena_llm.semantic._is_build_tool_step). The raw
# syscall `args` -- the same argv again plus the process environment -- used to come
# first in the dump and push a long `cmake` command past the cut.
_PROCESS_EXCERPT_CHARS = 2000
_PROCESS_LEADING_KEYS = ("comm", "exe", "argv", "cwd")


def _data_excerpt(data: object) -> str:
    if isinstance(data, dict) and "argv" in data:
        ordered = {key: data[key] for key in _PROCESS_LEADING_KEYS if key in data}
        ordered.update((key, value) for key, value in data.items() if key not in ordered)
        return json.dumps(ordered, ensure_ascii=False, default=str)[:_PROCESS_EXCERPT_CHARS]
    return json.dumps(data, ensure_ascii=False, default=str)[:_EXCERPT_CHARS]


def _finding_evidence(event: Mapping[str, Any]) -> Evidence:
    excerpt = _data_excerpt(event.get("data"))
    return Evidence(
        kind=str(event.get("category") or event.get("type") or "unknown"),
        location=f"{event.get('stage', 'unknown')}:{event.get('source', 'unknown')}",
        excerpt=excerpt,
    )


def map_raw_event_to_envelope(
    event: dict, *, artifact_id: UUID, run_id: UUID, producer: ProducerInfo
) -> SignalEnvelope:
    event_type = event.get("type", "unknown")
    category = event.get("category", "unknown")
    behavior = _event_behavior(event)
    policy = policy_for_behavior(behavior)
    policy_payload = _policy_payload(
        behavior,
        policy,
        mapped=event_type in _EVENT_BEHAVIORS or behavior != "unknown",
    )
    excerpt = _data_excerpt(event.get("data"))
    evidence = Evidence(
        kind=category,
        location=f"{event.get('stage', 'unknown')}:{event.get('source', 'unknown')}",
        excerpt=excerpt,
    )
    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=producer,
        signal_type=f"dast.pypi.{category}.{event_type}",
        severity=policy.severity,
        confidence=policy.confidence,
        evidence=[evidence],
        payload_schema=f"hyena.dast.pypi-{category}-{event_type}.v1",
        payload={
            "ecosystem": "pypi",
            "time": event.get("timestamp"),
            "detail": event,
            "severity_policy": policy_payload,
        },
    )


def _fs_diff_events(filesystem_diff: dict) -> list[dict]:
    """Synthesize filesystem.{created,modified,deleted} events from report.filesystem_diff.

    Same recipe PyPI/backend/app/signals.py's build_events_jsonl uses internally -- fs-diff
    entries aren't NormalizedEvents (no gvisor trace point backs a before/after snapshot
    compare), so there is no other way to see file creation or deletion as a raw event.
    """
    return [
        {
            "source": "fs-diff",
            "category": "filesystem",
            "type": f"filesystem.{kind}",
            "stage": "filesystem",
            "data": entry,
        }
        for kind in ("created", "modified", "deleted")
        for entry in filesystem_diff.get(kind, [])
    ]


def _count(value) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _pypi_observation_gaps(summary: dict) -> list[str]:
    # Windows reports channel-specific gaps (for example a silent Sysmon DNS
    # channel) in addition to the coarse observability flag. Preserve both in
    # the final policy roll-up; otherwise a partially blind run can look clean.
    gaps = [str(gap) for gap in (summary.get("observation_gaps") or []) if gap]
    if not summary.get("observability_ok", True):
        gaps.append("observability_failed: pypi_collectors")
    if not summary.get("resource_limits_ok", True):
        gaps.append("resource_limits_unverified")
    if not summary.get("install_succeeded", True):
        gaps.append("install_incomplete")
    if not summary.get("require_or_import_succeeded", True):
        gaps.append("require_or_import_incomplete")
    return list(dict.fromkeys(gaps))


def _summary_rollup(summary: dict, finding_rule_ids: tuple[str, ...] = ()) -> Rollup:
    counts = summary.get("counts") or {}
    behavior_counts: dict[str, int] = {}
    for source_name, behavior in _SUMMARY_BEHAVIORS.items():
        behavior_counts[behavior] = behavior_counts.get(behavior, 0) + _count(
            counts.get(source_name)
        )

    # Findings can carry behavior that has no summary counter (runtime pip,
    # restricted network). max() avoids counting the same observed event twice
    # when both the rich summary and finding list describe it.
    finding_counts = Counter(
        behavior
        for rule_id in finding_rule_ids
        if (behavior := _FINDING_BEHAVIORS.get(rule_id)) is not None
    )
    for behavior, count in finding_counts.items():
        behavior_counts[behavior] = max(behavior_counts.get(behavior, 0), count)

    behaviors = [
        ObservedBehavior(
            behavior=behavior,
            policy=policy_for_behavior(behavior),
            count=count,
        )
        for behavior, count in behavior_counts.items()
    ]

    # PyPI's current correlation builder verifies time order but not a common
    # acting process, so its chains remain unverified evidence. If the extractor
    # later emits verified_correlation_chains, the exact same npm promotion rule
    # applies automatically.
    total_chains = _count(counts.get("correlation_chains"))
    verified_chains = min(total_chains, _count(counts.get("verified_correlation_chains")))
    sensitive_data = sum(
        behavior_counts.get(name, 0) for name in ("sensitive_path_hits", "exfil_pattern_requests")
    )
    if verified_chains:
        chain_behavior = "verified_exfil_chain" if sensitive_data else "verified_behavior_chain"
        behaviors.append(
            ObservedBehavior(
                behavior=chain_behavior,
                policy=policy_for_behavior(chain_behavior),
                count=verified_chains,
            )
        )
    if total_chains > verified_chains:
        behaviors.append(
            ObservedBehavior(
                behavior="unverified_behavior_chain",
                policy=policy_for_behavior("unverified_behavior_chain"),
                count=total_chains - verified_chains,
                verified=False,
            )
        )
    return roll_up(behaviors, observation_gaps=_pypi_observation_gaps(summary))


# The analyzer's curated rule matches stay in the bundle (upstream dropped them):
# the verdict policy reads `file.sensitive_read` and `process.shell_or_downloader` by name
# (DAST_OBSERVED_SENSITIVE_READ_TO_NETWORK, DAST_OBSERVED_BUILD_SHELL_OR_DOWNLOADER).
def map_finding_to_envelope(
    finding: LegacyFinding, *, artifact_id: UUID, run_id: UUID, producer: ProducerInfo
) -> SignalEnvelope:
    behavior = _FINDING_BEHAVIORS.get(finding.rule_id, "unknown")
    policy = policy_for_behavior(behavior)
    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=producer,
        signal_type=finding.rule_id,
        severity=policy.severity,
        confidence=finding.confidence,
        evidence=[_finding_evidence(event) for event in finding.evidence],
        payload_schema="hyena.dast.pypi-finding.v1",
        payload={
            "ecosystem": "pypi",
            "rule_id": finding.rule_id,
            "title": finding.title,
            "stage": finding.stage,
            "repeat_count": finding.repeat_count,
            "severity_policy": _policy_payload(
                behavior, policy, mapped=finding.rule_id in _FINDING_BEHAVIORS
            ),
        },
    )


def map_summary_to_envelope(
    summary: dict,
    *,
    artifact_id: UUID,
    run_id: UUID,
    producer: ProducerInfo,
    finding_rule_ids: tuple[str, ...] = (),
) -> SignalEnvelope:
    rollup = _summary_rollup(summary, finding_rule_ids)
    factual_summary = {
        key: value for key, value in summary.items() if key not in {"risk_score", "severity"}
    }
    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=producer,
        signal_type="dast-summary",
        severity=rollup.severity,
        confidence=_SUMMARY_CONFIDENCE,
        evidence=[],
        payload_schema="hyena.dast.pypi-summary.v2",
        payload={
            "ecosystem": "pypi",
            "severity_policy": rollup.as_payload(),
            "review_required": rollup.review_status is ReviewStatus.REVIEW_REQUIRED,
            **factual_summary,
        },
    )


_STAGE_STATUS_MAP = {
    "completed": StepStatus.SUCCEEDED,
    "succeeded": StepStatus.SUCCEEDED,
    "skipped": StepStatus.SKIPPED,
    "failed": StepStatus.FAILED,
    "timeout": StepStatus.TIMEOUT,
}


def _stage_name(stage) -> str:
    return getattr(stage, "name", None) or "unknown"


_PYTHON_RETRY_PREFIX = re.compile(r"^py[0-9]+:")


def _base_stage_name(name: str) -> str:
    """`py311:install` -> `install`: a retried interpreter's stage is still that stage."""
    return _PYTHON_RETRY_PREFIX.sub("", name, count=1)


def _stage_status_str(stage) -> str:
    return getattr(stage, "status", None) or "failed"


def _classify_pypi_stage_reason(
    stage_name: str, status_str: str, dist_info_present: bool | None
) -> FailureReasonCode | None:
    if status_str not in ("failed", "timeout"):
        return None
    stage_name = _base_stage_name(stage_name)
    if status_str == "timeout":
        if stage_name in ("build", "build_retry", "install", "dependency_install"):
            return FailureReasonCode.INSTALL_TIMEOUT
        return FailureReasonCode.RUNTIME_TIMEOUT
    if stage_name in ("resolve", "download"):
        return FailureReasonCode.DEPENDENCY_UNAVAILABLE
    if stage_name in ("build", "build_retry"):
        return FailureReasonCode.BUILD_DEPENDENCY_MISSING
    if stage_name == "dependency_install":
        return FailureReasonCode.DEPENDENCY_UNAVAILABLE
    if stage_name == "install":
        if dist_info_present is False:
            return FailureReasonCode.PACKAGE_METADATA_INVALID
        return FailureReasonCode.DEPENDENCY_UNAVAILABLE
    if stage_name.startswith("import:"):
        return FailureReasonCode.IMPORT_NAME_UNRESOLVED
    return FailureReasonCode.RUNTIME_TIMEOUT


def _build_pypi_stage_attempts(stages: list, dist_info_present: bool | None) -> list[StageAttempt]:
    attempts = []
    for stage in stages:
        name = _stage_name(stage)
        status_str = _stage_status_str(stage)
        status = _STAGE_STATUS_MAP.get(status_str, StepStatus.FAILED)
        reason = None
        if status_str not in ("completed", "succeeded", "skipped"):
            reason = _classify_pypi_stage_reason(name, status_str, dist_info_present)
        attempts.append(
            StageAttempt(
                name=name,
                status=status,
                started_at=getattr(stage, "started_at", None) or None,
                ended_at=getattr(stage, "finished_at", None) or None,
                exit_code=getattr(stage, "exit_code", None),
                reason_code=reason,
                evidence_preserved=True,
            )
        )
    return attempts


def _entry_point_kind_for_pypi(analysis: dict, stages: list) -> EntryPointKind:
    if analysis.get("import_module"):
        return EntryPointKind.IMPORT_CANDIDATE
    probe_ran = any(
        _stage_name(s).startswith("probe:") and _stage_status_str(s) in ("completed", "succeeded")
        for s in stages
    )
    return EntryPointKind.CONSOLE_SCRIPT if probe_ran else EntryPointKind.NONE


def _fallback_info_for_pypi(analysis: dict) -> tuple[bool, list[str]]:
    """A "fallback" here means the import that worked was the *last-resort*
    normalized-distribution-name guess, not one of the more authoritative
    candidates (top_level.txt / actual installed modules) -- see
    package.py's resolve_import_candidates."""
    candidates = analysis.get("import_candidates") or []
    module = analysis.get("import_module")
    if module and len(candidates) > 1 and module == candidates[-1]:
        return True, [module]
    return False, []


def _parseable_datetime(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return False
    return True


def _event_time_bounds(events: list[dict]) -> tuple[datetime | None, datetime | None]:
    raw_times = (e.get("timestamp") for e in events)
    times = sorted(t for t in raw_times if isinstance(t, str) and _parseable_datetime(t))
    # Parsed here rather than handed to the model as text: the contract field is a
    # datetime, and letting pydantic coerce a string means the type only lines up
    # at runtime.
    if not times:
        return (None, None)
    return (datetime.fromisoformat(times[0]), datetime.fromisoformat(times[-1]))


def _pypi_observability_ok(report) -> bool:
    """gVisor's remote collector is what backs almost every process/file
    signal PyPI's analyzer produces (see collectors.GvisorRemoteCollector) --
    unlike npm's single-point-of-failure sandbox, PyPI still gets real
    (if reduced) evidence from pcap/fs-diff/sinkhole alone, so this
    deliberately doesn't fail the whole run closed like npm's OBS_FLAG does;
    it only records the degradation honestly (see package.py's own
    `gvisor_status` string) so a PARTIAL/SUCCEEDED verdict downstream can
    weigh "we watched everything" against "we only watched the network"."""
    status = getattr(report, "collector_status", None) or {}
    sandbox = getattr(report, "sandbox", None) or {}
    runtime = sandbox.get("runtime") if isinstance(sandbox, dict) else None
    if runtime == "kvm+sysmon":
        return sandbox.get("observability_ok") is True
    gvisor_status = status.get("gvisor") if isinstance(status, dict) else None
    # Accept the old prefix when adapting a stored report written before the remote-sink migration.
    active_prefixes = ("remote collector active", "strace collector active")
    return bool(gvisor_status) and str(gvisor_status).startswith(active_prefixes)


def _pypi_dependency_request(report, analysis: dict) -> DependencyRequest | None:
    package = getattr(report, "package", None) or {}
    name = package.get("name") if isinstance(package, dict) else getattr(package, "name", None)
    if not name:
        return None
    if isinstance(package, dict):
        version = package.get("version")
    else:
        version = getattr(package, "version", None)
    resolved = bool(analysis.get("install_succeeded"))
    return DependencyRequest(name=name, version=version, registry="pypi", resolved=resolved)


def _pypi_call_coverage(analysis: dict) -> CallCoverage | None:
    """See _npm_call_coverage: None means the run did not measure coverage."""
    coverage = analysis.get("call_coverage")
    if not coverage:
        return None
    outcomes = coverage.get("outcomes") or {}
    sweep = analysis.get("import_sweep") or {}
    return CallCoverage(
        modules_enumerated=len(analysis.get("import_sweep_modules") or []),
        modules_loaded=sweep.get("loaded", 0),
        call_candidates=coverage.get("total", 0),
        calls_completed=outcomes.get("returned", 0),
        calls_exception=outcomes.get("exception", 0),
        calls_type_error=(coverage.get("error_types") or {}).get("TypeError", 0),
        calls_rejected=outcomes.get("rejected", 0),
        calls_timeout=outcomes.get("timeout", 0),
    )


def ioc_grade(ioc: dict) -> tuple[SignalSeverity, float, dict]:
    """The grade one attempted destination carries, from this adapter's own policies.

    A pattern match is the existing review item; a destination on its own is the
    existing observation -- the same facts the event signals already grade.
    """
    name = "exfil_pattern_requests" if ioc.get("sensitive_pattern_hits") else "sinkholed_request"
    policy = _BEHAVIOR_POLICIES[name]
    return (
        policy.severity,
        policy.confidence,
        {
            "version": POLICY_VERSION,
            "scored": False,
            "behavior_class": policy.behavior_class.value,
            "review_required": policy.review_required,
            "rationale": policy.rationale,
            "mapped": True,
        },
    )


def build_pypi_execution_report(report, analysis: dict, raw_events: list[dict]) -> ExecutionReport:
    stages = getattr(report, "stages", None) or []
    dist_info_present = analysis.get("dist_info_present")
    fallback_used, fallback_loaded = _fallback_info_for_pypi(analysis)
    first_event_at, last_event_at = _event_time_bounds(raw_events)
    sandbox = getattr(report, "sandbox", None) or {}
    if isinstance(sandbox, dict):
        network_mode = sandbox.get("network_mode")
        limits_verified = sandbox.get("resource_limits_verified", True)
    else:
        network_mode = getattr(sandbox, "network_mode", None)
        limits_verified = getattr(sandbox, "resource_limits_verified", True)
    # Mirrors npm_adapter.build_npm_execution_report's network_sinkholed: whether the
    # sinkhole actually caught something, not just whether network_mode was configured
    # as "sinkhole" -- a run that never made a network call would otherwise report
    # network_sinkholed=True on network_mode alone, unlike npm's actually-observed check.
    summary = (getattr(report, "signals", None) or {}).get("summary", {})
    counts = summary.get("counts", {})
    rationale = None
    if analysis.get("import_module"):
        candidates = analysis.get("import_candidates")
        rationale = f"imported as {analysis['import_module']!r} (candidates tried: {candidates})"
    return ExecutionReport(
        stages=_build_pypi_stage_attempts(stages, dist_info_present),
        entry_point_kind=_entry_point_kind_for_pypi(analysis, stages),
        entry_point_path=analysis.get("import_module"),
        entry_point_rationale=rationale,
        fallback_used=fallback_used,
        fallback_loaded=fallback_loaded,
        install_succeeded=analysis.get("install_succeeded"),
        import_or_require_succeeded=bool(
            analysis.get("import_module") or analysis.get("import_or_require_succeeded")
        ),
        first_event_at=first_event_at,
        last_event_at=last_event_at,
        evidence_preserved_on_timeout=True,
        network_blocked=network_mode in ("disabled", "restricted"),
        network_sinkholed=counts.get("sinkholed_requests", 0) > 0,
        observability_ok=_pypi_observability_ok(report),
        # package.py carries the answer of check_runtime() as is (the
        # verify_resource_limits()
        # probe inside it decides sandbox_ready). Old reports without this key keep the
        # contract's default, so "not checked" is not read as "failed".
        resource_limits_verified=bool(limits_verified),
        distribution_kind=analysis.get("distribution_type"),
        dependency_requests=[dep] if (dep := _pypi_dependency_request(report, analysis)) else [],
        remote_payload_attempts=remote_payload_attempts(summary.get("network_iocs")),
        call_coverage=_pypi_call_coverage(analysis),
    )


_PypiOutcome = tuple[StageOutcome, "str | None", "FailureReasonCode | None"]


def _decide_pypi_outcome(report, analysis: dict) -> _PypiOutcome:
    if analysis.get("status") not in ("completed", "partial"):
        errors = getattr(report, "errors", None) or []
        reason = None
        if any("sandbox unavailable" in e for e in errors):
            reason = FailureReasonCode.SANDBOX_START_FAILED
        return StageOutcome.FAILED, "; ".join(errors) or "pypi analysis did not complete", reason

    install_ok = bool(analysis.get("install_succeeded"))
    import_ok = bool(analysis.get("import_module") or analysis.get("import_or_require_succeeded"))
    if install_ok and import_ok:
        return StageOutcome.SUCCEEDED, None, None

    stages = getattr(report, "stages", None) or []
    dist_info_present = analysis.get("dist_info_present")
    reason: FailureReasonCode | None = None
    for stage in stages:
        status_str = _stage_status_str(stage)
        if status_str in ("failed", "timeout"):
            reason = _classify_pypi_stage_reason(_stage_name(stage), status_str, dist_info_present)
            if not install_ok and _base_stage_name(_stage_name(stage)) in (
                "resolve",
                "download",
                "build",
                "build_retry",
                "install",
            ):
                break
            if install_ok and not import_ok and _stage_name(stage).startswith("import:"):
                break

    any_completed = any(_stage_status_str(s) in ("completed", "succeeded") for s in stages)
    evidence_exists = install_ok or import_ok or any_completed
    if evidence_exists:
        detail = "execution did not fully complete -- see execution.stages for what ran and why not"
        return StageOutcome.PARTIAL, detail, reason
    fallback_reason = reason or FailureReasonCode.IMPORT_NAME_UNRESOLVED
    return StageOutcome.FAILED, "no stage produced usable evidence", fallback_reason


def _pypi_failure_reason_code(failures: list[str]) -> FailureReasonCode:
    """The code for a run whose stages gave none: install and import both worked
    and the shortfall is elsewhere. A runtime error outranks lost telemetry."""
    if all(failure.startswith("pypi_telemetry_incomplete") for failure in failures):
        return FailureReasonCode.OBSERVABILITY_FAILED
    return FailureReasonCode.RUNNER_FAILED


# PyPI/backend/app/schemas.py AnalysisReport.schema_version values this adapter reads. The
# Windows runtime builds the same AnalysisReport (PyPI/windows/analyze.py), so one set covers both.
_SUPPORTED_REPORT_SCHEMAS = frozenset({"2.0"})


def _report_to_signal_bundle(report, *, artifact_id: UUID, producer: ProducerInfo) -> SignalBundle:
    """Map one OS-specific AnalysisReport into the common contract."""
    # A report shape this adapter was not written for is refused, not read loosely.
    # 2.0 dropped `findings`/`behavior_chains`/`summary.risk_score`, and a consumer
    # keyed on finding rule ids simply went quiet -- no error, no finding. See
    # PyPI/README.md "Report 2.0" for what replaced each field.
    schema_version = getattr(report, "schema_version", None)
    if schema_version not in _SUPPORTED_REPORT_SCHEMAS:
        return SignalBundle(
            artifact_id=artifact_id,
            producer=producer,
            outcome=StageOutcome.FAILED,
            error=f"unsupported PyPI report schema_version {schema_version!r}; "
            f"this adapter reads {', '.join(sorted(_SUPPORTED_REPORT_SCHEMAS))}",
            reason_code=FailureReasonCode.ADAPTER_FAILED,
        )

    analysis = getattr(report, "analysis", None) or {}
    # No early return on an incomplete analysis. A run that did not complete
    # has still usually observed something -- a setup.py that exfiltrates and
    # then dies before pip can write metadata is the ordinary malicious case --
    # and returning here threw all of it away. The failures are collected
    # instead and travel with the bundle.
    failures: list[str] = []
    if analysis.get("status") != "completed":
        failures.append("pypi analysis did not complete")
    if stage_error := _required_stage_error(report):
        failures.append(stage_error)
    if errors := list(getattr(report, "errors", None) or []):
        # What the runtime actually said, not just that it said something. A
        # report whose only clue was "reported analysis errors" made every
        # runtime failure look alike.
        failures.append("pypi runtime reported: " + "; ".join(str(e) for e in errors))
    execution_status = "failed" if failures else "completed"
    collectors = dict(getattr(report, "collector_status", None) or {})
    sandbox = getattr(report, "sandbox", None) or {}
    runtime = (
        sandbox.get("runtime") if isinstance(sandbox, dict) else getattr(sandbox, "runtime", None)
    )
    if runtime == "kvm+sysmon":
        # The Windows guest has no packet capture; Sysmon and the sinkhole are its
        # network channels, and the guest reports their health as observability_ok.
        observation_complete = _pypi_observability_ok(report)
        if not observation_complete:
            failures.append("pypi_telemetry_incomplete:windows_observability")
    else:
        pcap_status = str(collectors.get("pcap", "missing"))
        observation_complete = pcap_status.startswith("success (")
        if not observation_complete:
            failures.append(f"pypi_telemetry_incomplete:pcap:{pcap_status}")
    stages = list(getattr(report, "stages", None) or [])
    summary = {
        **(getattr(report, "summary", None) or {}),
        "execution_status": execution_status,
        "observation_status": "complete" if observation_complete else "partial",
        "collector_status": collectors,
        "duration_seconds": analysis.get("duration_seconds"),
        "stages": [
            {
                "name": stage.name,
                "status": stage.status,
                "exit_code": getattr(stage, "exit_code", None),
                "duration_seconds": getattr(stage, "duration_seconds", None),
            }
            for stage in stages
        ],
    }

    run_uuid = uuid4()
    # Raw events come from report.behavior and the fs-diff: the signal types they
    # produce (dast.pypi.<category>.<type>) are what the verdict policy reads.
    # report.signals["events"] feeds legacy_findings (below) and the runtime's own
    # summary. Harness process records stay in: they are graded
    # harness_behavior, and downstream attributes same-pid records to the harness by them.
    behavior = getattr(report, "behavior", {}) or {}
    raw_events = [
        event
        for key in _BEHAVIOR_EVENT_KEYS
        for event in behavior.get(key, [])
        if "type" in event  # drops the pcap-flow-shaped entries mixed into "dns" (see above)
    ]
    raw_events += _fs_diff_events(getattr(report, "filesystem_diff", {}) or {})
    extracted_signals = getattr(report, "signals", {}) or {}
    findings = legacy_findings(extracted_signals.get("events") or [])
    signals = [
        map_raw_event_to_envelope(
            event, artifact_id=artifact_id, run_id=run_uuid, producer=producer
        )
        for event in raw_events
    ] + [
        map_finding_to_envelope(
            finding, artifact_id=artifact_id, run_id=run_uuid, producer=producer
        )
        for finding in findings
    ]
    # report.summary carries run-level operational counts; report.signals["summary"] is
    # signals.py's build_summary() -- the counts+notable digest npm's own summary envelope
    # already carries (see npm_adapter.map_summary_to_envelope). Merge both in so the pypi
    # rollup has the same category coverage.
    rich_summary = extracted_signals.get("summary") or {}
    limits_verified = (
        sandbox.get("resource_limits_verified", True)
        if isinstance(sandbox, dict)
        else getattr(sandbox, "resource_limits_verified", True)
    )
    summary_envelope = map_summary_to_envelope(
        # build_extra_requires: modules our build retry added to the sdist's build requirements,
        # so downstream can tell the package's own build from one we helped along.
        {
            **rich_summary,
            **summary,
            "build_extra_requires": analysis.get("build_extra_requires") or [],
            "observability_ok": _pypi_observability_ok(report),
            "resource_limits_ok": bool(limits_verified),
            "install_succeeded": bool(analysis.get("install_succeeded")),
            "require_or_import_succeeded": bool(
                analysis.get("import_module") or analysis.get("import_or_require_succeeded")
            ),
            "observation_gaps": analysis.get("observation_gaps") or [],
        },
        artifact_id=artifact_id,
        run_id=run_uuid,
        producer=producer,
        finding_rule_ids=tuple(finding.rule_id for finding in findings),
    )
    try:
        details_snapshot = pypi_details_snapshot(report, artifact_id, run_uuid)
    except Exception as exc:
        analysis_id = getattr(report, "analysis_id", None)
        details_snapshot = bounded_dast_snapshot(
            artifact_id=artifact_id,
            ecosystem=Ecosystem.PYPI,
            source_run_id=str(analysis_id) if analysis_id is not None else None,
            bundle_run_id=run_uuid,
            sections={},
            unavailable={
                section: f"PyPI detail snapshot unavailable ({type(exc).__name__})"
                for section in DAST_DETAIL_SECTIONS
            },
        )
    summary_envelope.payload[DAST_DETAILS_KEY] = details_snapshot.model_dump(mode="json")
    signals.append(summary_envelope)
    # The destinations as signals, not only as execution.remote_payload_attempts --
    # see hyena_dast.network_iocs for why the execution report alone reaches no reader.
    signals.extend(
        network_ioc_signals(
            rich_summary.get("network_iocs"),
            ecosystem="pypi",
            artifact_id=artifact_id,
            run_id=run_uuid,
            producer=producer,
            grade=ioc_grade,
        )
    )
    # Execution completeness and observation completeness are separate questions,
    # and neither one alone makes a run unusable:
    #  - a run that produced findings observed real behavior even when a later
    #    stage failed (a malicious setup.py that exfiltrates and then dies before
    #    pip can write metadata is the ordinary case, not an unusable run);
    #  - a run whose stages all completed is still a real run when packet capture
    #    only parsed part of the traffic -- what it saw stands, what it missed is
    #    unknown, and "unknown" is not "nothing happened".
    # FAILED stays for a run that neither completed nor observed anything. The
    # failure list travels with the bundle either way, so nothing is hidden.
    # A completed install_fallback means pip refused the package but its setup.py's
    # install path still ran, under the same instrumentation -- which is the behavior
    # the run exists to observe (see the runtime's package.py).
    fallback_ran = any(
        stage.name == "install_fallback"
        and stage.status in _STAGE_DONE
        and getattr(stage, "exit_code", None) == 0
        for stage in stages
    )
    # Behavior the collectors recorded counts as observation, not only the findings
    # derived from it. An install that ran and an import that then crashed still
    # produced process, file and connection events, and calling that run FAILED threw
    # away what it saw -- some PyPI packages landed there.
    observed_behavior = bool(raw_events)
    # A stage that completed is evidence too. An install that ran and an import
    # that then failed is a run that executed the package -- calling that FAILED
    # discards what the install did, which is where install-hook payloads live.
    any_stage_completed = any(stage.status in _STAGE_DONE for stage in stages)
    if not failures:
        outcome = StageOutcome.SUCCEEDED
    elif (
        findings
        or observed_behavior
        or execution_status == "completed"
        or fallback_ran
        or any_stage_completed
    ):
        outcome = StageOutcome.PARTIAL
    else:
        outcome = StageOutcome.FAILED
    # The classification above decides SUCCEEDED/PARTIAL/FAILED from what was
    # actually observed. Only the machine-readable reason and the execution
    # report are taken from the upstream decision: those say *why* and *how
    # far*, not whether the run is usable.
    _, _, reason_code = _decide_pypi_outcome(report, analysis)
    if failures and reason_code is None:
        reason_code = _pypi_failure_reason_code(failures)
    execution = build_pypi_execution_report(report, analysis, raw_events)
    return SignalBundle(
        run_id=run_uuid,
        artifact_id=artifact_id,
        producer=producer,
        outcome=outcome,
        error="; ".join(failures) if failures else None,
        reason_code=reason_code if failures else None,
        execution=execution,
        signals=signals,
    )


def _route_payload(route) -> dict:
    if hasattr(route, "as_payload"):
        return route.as_payload()
    return {
        "target": route.target,
        "tier": getattr(route, "tier", None),
        "reason": getattr(route, "reason", ""),
        "signal_type": getattr(route, "signal_type", None),
        "evidence": [],
    }


@dataclass(frozen=True)
class _PlatformRun:
    platform: str
    bundle: SignalBundle
    executed: bool
    observation_gaps: tuple[str, ...] = ()


def _routing_signal(
    *,
    route,
    artifact_id: UUID,
    run_id: UUID,
    producer: ProducerInfo,
    attempted_platforms: list[str],
    executed_platforms: list[str],
    observation_gaps: list[str],
    skipped_platforms: dict[str, str] | None = None,
) -> SignalEnvelope:
    payload = _route_payload(route)
    payload.update(
        {
            "attempted_platforms": attempted_platforms,
            "executed_platforms": executed_platforms,
            "skipped_platforms": skipped_platforms or {},
            "observation_gaps": observation_gaps,
        }
    )
    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=producer,
        signal_type="dast.pypi.runtime-routing",
        severity=SignalSeverity.INFO,
        confidence=1.0,
        evidence=[],
        payload_schema="hyena.dast.pypi-runtime-routing.v1",
        payload=payload,
    )


def _with_route(
    run: _PlatformRun,
    *,
    route,
    skipped_platforms: dict[str, str] | None = None,
) -> SignalBundle:
    bundle = run.bundle
    routing = _routing_signal(
        route=route,
        artifact_id=bundle.artifact_id,
        run_id=bundle.run_id,
        producer=bundle.producer,
        attempted_platforms=[run.platform],
        executed_platforms=[run.platform] if run.executed else [],
        observation_gaps=list(run.observation_gaps),
        skipped_platforms=skipped_platforms,
    )
    # First, not last: readers (and the tests) take the run summary from the end.
    return bundle.model_copy(update={"signals": [routing, *bundle.signals]})


def _windows_runtime_disabled_bundle(
    *,
    route,
    artifact_id: UUID,
    producer: ProducerInfo,
) -> SignalBundle:
    run_id = uuid4()
    message = "Windows runtime disabled by PYPI_WINDOWS_RUNTIME_ENABLED"
    routing = _routing_signal(
        route=route,
        artifact_id=artifact_id,
        run_id=run_id,
        producer=producer,
        attempted_platforms=[],
        executed_platforms=[],
        observation_gaps=[],
        skipped_platforms={"windows": "feature_disabled"},
    )
    return SignalBundle(
        run_id=run_id,
        artifact_id=artifact_id,
        producer=producer,
        outcome=StageOutcome.UNSUPPORTED,
        error=message,
        signals=[routing],
    )


def _analyze_on_platform(
    platform: str,
    *,
    artifact_path: Path,
    artifact_id: UUID,
    package_name: str,
    package_version: str | None,
    network: str,
    timeout: int,
    producer: ProducerInfo,
    runtime_root: Path | None = None,
    analyzer: Callable[..., Any] | None = None,
    windows_analyzer: Callable[..., Any] | None = None,
) -> _PlatformRun:
    try:
        if platform == "windows":
            call = windows_analyzer or _analyze_windows_package
            report = call(
                artifact_path=artifact_path,
                artifact_id=artifact_id,
                package_name=package_name,
                package_version=package_version,
                network=network,
                timeout=timeout,
                runtime_root=runtime_root,
            )
        else:
            # The deployment runs the Linux half on the sandbox VM through an injected
            # analyzer (multipass_pypi_executor); the local import is for a host that is
            # itself the sandbox. offline=True: the artifact is the one we collected.
            call = analyzer or _import_analyze_package(runtime_root)
            report = call(
                package=package_name,
                version=package_version,
                local_artifact=artifact_path,
                network=network,
                timeout=timeout,
                offline=True,
            )
        bundle = _report_to_signal_bundle(report, artifact_id=artifact_id, producer=producer)
        analysis = getattr(report, "analysis", None) or {}
        gaps = tuple(str(gap) for gap in analysis.get("observation_gaps") or [])
        return _PlatformRun(platform, bundle, True, gaps)
    except Exception as exc:  # keep the other half of a dual-platform run usable
        return _PlatformRun(
            platform,
            SignalBundle(
                artifact_id=artifact_id,
                producer=producer,
                outcome=StageOutcome.FAILED,
                error=f"{platform} pypi analyzer raised: {exc}",
                reason_code=FailureReasonCode.RUNNER_FAILED,
                execution=ExecutionReport(
                    observability_ok=False,
                    resource_limits_verified=False,
                ),
            ),
            False,
            ("analyzer failed before an AnalysisReport was produced",),
        )


def _sum_counts(summaries: list[dict]) -> dict[str, int]:
    names = {name for summary in summaries for name in (summary.get("counts") or {})}
    return {
        name: sum(_count((summary.get("counts") or {}).get(name)) for summary in summaries)
        for name in sorted(names)
    }


def _merge_call_coverage(reports: list[ExecutionReport]) -> CallCoverage | None:
    rows = [report.call_coverage for report in reports if report.call_coverage is not None]
    if not rows:
        return None
    fields = CallCoverage.model_fields
    return CallCoverage.model_validate(
        {
            name: sum(getattr(row, name) for row in rows)
            for name in fields
            if name != "schema_version"
        }
    )


def _merge_platform_bundles(
    runs: list[_PlatformRun],
    *,
    artifact_id: UUID,
    producer: ProducerInfo,
    route,
) -> SignalBundle:
    """Merge Linux and Windows evidence without dropping a failed half."""
    run_id = uuid4()
    output_signals: list[SignalEnvelope] = []
    summary_payloads: list[tuple[str, dict]] = []
    executions: list[tuple[str, ExecutionReport]] = []

    for run in runs:
        platform, bundle = run.platform, run.bundle
        if bundle.execution is not None:
            executions.append((platform, bundle.execution))
        for signal in bundle.signals:
            payload = dict(signal.payload)
            payload["execution_platform"] = platform
            if signal.signal_type == "dast-summary":
                summary_payloads.append((platform, payload))
                continue
            output_signals.append(signal.model_copy(update={"run_id": run_id, "payload": payload}))

    raw_summaries = [payload for _, payload in summary_payloads]
    if raw_summaries:
        notable = list(
            dict.fromkeys(
                str(item) for summary in raw_summaries for item in summary.get("notable") or []
            )
        )
        gaps = list(
            dict.fromkeys(f"{run.platform}: {gap}" for run in runs for gap in run.observation_gaps)
        )
        gaps.extend(
            f"{run.platform} analysis incomplete: {run.bundle.error or run.bundle.outcome.value}"
            for run in runs
            if run.bundle.outcome is not StageOutcome.SUCCEEDED
        )
        gaps = list(dict.fromkeys(gaps))
        execution_rows = [run.bundle.execution for run in runs if run.bundle.execution is not None]
        combined_summary = {
            "counts": _sum_counts(raw_summaries),
            "notable": notable,
            "observation_gaps": gaps,
            "observability_ok": bool(execution_rows)
            and all(report.observability_ok for report in execution_rows),
            "resource_limits_ok": bool(execution_rows)
            and all(report.resource_limits_verified for report in execution_rows),
            "install_succeeded": bool(execution_rows)
            and all(report.install_succeeded is True for report in execution_rows),
            "require_or_import_succeeded": bool(execution_rows)
            and all(report.import_or_require_succeeded is True for report in execution_rows),
            "build_extra_requires": list(
                dict.fromkeys(
                    str(item)
                    for summary in raw_summaries
                    for item in summary.get("build_extra_requires") or []
                )
            ),
            "platform_summaries": {platform: payload for platform, payload in summary_payloads},
        }
        for name in ("process_events", "file_events", "network_events", "dns_queries"):
            combined_summary[name] = sum(_count(s.get(name)) for s in raw_summaries)
        output_signals.append(
            map_summary_to_envelope(
                combined_summary,
                artifact_id=artifact_id,
                run_id=run_id,
                producer=producer,
            )
        )

    reports = [report for _, report in executions]
    stages = [
        stage.model_copy(update={"name": f"{platform}:{stage.name}"})
        for platform, report in executions
        for stage in report.stages
    ]
    first_times = [report.first_event_at for report in reports if report.first_event_at is not None]
    last_times = [report.last_event_at for report in reports if report.last_event_at is not None]
    dependencies = []
    seen_dependencies = set()
    for report in reports:
        for dependency in report.dependency_requests:
            key = (dependency.name, dependency.version, dependency.registry, dependency.resolved)
            if key not in seen_dependencies:
                seen_dependencies.add(key)
                dependencies.append(dependency)

    execution = ExecutionReport(
        stages=stages,
        install_succeeded=bool(reports) and all(r.install_succeeded is True for r in reports),
        import_or_require_succeeded=bool(reports)
        and all(r.import_or_require_succeeded is True for r in reports),
        first_event_at=min(first_times) if first_times else None,
        last_event_at=max(last_times) if last_times else None,
        evidence_preserved_on_timeout=all(r.evidence_preserved_on_timeout for r in reports),
        network_blocked=bool(reports) and all(r.network_blocked for r in reports),
        network_sinkholed=any(r.network_sinkholed for r in reports),
        observability_ok=bool(reports) and all(r.observability_ok for r in reports),
        resource_limits_verified=bool(reports) and all(r.resource_limits_verified for r in reports),
        distribution_kind=(reports[0].distribution_kind if reports else None),
        dependency_requests=dependencies,
        remote_payload_attempts=[
            attempt for report in reports for attempt in report.remote_payload_attempts
        ],
        call_coverage=_merge_call_coverage(reports),
    )

    outcomes = [run.bundle.outcome for run in runs]
    if outcomes and all(outcome is StageOutcome.SUCCEEDED for outcome in outcomes):
        outcome = StageOutcome.SUCCEEDED
        error = None
    elif any(
        run.bundle.outcome in (StageOutcome.SUCCEEDED, StageOutcome.PARTIAL) or run.bundle.signals
        for run in runs
    ):
        outcome = StageOutcome.PARTIAL
        failures = [
            f"{run.platform}: {run.bundle.error or run.bundle.outcome.value}"
            for run in runs
            if run.bundle.outcome is not StageOutcome.SUCCEEDED
        ]
        error = "; ".join(failures) or "one or more platform analyses were incomplete"
    else:
        outcome = StageOutcome.FAILED
        error = "; ".join(
            f"{run.platform}: {run.bundle.error or run.bundle.outcome.value}" for run in runs
        )
    reason_code = next((run.bundle.reason_code for run in runs if run.bundle.reason_code), None)
    routing_gaps = list(
        dict.fromkeys(f"{run.platform}: {gap}" for run in runs for gap in run.observation_gaps)
    )
    output_signals.append(
        _routing_signal(
            route=route,
            artifact_id=artifact_id,
            run_id=run_id,
            producer=producer,
            attempted_platforms=[run.platform for run in runs],
            executed_platforms=[run.platform for run in runs if run.executed],
            observation_gaps=routing_gaps,
        )
    )
    return SignalBundle(
        run_id=run_id,
        artifact_id=artifact_id,
        producer=producer,
        outcome=outcome,
        error=error,
        reason_code=reason_code,
        execution=execution,
        signals=output_signals,
    )


def build_pypi_signal_bundle(
    *,
    artifact_path: Path,
    artifact_id: UUID,
    package_name: str,
    package_version: str | None,
    artifact_filename: str | None = None,
    network: str = "sinkhole",
    timeout: int = 540,
    producer_version: str = PYPI_ADAPTER_VERSION,
    runtime_root: Path | None = None,
    work_root: Path | None = None,
    analyzer: Callable[..., Any] | None = None,
    windows_analyzer: Callable[..., Any] | None = None,
    route=None,
) -> SignalBundle:
    """Route one PyPI artifact to its runtime(s) and map the report(s) into a SignalBundle.

    `analyzer` replaces the Linux runtime's `analyze_package` -- the deployment passes one
    that runs the analysis on the sandbox VM and reads its JSON `AnalysisReport` back
    (see `_import_analysis_report`). Any substitute takes the same (package, version,
    local_artifact, network, timeout, offline) keywords. It is resolved in the body, not
    as a parameter default, so a later monkeypatch of the import helper is still seen.

    `windows_analyzer` does the equivalent crossing for a separate Windows KVM host.
    When it is absent, standalone use keeps the existing local-libvirt behavior.
    `route` is supplied by the cloud executor after classification on the Linux DAST
    host; standalone use keeps the local classifier.

    Windows-only artifacts go to the KVM runtime only when PYPI_WINDOWS_RUNTIME_ENABLED is
    on; otherwise they come back UNSUPPORTED and dual-platform ones run on Linux alone.
    """
    if work_root is None:
        raise ValueError("PyPI DAST requires an explicit data work root")
    os.environ["DATA_DIR"] = str((work_root / "analyses").resolve())
    os.environ["HYENA_DAST_WORK_ROOT"] = str(work_root.resolve())
    producer = ProducerInfo(name="hyena-dast-pypi", version=producer_version)

    if route is None:
        try:
            route = _platform_verdict(
                artifact_path, artifact_name=artifact_filename, runtime_root=runtime_root
            )
        except Exception as exc:
            route = _LinuxOnlyRoute(reason=f"platform classification unavailable: {exc}")

    windows_enabled = _windows_runtime_enabled()
    if route.target == "windows" and not windows_enabled:
        return _windows_runtime_disabled_bundle(
            route=route,
            artifact_id=artifact_id,
            producer=producer,
        )

    platforms = {
        "linux": ["linux"],
        "windows": ["windows"],
        "both": ["linux", "windows"] if windows_enabled else ["linux"],
    }.get(route.target)
    if platforms is None:
        return SignalBundle(
            artifact_id=artifact_id,
            producer=producer,
            outcome=StageOutcome.UNSUPPORTED,
            error=f"unsupported PyPI platform target: {route.target!r}",
        )

    runs = [
        _analyze_on_platform(
            platform,
            artifact_path=artifact_path,
            artifact_id=artifact_id,
            package_name=package_name,
            package_version=package_version,
            network=network,
            timeout=timeout,
            producer=producer,
            runtime_root=runtime_root,
            analyzer=analyzer,
            windows_analyzer=windows_analyzer,
        )
        for platform in platforms
    ]
    if len(runs) == 1:
        skipped_platforms = (
            {"windows": "feature_disabled"}
            if route.target == "both" and not windows_enabled
            else None
        )
        return _with_route(
            runs[0],
            route=route,
            skipped_platforms=skipped_platforms,
        )
    return _merge_platform_bundles(
        runs,
        artifact_id=artifact_id,
        producer=producer,
        route=route,
    )
