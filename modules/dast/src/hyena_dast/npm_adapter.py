"""npm ecosystem adapter: runs `npm/run.sh` against a local sample and maps
its `signals/events.jsonl` + `signals/summary.json` output into a `SignalBundle`.

Every mapped envelope is a directly observed fact (a syscall fired, a hook
callback ran) -- see `npm/analysis/extractor/main.go`'s own "deliberately NOT
a verdict engine" note. Severity comes from the ecosystem-common policy in
`severity_policy.py`, so a grade means the same thing here as in PyPI output:
it describes the behavior's own class, not a maliciousness judgment.
Confidence is 1.0 for deterministic observations and lower where the signal
rests on a pattern match.

Rollup rules (`_summary_rollup`) never add severities up, never escalate on
repetition, and promote only on explicit attack behaviors or a chain whose
time order *and* acting process the extractor verified. npm never assigns
CRITICAL on its own: the sinkhole holds every request, so a transmission's
content is never confirmed to have reached anyone -- that call needs review.
"""

from __future__ import annotations

import contextlib
import heapq
import json
import os
import re
import signal
import subprocess
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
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

from hyena_dast.details import npm_details_snapshot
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

# Failures that are about this pipeline, not about the package: the run either
# was not watched or was not safely bounded. Never upgraded on the strength of
# what such a run appears to have produced.
_FAIL_CLOSED_REASONS = frozenset(
    {FailureReasonCode.OBSERVABILITY_FAILED, FailureReasonCode.SANDBOX_START_FAILED}
)

NPM_ADAPTER_VERSION = "0.2.0"

# What GNU `timeout` returns when it kills what it was watching. The VM wraps every
# sandbox launch in it, so this exit code means the cap ran out rather than the run
# failing on its own.
WALL_CLOCK_EXIT_CODE = 124

_DONE_RE = re.compile(r"\[\+\] done: (?:logs/)?(\S+)")

_OBSERVATION_CONFIDENCE = 1.0
_PATTERN_CONFIDENCE = 0.6
_SUMMARY_CONFIDENCE = 0.6
_EVENT_CAP_PER_BUCKET = 1000
_SENSITIVE_REQUIRE_MODULES = frozenset(
    {
        "child_process",
        "vm",
        "http",
        "https",
        "net",
        "dgram",
        "tls",
        "dns",
        "cluster",
        "worker_threads",
        "fs",
        "fs/promises",
    }
)


def _sensitive_require(specifier: object) -> bool:
    if not isinstance(specifier, str):
        return False
    return specifier.removeprefix("node:") in _SENSITIVE_REQUIRE_MODULES


@dataclass
class LoadedEvents:
    events: list[dict]
    aggregated_dependency_requires: int
    dropped_by_kind: dict[str, int]
    first_event_at: str | None
    last_event_at: str | None


def _policy(
    behavior_class: BehaviorClass,
    rationale: str,
    *,
    confidence: float = _OBSERVATION_CONFIDENCE,
    review_required: bool = False,
) -> BehaviorPolicy:
    return BehaviorPolicy(
        behavior_class=behavior_class,
        confidence=confidence,
        review_required=review_required,
        rationale=rationale,
    )


_OBSERVED = BehaviorClass.OBSERVATION
_WEAK = BehaviorClass.SUPPLEMENTAL
_SUSPICIOUS = BehaviorClass.SUSPICIOUS
_ATTACK = BehaviorClass.ATTACK

# (source, kind) -> policy, for the {source, kind, detail} triples in
# signals/events.jsonl (see npm/analysis/extractor/events.go:buildEvents).
#
# A build that installs packages spawns processes, reads env vars, requires
# modules and makes requests all day long, so none of those is an attack
# behavior by itself -- they are observations, and what separates a payload
# from a build step is the chain, which the rollup below judges.
_EVENT_POLICIES: dict[tuple[str, str], BehaviorPolicy] = {
    ("process", "execve"): _policy(
        _OBSERVED, "Process execution is routine behavior during install"
    ),
    # A process that acted (a connect, a lookup, an env read) without ever running
    # a program: its parent, so its other events can be followed back.
    ("process", "fork"): _policy(_OBSERVED, "Observed lineage of a process forked without exec"),
    ("dns", "query"): _policy(_OBSERVED, "DNS lookup observed"),
    ("dns", "reply"): _policy(_OBSERVED, "DNS response observed"),
    # The sinkhole catches every outbound request, benign or not. The request
    # itself is a fact; a body that looks like it carried a secret is what
    # turns it into a review item (see _sinkholed_request_policy).
    ("network", "sinkholed_request"): _policy(
        _OBSERVED, "Outbound request caught by the sinkhole observed"
    ),
    # A connect() to a hardcoded, never-resolved, non-infra IP -- a phone-home that
    # skipped DNS (this repository's extractor, signals_network.go). The summary's
    # ip_hardcode_bypass_attempts count is graded the same way.
    ("network", "connect_bypass"): _policy(
        _SUSPICIOUS,
        "Connection to a hardcoded IP without a DNS lookup",
        confidence=0.7,
        review_required=True,
    ),
    # An ordinary connect() destination (resolved via DNS or to this run's own sinkhole).
    ("network", "connect_attempt"): _policy(_OBSERVED, "Network connection attempt observed"),
    ("env", "enumerate"): _policy(
        _WEAK,
        "Enumerating all environment variables is context only and is not used alone for a verdict",
    ),
    ("env", "get"): _policy(_OBSERVED, "Single environment variable read observed"),
    ("code", "eval"): _policy(
        _SUSPICIOUS,
        "An eval call during install is suspicious behavior that needs further checking",
    ),
    ("code", "function_ctor"): _policy(
        _SUSPICIOUS, "Calling the Function constructor is dynamic code generation"
    ),
    ("code", "require"): _policy(_OBSERVED, "Module load observed"),
    ("code", "base64_decode"): _policy(
        _WEAK, "base64 decoding alone is weak circumstantial evidence"
    ),
    # require-probe.js calling an exported function after a successful
    # require()/import() (see its callExportedFunctions). The harness triggers
    # this call, so it is our own action, not the package's initiative.
    ("code", "function_call"): _policy(
        _OBSERVED, "Observed fact that the harness called an exported function"
    ),
    # Supplemental strace (npm/analysis/extractor/strace.go). A sleep of a
    # minute or more is an evasion shape, so it needs review -- but a sleep is
    # not itself an attack action, which is why it no longer reports HIGH on
    # its own. Exit records describe an outcome the matching request already
    # reported, so they stay observations.
    ("gvisor_strace", "sleep_request"): _policy(
        _WEAK, "A short sleep request is context, not strong evidence"
    ),
    ("gvisor_strace", "long_sleep_request"): _policy(
        _SUSPICIOUS,
        "A sleep of 1 minute or more looks like sandbox evasion and needs review",
        review_required=True,
    ),
    ("gvisor_strace", "sleep_completed"): _policy(_OBSERVED, "Sleep completion observed"),
    ("gvisor_strace", "chmod_attempt"): _policy(
        _WEAK, "A permission change attempt alone is weak circumstantial evidence"
    ),
    ("gvisor_strace", "chmod_result"): _policy(_OBSERVED, "Permission change result observed"),
}
# An event kind no policy covers stays an observation. An unmapped kind is a
# gap in this table, not evidence of anything; the payload says so.
_UNMAPPED_POLICY = _policy(
    _OBSERVED, "Behavior not registered in the policy. Recorded only as an observed fact"
)
_HARNESS_POLICY = _policy(_OBSERVED, "Action by the harness or install tool itself")
# events.jsonl names who did each event (npm/analysis/extractor/attribution.go).
# Node's own internals, npm itself and this probe are not the package, whatever
# the event kind; a dependency's network and process records and an unattributable event
# still are (its code and environment reads are not: event_policy).
_NON_PACKAGE_OWNERS = frozenset({"runtime", "installer", "harness"})
_NON_PACKAGE_POLICY = _policy(
    _OBSERVED, "Action by the Node runtime, npm or the harness. Not counted as package behavior"
)
_SHIPPED_LITERAL_POLICY = _policy(
    _OBSERVED, "Executed code written directly in the called file. It is not code from outside"
)
_EXFIL_PATTERN_POLICY = _policy(
    _SUSPICIOUS,
    "The request carried a secret-value pattern (credential file, private key, npm token, "
    "/etc/passwd). Check what was sent and whether the destination is trusted",
    confidence=_PATTERN_CONFIDENCE,
    review_required=True,
)
# Patterns whose match is a secret's value or a whole credentials file. The
# rest ("token":, "api_key":, "env":{, _authToken) are field names every API
# client sends, and matching them is what turned ordinary SDK calls into
# review items. Mirrors valueExfilPatterns in the extractor's
# signals_canary.go.
_VALUE_EXFIL_PATTERNS = frozenset(
    {"aws_credentials", "private_key_block", "npm_token", "etc_passwd_leak"}
)
_FIELD_NAME_PATTERN_POLICY = _policy(
    _WEAK,
    (
        "Only a secret field name appeared in the request. Whether a value was carried was not "
        "confirmed"
    ),
    confidence=_PATTERN_CONFIDENCE,
)
# A planted canary value (sandbox/Dockerfile ENV, ~/.aws/credentials) found
# in a request to a host that is not the credential's own service.
_CANARY_EXFIL_POLICY = _policy(
    _ATTACK,
    "A planted fake credential value was sent to a destination that is not its service",
    review_required=True,
)
_CANARY_OWN_SERVICE_POLICY = _policy(
    _OBSERVED,
    (
        "A fake credential value was used to authenticate to its own service. This is a normal "
        "authentication pattern"
    ),
)

# summary.json counts -> policy. Repetition never changes a grade: the count
# travels as evidence (see severity_policy.roll_up).
_SUMMARY_BEHAVIOR_POLICIES: dict[str, BehaviorPolicy] = {
    # -- concrete attack behaviors -------------------------------------------
    "autostart_writes": _policy(
        _ATTACK,
        (
            "Write to an autorun location such as cron, systemd or a shell rc file. This is a "
            "persistence installation action"
        ),
        review_required=True,
    ),
    "sensitive_path_hits": _policy(
        _ATTACK,
        "Access to sensitive paths such as SSH keys and cloud credentials",
        review_required=True,
    ),
    # The extractor counts a chain only when the executed source contained the
    # decode's output (hook.cjs provenance). A decode and an exec that are
    # merely close in time are base64_decode_near_exec, a weak lead below.
    "base64_decode_then_exec": _policy(
        _ATTACK, "The base64-decoded result was executed directly as code"
    ),
    # A release script in package.json never runs at install time. The
    # extractor counts only publishes the package started, never npm's own.
    "npm_publish_invocations": _policy(
        _ATTACK,
        (
            "The package ran npm publish during install or execution. This is a self-propagation "
            "pattern"
        ),
        review_required=True,
    ),
    # -- suspicious, needs more execution or a human -------------------------
    # A postinstall that builds a native module writes files and runs them;
    # that is why this is a review item and not a standalone HIGH.
    "dropped_then_executed": _policy(
        _SUSPICIOUS,
        (
            "A file created during install was executed later. Check who created and ran it, and "
            "the build context"
        ),
        review_required=True,
    ),
    "outside_package_dir": _policy(
        _SUSPICIOUS, "Write to a path outside the package install directory"
    ),
    "agent_config_writes": _policy(
        _SUSPICIOUS,
        "Writes to an agent config path. Check whether hooks or settings were changed",
        review_required=True,
    ),
    "exfil_value_pattern_requests": _EXFIL_PATTERN_POLICY,
    "canary_to_third_party": _CANARY_EXFIL_POLICY,
    # A downloader running is a lead; what it fetched running is the dropper
    # shape. The extractor ties the two through the file's writer (openat) or
    # a `curl ... | sh` pipeline, so only that second count needs a human.
    "downloader_invocations": _policy(
        _SUSPICIOUS,
        (
            "Execution of a downloader such as curl or wget. Whether the downloaded content was "
            "executed is counted separately"
        ),
    ),
    "download_then_execute": _policy(
        _SUSPICIOUS,
        (
            "Content fetched by a downloader was executed. Check whether a remote payload was "
            "brought in"
        ),
        review_required=True,
    ),
    "eval_calls": _policy(_SUSPICIOUS, "eval call during install"),
    "function_ctor_calls": _policy(
        _SUSPICIOUS, "Dynamic code generation through the Function constructor"
    ),
    "long_sleep_requests": _policy(
        _SUSPICIOUS, "Sleep request of 1 minute or more", confidence=0.8, review_required=True
    ),
    "sleep_then_activity": _policy(_SUSPICIOUS, "Activity resumed after a sleep", confidence=0.8),
    # The collectors themselves call these leads, not proof (see
    # signals_network.go's known_gaps on DNS caching and plaintext-only SNI).
    "ip_hardcode_bypass_attempts": _policy(
        _SUSPICIOUS,
        "Attempted connection to a hardcoded IP without a DNS lookup",
        confidence=0.7,
        review_required=True,
    ),
    "sni_mismatches": _policy(
        _SUSPICIOUS,
        "TLS SNI does not match the resolved IP (suspected domain fronting)",
        confidence=0.7,
        review_required=True,
    ),
    # -- weak leads: recorded, never promoted --------------------------------
    "shell_spawns": _policy(_WEAK, "Spawning a shell is routine behavior for lifecycle scripts"),
    "chmod_successes": _policy(_WEAK, "Permission change applied"),
    "sensitive_requires": _policy(
        _WEAK, "Loading of sensitive modules such as child_process and net"
    ),
    "env_full_enumerations": _policy(_WEAK, "Full enumeration of environment variables"),
    "ci_env_var_checks": _policy(_WEAK, "CI environment variable check"),
    "vm_fingerprint_file_access": _policy(_WEAK, "Access to virtualization-detection paths"),
    # Read the hostname/user, then nothing on the network -- a recon
    # template that recognised the sandbox looks exactly like this, and so does a
    # logging library that reads the hostname. A lead for a reader, never a finding.
    "host_info_then_quiet": _policy(_WEAK, "No network activity after reading host information"),
    "sleep_requests": _policy(_WEAK, "Sleep request"),
    "loaded_not_declared": _policy(_WEAK, "Loading of an undeclared module"),
    # Destinations by address range (the extractor's signals_address_scope.go).
    # A metadata read is how SDKs find their region and how payloads steal
    # instance roles; a public transmission right after it is a correlation
    # chain, which the chain rules below grade. Loopback, private and
    # link-local addresses cannot reach a third party.
    "metadata_endpoint_iocs": _policy(_WEAK, "Access to a cloud metadata endpoint"),
    "local_network_iocs": _policy(
        _OBSERVED,
        "Access to loopback, private or link-local addresses. It cannot reach a third party",
    ),
    # npm unpacking a dependency's prebuilt binary, or a compiler producing an
    # addon, and that file then running: what a native install is.
    "build_outputs_executed": _policy(
        _OBSERVED,
        (
            "A file unpacked by npm or a build tool output was executed. This is a normal build "
            "pattern"
        ),
    ),
    # A dependency's install script is the dependency's (the extractor's
    # isDependencyLifecycle), so its shells are kept out of shell_spawns. They
    # stay visible here, and never count against the package under analysis.
    "dependency_shell_spawns": _policy(
        _OBSERVED,
        (
            "A dependency's install script spawned a shell. Not counted as behavior of the "
            "analyzed package"
        ),
    ),
    "exfil_pattern_requests": _FIELD_NAME_PATTERN_POLICY,
    "canary_to_own_service": _CANARY_OWN_SERVICE_POLICY,
    "base64_decode_near_exec": _policy(
        _WEAK,
        (
            "base64 decoding and code execution happened close in time. A link between their "
            "contents was not confirmed"
        ),
    ),
}

# Counts whose own collector does not establish time order and acting process,
# so they are evidence only -- roll_up() never promotes on them. npm's
# extractor does verify its correlation chains (see
# signals_correlations.go's Verified), which is why those are not listed here.
_UNVERIFIED_SUMMARY_BEHAVIORS = frozenset({"env_enum_near_network"})
_SUMMARY_BEHAVIOR_POLICIES["env_enum_near_network"] = _policy(
    _WEAK,
    (
        "Environment variable access and network activity overlapped within 5 seconds (the acting "
        "process was not confirmed)"
    ),
    confidence=0.5,
)

# A verified chain (extractor checked both time order and acting process) is a
# review item on its own: a postinstall that shells out to curl produces the
# same shape. It becomes an attack finding only together with sensitive-data
# evidence -- that pairing is the one explicit promotion rule npm has.
_VERIFIED_CHAIN_POLICY = _policy(
    _SUSPICIOUS,
    "Behavior chain with verified timing and actor",
    confidence=0.8,
    review_required=True,
)
_VERIFIED_EXFIL_CHAIN_POLICY = _policy(
    _ATTACK,
    (
        "A verified behavior chain was observed together with suspected sensitive-data access or "
        "exfiltration"
    ),
    confidence=0.8,
    review_required=True,
)
_SENSITIVE_DATA_COUNTS = (
    "exfil_value_pattern_requests",
    "sensitive_path_hits",
    "canary_to_third_party",
)


def samples_root(npm_root: Path) -> Path:
    """The host directory npm/run.sh mounts read-only at /samples.

    HYENA_DAST_SAMPLES_ROOT when set (a deployment that keeps samples outside
    the checkout), npm/samples otherwise. run.sh reads the same variable, and
    run_npm_analysis passes this process's environment through, so the sample
    is staged exactly where the container will look for it.
    """
    override = os.environ.get("HYENA_DAST_SAMPLES_ROOT")
    return Path(override) if override else npm_root / "samples"


def stage_sample(source_file: Path, samples_dir: Path, artifact_id: UUID) -> str:
    """Copy the artifact into the samples root and return the in-container path.

    npm/run.sh mounts that root read-only at /samples inside the analysis
    container (see samples_root and run.sh's SAMPLES_ROOT).
    """
    samples_dir.mkdir(parents=True, exist_ok=True)
    # The shared store deliberately uses opaque .artifact names. The npm
    # offline entrypoint accepts .tgz only; never reuse an untrusted filename.
    dest_name = f"{artifact_id}.tgz"
    dest = samples_dir / dest_name
    if not dest.exists():
        dest.write_bytes(source_file.read_bytes())
    return f"/samples/{dest_name}"


_TERM_GRACE_SECONDS = 15


def _signal_process_group(process_id: int, group_signal: int) -> None:
    kill_process_group = getattr(os, "killpg", None)
    if kill_process_group is None:
        raise RuntimeError("npm DAST process-group cleanup requires a POSIX runtime")
    kill_process_group(process_id, group_signal)


def run_npm_analysis(
    npm_root: Path,
    sample_container_path: str,
    work_root: Path,
    timeout_seconds: int = 240,
) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["HYENA_DAST_SAMPLES_ROOT"] = str((work_root / "samples").resolve())
    environment["HYENA_DAST_LOG_ROOT"] = str((work_root / "logs").resolve())
    args = ["bash", "run.sh", sample_container_path]
    process = subprocess.Popen(
        args,
        cwd=npm_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
        start_new_session=True,
    )
    try:
        stdout, stderr = process.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        # Signal the whole run.sh process group. Its EXIT trap removes the
        # target, sidecars, per-run firewall chains, and Docker network.
        _signal_process_group(process.pid, int(signal.SIGTERM))
        try:
            stdout, stderr = process.communicate(timeout=_TERM_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            _signal_process_group(process.pid, int(getattr(signal, "SIGKILL", 9)))
            stdout, stderr = process.communicate()
        stderr = (stderr or "") + (
            f"\n[hyena-dast] npm run.sh timed out after {timeout_seconds}s and was terminated"
        )
    return subprocess.CompletedProcess(
        args,
        process.returncode if process.returncode is not None else -1,
        stdout or "",
        stderr or "",
    )


def extract_run_id(stdout: str) -> str | None:
    matches = _DONE_RE.findall(stdout)
    return matches[-1].rstrip("/") if matches else None


def _event_bucket(event: dict) -> str:
    owner = event.get("owner")
    if event.get("source") == "code" and event.get("kind") == "require":
        if owner == "package":
            return "package"
        detail = event.get("detail") or {}
        if isinstance(detail, dict) and _sensitive_require(detail.get("specifier")):
            return "sensitive"
        if owner == "harness":
            return "harness"
    if owner == "package":
        return "package"
    if owner in _NON_PACKAGE_OWNERS:
        return "infrastructure"
    return "other"


_SEVERITY_RANK = {
    SignalSeverity.INFO: 0,
    SignalSeverity.LOW: 1,
    SignalSeverity.MEDIUM: 2,
    SignalSeverity.HIGH: 3,
    SignalSeverity.CRITICAL: 4,
}


def _event_priority(event: dict) -> int:
    detail = event.get("detail") or {}
    if not isinstance(detail, dict):
        detail = {}
    if detail.get("carries") or detail.get("downloads_executable"):
        return 5
    severity = event_policy(
        event.get("source", "unknown"),
        event.get("kind", "unknown"),
        detail,
        event.get("owner"),
    ).severity
    return _SEVERITY_RANK[severity]


def load_events(log_root: Path, run_id: str) -> LoadedEvents:
    """Stream events.jsonl and keep a bounded, evidence-first subset.

    Each (source.kind, bucket) pair keeps at most ``_EVENT_CAP_PER_BUCKET`` rows;
    when a bucket overflows, higher-severity rows win and later rows beat earlier
    ones of the same severity. Ordinary dependency ``require`` rows are counted and
    dropped. The extractor's own verdict counters are not affected -- they are
    computed before the file is written.
    """
    path = log_root / run_id / "signals" / "events.jsonl"
    if not path.exists():
        return LoadedEvents([], 0, {}, None, None)
    buckets: dict[tuple[str, str], list[tuple[int, int, dict]]] = defaultdict(list)
    seen: Counter[str] = Counter()
    aggregated = 0
    first_at: str | None = None
    last_at: str | None = None
    with path.open(encoding="utf-8") as handle:
        for sequence, line in enumerate(handle):
            if not line.strip():
                continue
            event = json.loads(line)
            if not isinstance(event, dict):
                raise ValueError(f"events.jsonl line {sequence + 1} is not an object")
            timestamp = event.get("time")
            if isinstance(timestamp, str) and _parseable_datetime(timestamp):
                first_at = timestamp if first_at is None else min(first_at, timestamp)
                last_at = timestamp if last_at is None else max(last_at, timestamp)
            source = str(event.get("source", "unknown"))
            kind = str(event.get("kind", "unknown"))
            detail = event.get("detail") or {}
            if (
                (source, kind) == ("code", "require")
                and event.get("owner") == "dependency"
                and isinstance(detail, dict)
                and not _sensitive_require(detail.get("specifier"))
            ):
                aggregated += 1
                continue
            kind_key = f"{source}.{kind}"
            seen[kind_key] += 1
            bucket = buckets[(kind_key, _event_bucket(event))]
            ranked = (_event_priority(event), sequence, event)
            if len(bucket) < _EVENT_CAP_PER_BUCKET:
                heapq.heappush(bucket, ranked)
            elif ranked[:2] > bucket[0][:2]:
                heapq.heapreplace(bucket, ranked)
    selected = sorted(
        (item for bucket in buckets.values() for item in bucket),
        key=lambda item: item[1],
    )
    retained = Counter(
        f"{event.get('source', 'unknown')}.{event.get('kind', 'unknown')}"
        for _, _, event in selected
    )
    dropped = {
        kind: count - retained[kind]
        for kind, count in sorted(seen.items())
        if count > retained[kind]
    }
    return LoadedEvents([event for _, _, event in selected], aggregated, dropped, first_at, last_at)


def load_summary(log_root: Path, run_id: str) -> dict | None:
    path = log_root / run_id / "signals" / "summary.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _event_evidence(detail: dict) -> Evidence:
    # A module load reports the loader as its caller, and the loader is the same
    # file every time: `node:internal/modules/cjs/loader`. Preferring it collapses
    # every require in a run onto one location, so a package that loads nothing
    # and a package that pulls in an HTTP client are indistinguishable without
    # re-parsing the excerpt by hand. When the caller is internal the informative
    # identity is what was asked for, not who asked.
    caller = detail.get("caller_file")
    if detail.get("caller_internal") and detail.get("specifier"):
        caller = None
    location = (
        caller
        or detail.get("pathname")
        or detail.get("domain")
        or detail.get("specifier")
        or "npm-sandbox"
    )
    line = detail.get("caller_line") or None
    excerpt = json.dumps(detail, ensure_ascii=False, default=str)[:500]
    return Evidence(kind="dast_event", location=str(location), line_start=line, excerpt=excerpt)


def _parse_time(value: object) -> datetime | None:
    """One timestamp, or None. Sources differ slightly in format; an odd one is
    dropped rather than allowed to fail the run."""

    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    # Stage times and event times do not always agree about tzinfo, and comparing
    # an aware datetime with a naive one raises. Normalised to naive UTC so the
    # comparison is defined either way.
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


_PACKET_STAT_RE = re.compile(r"(\d+)\s+packets?\s+(captured|received by filter|dropped by kernel)")


def load_packet_observation(log_root: Path, run_id: str) -> dict[str, object]:
    """What the capture itself says it saw, and what it says it missed.

    An empty pcap is ambiguous on its own: nothing records whether zero packets meant
    the package never talked or the capture missed it. tcpdump reports both numbers
    when it exits, so they are read back here.

    ``complete`` is only claimed when the capture reported its statistics and the
    kernel dropped nothing. A missing stats file -- an older runtime, or a capture
    killed before it could report -- is ``unknown``, never ``complete``: the whole
    point is to stop reading silence as evidence of quiet.
    """

    path = log_root / run_id / "network.stats"
    if not path.exists():
        return {"status": "unknown", "reason": "capture wrote no statistics"}
    counts: dict[str, int] = {}
    for value, label in _PACKET_STAT_RE.findall(path.read_text(encoding="utf-8", errors="replace")):
        counts[label.replace(" ", "_")] = int(value)
    if not counts:
        return {"status": "unknown", "reason": "capture statistics were not parseable"}
    dropped = counts.get("dropped_by_kernel", 0)
    return {
        "status": "complete" if dropped == 0 else "incomplete",
        "captured": counts.get("captured"),
        "received_by_filter": counts.get("received_by_filter"),
        "dropped_by_kernel": dropped,
    }


def load_phase_marks(log_root: Path, run_id: str) -> list[tuple[str, datetime, datetime]]:
    """Finer windows the sandbox marked from the inside, if it wrote any.

    The host-side stage log sees one "install" step covering everything the
    entrypoint does, so a mirrored run files the dependencies' installation and
    the package's own lifecycle hooks under the same name -- and the dependencies
    are usually the larger half. The entrypoint marks that boundary itself. A
    runtime that predates the marks simply writes none and the coarse stage
    windows still apply.
    """

    path = log_root / run_id / "phases.jsonl"
    if not path.exists():
        return []
    edges: dict[str, dict[str, datetime]] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            mark = json.loads(line)
        except json.JSONDecodeError:
            continue
        when = _parse_time(mark.get("time"))
        name, edge = mark.get("phase"), mark.get("edge")
        if when is None or not name or edge not in ("start", "end"):
            continue
        edges.setdefault(str(name), {})[str(edge)] = when
    windows = []
    for name, pair in edges.items():
        started, ended = pair.get("start"), pair.get("end")
        # A phase with no end never finished. Still worth placing events in,
        # bounded by its own start, rather than dropping the mark entirely.
        if started is not None:
            windows.append((name, started, ended or started))
    return windows


def _stage_windows(summary: dict) -> list[tuple[str, datetime, datetime]]:
    """Each stage's start and end, for placing an event in the step that produced it."""

    windows = []
    for raw_stage in summary.get("stages") or []:
        started, ended = (
            _parse_time(raw_stage.get("started_at")),
            _parse_time(raw_stage.get("ended_at")),
        )
        if started is None:
            continue
        windows.append((raw_stage.get("stage") or "unknown", started, ended or started))
    return windows


def phase_for_event(event: dict, windows: list[tuple[str, datetime, datetime]]) -> str | None:
    """Which run step an event happened in.

    Installing a package produces a large, almost fixed amount of activity that
    belongs to npm rather than to the package -- 19 execve and 17 module loads
    for a package containing no code at all, and roughly
    fourteen more for every dependency a mirror adds. Read as one undifferentiated
    pile it swamps what the package itself did: most of the
    added observations are install machinery.

    Nothing here is dropped or filtered -- suppressing evidence is how observation
    gaps get created. The step name is simply recorded, so a reader can ask what
    happened while the package's own entry point was running rather than
    subtracting a remembered constant by hand.
    """

    when = _parse_time(event.get("time"))
    if when is None:
        return None
    for name, started, ended in windows:
        if started <= when <= ended:
            return name
    return None


def _sinkholed_request_policy(detail: dict) -> BehaviorPolicy | None:
    """A sinkholed request that carried a secret, or looked like it did.

    The extractor attaches canary hits and pattern names to the event itself
    (see events.go's sinkholedRequestEvent). A planted canary value is the
    strongest evidence: sent to a third party it is the attack behavior, sent
    to its own service it is authentication. A value-shaped pattern is a lead
    for review. A field name alone is a weak lead -- every API client sends one.
    """
    canaries = detail.get("canary_hits") or []
    if any(not hit.get("own_service") for hit in canaries):
        return _CANARY_EXFIL_POLICY
    hits = detail.get("exfil_pattern_hits") or []
    if any(hit in _VALUE_EXFIL_PATTERNS for hit in hits):
        return _EXFIL_PATTERN_POLICY
    if canaries:
        return _CANARY_OWN_SERVICE_POLICY
    return _FIELD_NAME_PATTERN_POLICY if hits else None


def ioc_grade(ioc: dict) -> tuple[SignalSeverity, float, dict]:
    """The grade one attempted destination carries, from the policies already in use.

    A captured request whose body or path matched a sensitive-data pattern is the
    existing review item; a destination on its own is the existing observation. Both
    are the same facts `map_event_to_envelope` already grades, grouped by destination.
    """
    hits = ioc.get("sensitive_pattern_hits") or []
    policy = (
        _EXFIL_PATTERN_POLICY
        if any(hit in _VALUE_EXFIL_PATTERNS for hit in hits)
        else _EVENT_POLICIES[("network", "sinkholed_request")]
    )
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


def event_policy(source: str, kind: str, detail: dict, owner: str | None = None) -> BehaviorPolicy:
    # events.jsonl keeps this harness's own syscalls as evidence (our keepalive
    # sleep, our canary chmod, npm's chmod on a declared bin -- see
    # npm/analysis/extractor/strace.go). The extractor already excludes them
    # from every signal count; they must not re-enter here as package behavior
    # through a table that only sees the kind.
    if detail.get("harness") or detail.get("installer_bin_link"):
        return _HARNESS_POLICY
    if owner in _NON_PACKAGE_OWNERS:
        return _NON_PACKAGE_POLICY
    # A dependency's own code and environment reads (its code is already left out by the verdict
    # policy).
    # Its network and process records stay graded, and `unknown` stays scored.
    if source in {"code", "env"} and owner == "dependency":
        return _NON_PACKAGE_POLICY
    # hook.cjs found the evaluated source written verbatim in the calling file:
    # shipped code, not code that arrived from somewhere.
    if source == "code" and detail.get("shipped_literal") is True:
        return _SHIPPED_LITERAL_POLICY
    if (source, kind) == ("network", "sinkholed_request"):
        refined = _sinkholed_request_policy(detail)
        if refined is not None:
            return refined
    return _EVENT_POLICIES.get((source, kind), _UNMAPPED_POLICY)


def map_event_to_envelope(
    event: dict,
    *,
    artifact_id: UUID,
    run_id: UUID,
    producer: ProducerInfo,
    stage_windows: list[tuple[str, datetime, datetime]] | None = None,
) -> SignalEnvelope:
    source = event.get("source", "unknown")
    kind = event.get("kind", "unknown")
    detail = event.get("detail") or {}
    owner = event.get("owner")
    policy = event_policy(source, kind, detail, owner)
    payload: dict[str, object] = {
        "ecosystem": "npm",
        "time": event.get("time"),
        "owner": owner,
        "trigger": event.get("trigger"),
        "detail": detail,
        "severity_policy": {
            "version": POLICY_VERSION,
            "scored": False,
            "behavior_class": policy.behavior_class.value,
            "review_required": policy.review_required,
            "rationale": policy.rationale,
            "mapped": (source, kind) in _EVENT_POLICIES
            or policy
            in (
                _HARNESS_POLICY,
                _NON_PACKAGE_POLICY,
                _SHIPPED_LITERAL_POLICY,
                _EXFIL_PATTERN_POLICY,
                _FIELD_NAME_PATTERN_POLICY,
                _CANARY_EXFIL_POLICY,
                _CANARY_OWN_SERVICE_POLICY,
            ),
        },
    }
    phase = phase_for_event(event, stage_windows or [])
    if phase is not None:
        payload["phase"] = phase
    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=producer,
        signal_type=f"dast.npm.{source}.{kind}",
        severity=policy.severity,
        confidence=policy.confidence,
        evidence=[_event_evidence(detail)],
        payload_schema=f"hyena.dast.npm-{source}-{kind}.v1",
        payload=payload,
    )


def _observation_gaps(summary: dict) -> list[str]:
    """What this run could not see, kept separate from what it did not find.

    A collector that failed, unverifiable resource limits, an install that
    never finished: none of those is a clean result, so the rollup must not
    read as one.
    """
    gaps: list[str] = []
    if not summary.get("observability_ok", True):
        failures = ", ".join(summary.get("observability_failures") or []) or "unknown"
        gaps.append(f"observability_failed: {failures}")
    if not summary.get("resource_limits_ok", True):
        failures = ", ".join(summary.get("resource_limit_failures") or []) or "unverified"
        gaps.append(f"resource_limits_unverified: {failures}")
    if not summary.get("install_succeeded", True):
        gaps.append(_with_reason("install_incomplete", _install_failure_reason(summary)))
    if not summary.get("require_or_import_succeeded", True):
        gaps.append(_with_reason("require_or_import_incomplete", _require_gap_reason(summary)))
    strace = summary.get("strace_status") or {}
    if isinstance(strace, dict) and strace.get("error"):
        gaps.append(f"strace_incomplete: {strace['error']}")
    gaps += _dependency_install_gaps(summary)
    if "registry_front_unavailable" in (summary.get("observation_gaps") or []):
        gaps.append("registry_front_unavailable")
    return gaps


def _dependency_install_gaps(summary: dict) -> list[str]:
    """Where a run that was meant to install dependencies ran without some of them.

    The registry install either did not happen (the front never came up), fell back
    to installing the package alone, or had some requests refused. Each leaves code
    the package would load unobserved, and a fallback that then succeeded shows no
    install failure at all -- so it is said here.
    """
    gaps: list[str] = []
    for stage in summary.get("stages") or []:
        if stage.get("stage") == "registry_front_start" and stage.get("status") != "succeeded":
            gaps.append("dependencies_not_installed: front_unavailable")
    mode = summary.get("install_mode")
    if not isinstance(mode, dict):
        return gaps
    if mode.get("mode") == "registry_fallback":
        path = str(mode.get("npm_error_path") or "")
        blamed = path.rsplit("node_modules/", 1)[1] if "node_modules/" in path else ""
        detail = mode.get("npm_error_code") or "unknown"
        gaps.append(
            f"dependencies_not_installed: {detail}({blamed})"
            if blamed
            else f"dependencies_not_installed: {detail}"
        )
    front = mode.get("registry_front")
    refused = front.get("refused") if isinstance(front, dict) else 0
    if isinstance(refused, int) and refused > 0:
        gaps.append(f"registry_requests_not_served: {refused}")
    return gaps


def _probe_only_policy(policy: BehaviorPolicy) -> BehaviorPolicy:
    """Cap a behavior seen only under a probe-called function at review.

    The probe called an exported function with arguments it synthesized. What
    the function then did is the package's code running, so it stays evidence
    and a review item -- but the package did not start it, so it is not an
    attack finding on its own. Behaviors below ATTACK keep their policy.
    """
    if policy.behavior_class is not _ATTACK:
        return policy
    return _policy(
        _SUSPICIOUS,
        f"{policy.rationale}. Observed only inside functions called by the harness",
        confidence=policy.confidence,
        review_required=True,
    )


def _summary_rollup(summary: dict) -> Rollup:
    """Decide the rollup severity from explicit rules over summary counts.

    No summation, no escalation on repetition, no promotion from a weak lead
    or an unverified chain. The one composite rule: a chain the extractor
    verified, seen together with sensitive-data evidence, is an attack finding.
    """
    counts = summary.get("counts") or {}
    probe_only = set(summary.get("probe_only_behaviors") or ())
    behaviors = [
        ObservedBehavior(
            behavior=name,
            policy=_probe_only_policy(policy) if name in probe_only else policy,
            count=int(counts.get(name, 0) or 0),
            verified=name not in _UNVERIFIED_SUMMARY_BEHAVIORS,
        )
        for name, policy in _SUMMARY_BEHAVIOR_POLICIES.items()
    ]

    verified_chains = int(counts.get("verified_correlation_chains", 0) or 0)
    total_chains = int(counts.get("correlation_chains", 0) or 0)
    sensitive_data = sum(int(counts.get(key, 0) or 0) for key in _SENSITIVE_DATA_COUNTS)
    if verified_chains > 0:
        chain_policy = (
            _VERIFIED_EXFIL_CHAIN_POLICY if sensitive_data > 0 else _VERIFIED_CHAIN_POLICY
        )
        behaviors.append(
            ObservedBehavior(
                behavior="verified_behavior_chain",
                policy=chain_policy,
                count=verified_chains,
                detail=json.dumps(summary.get("verified_chain_details") or [], ensure_ascii=False),
            )
        )
    if total_chains > verified_chains:
        # Kept as evidence with verified=False so it can never promote.
        behaviors.append(
            ObservedBehavior(
                behavior="unverified_behavior_chain",
                policy=_policy(
                    _WEAK, "Chain that did not pass the timing and actor checks", confidence=0.4
                ),
                count=total_chains - verified_chains,
                verified=False,
            )
        )

    return roll_up(behaviors, observation_gaps=_observation_gaps(summary))


def map_summary_to_envelope(
    summary: dict,
    *,
    artifact_id: UUID,
    run_id: UUID,
    producer: ProducerInfo,
    packet_observation: dict[str, object] | None = None,
) -> SignalEnvelope:
    rollup = _summary_rollup(summary)
    payload: dict[str, object] = {
        "ecosystem": "npm",
        # Kept next to the counts so an LLM prompt gets the individual
        # behaviors, the review state and the observation gaps, not only a
        # grade.
        "severity_policy": rollup.as_payload(),
        "review_required": rollup.review_status is ReviewStatus.REVIEW_REQUIRED,
        # A runtime's own grade fields are not carried: the rollup above is the grade.
        **{key: value for key, value in summary.items() if key not in {"risk_score", "severity"}},
    }
    if packet_observation is not None:
        # The PyPI runtime carries this too; npm reported
        # only the packets it managed to parse, with no way to say whether the
        # capture had been complete.
        payload["packet_observation"] = packet_observation
    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=producer,
        signal_type="dast-summary",
        severity=rollup.severity,
        confidence=_SUMMARY_CONFIDENCE,
        evidence=[],
        payload_schema="hyena.dast.npm-summary.v2",
        payload=payload,
    )


def runtime_result_error(summary: dict, driver_exit_code: int) -> str | None:
    """The driver finishing is not proof that the package probes completed."""
    if driver_exit_code != 0:
        return f"npm_driver_failed:exit={driver_exit_code}"
    exit_code = str(summary.get("exit_code", "unknown"))
    # run.sh records this when package-log.sh's soft cap stops a lifecycle that
    # never returned. The observations up to that point are real; the unfinished
    # tail is not. Kept distinct from a crash so the report says which happened.
    if exit_code == "lifecycle_timeout":
        return "npm_lifecycle_did_not_return"
    # summary.json now also states install_succeeded outright. Where it does, it
    # is the authority: exit-code.txt can be missing or "unknown" on a run that
    # nonetheless installed, and reading that as a failed install threw the run
    # away. The exit code still decides when nothing else says.
    install_succeeded = summary.get("install_succeeded")
    if install_succeeded is False:
        return "npm_install_failed_or_unverified"
    if install_succeeded is None and exit_code != "0":
        return "npm_install_failed_or_unverified"
    # As with the install above, summary.json now states whether a require or an
    # import actually succeeded. Where it says yes, the probe record's older
    # shape is not re-litigated.
    if summary.get("require_or_import_succeeded") is True:
        return None
    probe = summary.get("require_probe")
    if not isinstance(probe, dict):
        return "npm_require_probe_failed_or_missing"
    probe_error = probe.get("error")
    if probe_error == "require_probe_no_entry_point":
        # The package has no resolvable entry point -- no index.js, or a "main"
        # naming a file that is not in the tarball. Most probe "timeouts"
        # were this. Nothing in the run went wrong: the lifecycle
        # observations from the same run are intact and only the import path was
        # unavailable, so it travels as its own reason instead of as a probe failure.
        return "npm_require_probe_no_entry_point"
    if probe_error:
        return "npm_require_probe_failed_or_missing"
    targets = probe.get("probed")
    if not isinstance(targets, list) or len(targets) != 1:
        return "npm_require_probe_target_count_invalid"
    if any(
        not isinstance(item, dict) or item.get("required") is not True or item.get("error")
        for item in targets
    ):
        return "npm_require_probe_target_failed"
    bins = probe.get("bin_probed")
    if not isinstance(bins, list):
        return "npm_bin_probe_missing"
    if any(
        not isinstance(item, dict)
        or item.get("error")
        or item.get("timedOut")
        or item.get("signal")
        or type(item.get("exitCode")) is not int
        or item["exitCode"] != 0
        for item in bins
    ):
        return "npm_bin_probe_failed"
    return None


# Incompleteness that happens *inside* an otherwise real run: the sandbox drove
# the package, the collectors wrote their logs, and the extractor produced a
# summary -- but a step the run planned did not finish. A malicious lifecycle
# script crashing (a missing dependency, a syntax error, an anti-analysis exit)
# is the common case, and everything it did before crashing was still observed.
_PARTIAL_RUN_ERRORS = frozenset(
    {
        "npm_install_failed_or_unverified",
        "npm_lifecycle_did_not_return",
        "npm_require_probe_failed_or_missing",
        "npm_require_probe_no_entry_point",
        "npm_require_probe_target_count_invalid",
        "npm_require_probe_target_failed",
        "npm_bin_probe_missing",
        "npm_bin_probe_failed",
    }
)


def runtime_result_outcome(
    error: str | None, *, observed_signals: int, completed_stages: int = 0
) -> StageOutcome:
    """Map a run's completeness error to an outcome without discarding observations.

    ``FAILED`` is kept for a run whose observations cannot be trusted at all (the
    driver itself failed, or nothing was observed). A run that produced events but
    did not finish every step is ``PARTIAL``: the error string still travels with
    the bundle, so the missing part stays visible to the LLM and the Reporter.
    """

    if error is None:
        return StageOutcome.SUCCEEDED
    # A stage that completed is evidence as much as an observed event is: an
    # install that ran and a probe that then timed out is a run that executed the
    # package, and calling that FAILED discards what the install did.
    if error in _PARTIAL_RUN_ERRORS and (observed_signals > 0 or completed_stages > 0):
        return StageOutcome.PARTIAL
    return StageOutcome.FAILED


_STEP_STATUS_MAP = {
    "succeeded": StepStatus.SUCCEEDED,
    "failed": StepStatus.FAILED,
    "timeout": StepStatus.TIMEOUT,
    "skipped": StepStatus.SKIPPED,
}
_ENTRY_POINT_KIND_MAP = {kind.value: kind for kind in EntryPointKind}
# required observability sidecars/collectors run.sh's own stage names for
# netsim/dns/gvisor-trace/tcpdump start (see run.sh's OBS_FLAG writes).
_OBSERVABILITY_STAGE_NAMES = {"netsim_start", "dns_start", "gvisor_trace_start", "tcpdump_start"}


_CLEANUP_TIMEOUT_S = 120


def _free_space_for_retry(npm_root: Path) -> None:
    """What to do before the one retry: sweep what abandoned runs
    left (sandbox/reap-orphans.sh -- containers, networks, NAT chains, collectors;
    it keeps anything a live run.sh still owns), then prune this runtime's dangling
    images, which rebuilds leave behind. Only images labelled dast.runtime=npm are
    touched, and `image prune` without -a removes untagged ones only, so no image a
    run needs is lost.

    Neither step removes analysis logs or other results, which are what usually
    fills the disk; a retry after this can still fail, and then the bundle says
    so. Best effort: a cleanup that itself fails must not hide the original error.
    """
    for command in (
        ["bash", "sandbox/reap-orphans.sh"],
        ["docker", "image", "prune", "-f", "--filter", "label=dast.runtime=npm"],
    ):
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(
                command, cwd=npm_root, capture_output=True, text=True, timeout=_CLEANUP_TIMEOUT_S
            )


def _with_reason(gap: str, reason: str | None) -> str:
    return f"{gap}: {reason}" if reason else gap


def _install_failure_reason(summary: dict) -> str | None:
    """Why npm install did not finish, from summary.json's install_failure
    (the extractor's reading of npm's own error block). None on older runs."""
    failure = summary.get("install_failure")
    if not isinstance(failure, dict) or not failure.get("kind"):
        return None
    # The package npm blamed says more than a bare script exit code ("1"):
    # dependency_unavailable(opencv), not dependency_unavailable(1).
    path = failure.get("path") or ""
    detail = path.rsplit("node_modules/", 1)[1] if "node_modules/" in path else failure.get("code")
    return f"{failure['kind']}({detail})" if detail else failure["kind"]


def _require_gap_reason(summary: dict) -> str | None:
    """Why the probed package did not load, when that is the sandbox's blind
    spot rather than the package's behavior (summary.json's require_probe_gaps):
    e.g. ``dependency_unavailable(coffee-script)``. Without the
    reason, a missing dependency read to the model as a harmful module load."""
    parts = []
    for gap in summary.get("require_probe_gaps") or []:
        if not isinstance(gap, dict) or not gap.get("failure_kind"):
            continue
        missing = gap.get("missing_dependency")
        parts.append(f"{gap['failure_kind']}({missing})" if missing else gap["failure_kind"])
    return ", ".join(parts) or None


# summary.json's install_failure.kind / require_probe_gaps[].failure_kind ->
# the reason a PARTIAL run falls short, for the cases the stage status alone
# cannot tell: install and require-probe both usually "succeed" as stages even
# when npm or the probed package failed inside them. A kind that is the
# package's own doing (lifecycle_script_failed, package_threw) has no entry:
# the package acting is not a sandbox shortfall.
_INSTALL_FAILURE_REASONS = {
    "dependency_unavailable": FailureReasonCode.DEPENDENCY_UNAVAILABLE,
    "sandbox_disk_full": FailureReasonCode.RESOURCE_LIMIT_EXCEEDED,
    "lifecycle_timeout": FailureReasonCode.INSTALL_TIMEOUT,
}


def _install_failure_reason_code(summary: dict) -> FailureReasonCode | None:
    failure = summary.get("install_failure")
    if not isinstance(failure, dict):
        return None
    return _INSTALL_FAILURE_REASONS.get(failure.get("kind") or "")


# install_failure kinds that are the package's own code failing, not the sandbox.
_PACKAGE_CODE_FAILURES = frozenset({"lifecycle_script_failed", "package_threw"})


def _error_reason_code(error: str | None, summary: dict) -> FailureReasonCode | None:
    """The reason code for a run the stage statuses said nothing about.

    Install and require-probe usually "succeed" as stages even when npm or the
    package failed inside them, so _decide_npm_outcome often has no code to give.
    This reads the same facts runtime_result_error read to pick the error string,
    so every error that string can carry also has a code.
    """
    if not error:
        return None
    if error.startswith("npm_driver_failed"):
        return FailureReasonCode.RUNNER_FAILED
    if error == "npm_lifecycle_did_not_return":
        return FailureReasonCode.INSTALL_TIMEOUT
    if error == "npm_install_failed_or_unverified":
        failure = summary.get("install_failure")
        if isinstance(failure, dict) and failure.get("kind") in _PACKAGE_CODE_FAILURES:
            return FailureReasonCode.PACKAGE_CODE_FAILED
        return _install_failure_reason_code(summary) or FailureReasonCode.INSTALL_FAILED
    if error == "npm_require_probe_no_entry_point":
        return _require_probe_reason_code(summary)
    if error == "npm_require_probe_failed_or_missing":
        probe = summary.get("require_probe")
        probe_error = str(probe.get("error") or "") if isinstance(probe, dict) else ""
        if probe_error == "require_probe_timed_out":
            return FailureReasonCode.RUNTIME_TIMEOUT
        if probe_error.startswith("require_probe_failed"):
            return FailureReasonCode.PACKAGE_CODE_FAILED
        return FailureReasonCode.PROBE_RESULT_MISSING
    if error in ("npm_require_probe_target_failed", "npm_bin_probe_failed"):
        return _require_gap_reason_code(summary) or FailureReasonCode.PACKAGE_CODE_FAILED
    if error in ("npm_require_probe_target_count_invalid", "npm_bin_probe_missing"):
        return FailureReasonCode.PROBE_RESULT_MISSING
    return None


def _require_gap_reason_code(summary: dict) -> FailureReasonCode | None:
    kinds = {
        gap.get("failure_kind")
        for gap in summary.get("require_probe_gaps") or []
        if isinstance(gap, dict)
    }
    if "dependency_unavailable" in kinds:
        return FailureReasonCode.DEPENDENCY_UNAVAILABLE
    if "entry_unresolved" in kinds:
        return _require_probe_reason_code(summary)
    return None


# run.sh's exit code when the host is short of disk before the run starts
# (EX_TEMPFAIL). See the free-space check at the top of npm/run.sh.
_RUN_SH_DISK_LOW_EXIT = 75


def _host_failure_reason(result: subprocess.CompletedProcess[str]) -> FailureReasonCode | None:
    """A run that never completed because the analysis host ran out of disk is an
    infrastructure failure, not something the package did (most such failed runs
    are ENOSPC). Tagged so a caller can free space and
    retry instead of recording a package result. Retrying as-is fails again."""
    output = f"{result.stderr or ''}\n{result.stdout or ''}".lower()
    if result.returncode == _RUN_SH_DISK_LOW_EXIT or "no space left on device" in output:
        return FailureReasonCode.SANDBOX_START_FAILED
    return None


def _entry_point_kind(raw: str | None) -> EntryPointKind:
    return _ENTRY_POINT_KIND_MAP.get(raw or "", EntryPointKind.NONE)


def _declared_entry_missing(summary: dict) -> bool:
    """True if the highest-priority *declared* candidate (exports/main/module/
    browser/index_file -- i.e. anything require-probe.js tried before falling
    back) named a path that simply doesn't exist on disk. Distinguishes
    FailureReasonCode.DECLARED_ENTRY_MISSING from the broader NO_ENTRY_POINT."""
    for attempt in summary.get("entry_point_attempts") or []:
        if attempt.get("kind") not in (None, "fallback") and attempt.get("missing"):
            return True
    return False


def _require_probe_reason_code(summary: dict) -> FailureReasonCode:
    return (
        FailureReasonCode.DECLARED_ENTRY_MISSING
        if _declared_entry_missing(summary)
        else FailureReasonCode.NO_ENTRY_POINT
    )


def _stage_reason_code(stage_name: str, status: str, summary: dict) -> FailureReasonCode | None:
    if status not in ("failed", "timeout"):
        return None
    if status == "timeout":
        if stage_name == "install":
            return FailureReasonCode.INSTALL_TIMEOUT
        return FailureReasonCode.RUNTIME_TIMEOUT
    if stage_name in _OBSERVABILITY_STAGE_NAMES:
        return FailureReasonCode.OBSERVABILITY_FAILED
    if stage_name in ("container_create", "resource_limit_verify"):
        return FailureReasonCode.SANDBOX_START_FAILED
    if stage_name == "install":
        return FailureReasonCode.DEPENDENCY_UNAVAILABLE
    if stage_name == "require_probe":
        return _require_probe_reason_code(summary)
    return FailureReasonCode.DEPENDENCY_UNAVAILABLE


def _build_stage_attempts(summary: dict) -> list[StageAttempt]:
    attempts = []
    for raw_stage in summary.get("stages") or []:
        name = raw_stage.get("stage") or "unknown"
        status_str = raw_stage.get("status", "failed")
        status = _STEP_STATUS_MAP.get(status_str, StepStatus.FAILED)
        reason = (
            None if status_str == "succeeded" else _stage_reason_code(name, status_str, summary)
        )
        attempts.append(
            StageAttempt(
                name=name,
                status=status,
                started_at=raw_stage.get("started_at") or None,
                ended_at=raw_stage.get("ended_at") or None,
                exit_code=raw_stage.get("exit_code"),
                reason_code=reason,
                # Every stage after run.sh's fix keeps running regardless of an
                # earlier stage's failure/timeout (see run_stage in
                # collectors/stage-log.sh) -- whatever it captured stays on disk.
                evidence_preserved=True,
            )
        )
    return attempts


def _entry_point_rationale(summary: dict) -> str | None:
    kind = summary.get("entry_point_kind")
    if not kind:
        return None
    if summary.get("fallback_used"):
        loaded = ", ".join(summary.get("fallback_loaded") or [])
        return f"declared entry point(s) unusable; loaded fallback candidate(s): {loaded}"
    return f"resolved via package.json {kind!r}"


def _parseable_datetime(value: str) -> bool:
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return False
    return True


def _event_time_bounds(events: list[dict]) -> tuple[datetime | None, datetime | None]:
    # Event "time" values come from several raw sources (gVisor trace, dnsmasq,
    # netsim, hook.cjs) with slightly different formats -- silently drop
    # anything that isn't actually parseable rather than letting one odd
    # timestamp fail the whole ExecutionReport.
    raw_times = (e.get("time") for e in events)
    times = sorted(t for t in raw_times if isinstance(t, str) and _parseable_datetime(t))
    # Parsed here rather than handed to the model as text: the contract field is a
    # datetime, and letting pydantic coerce a string means the type only lines up
    # at runtime.
    if not times:
        return (None, None)
    return (datetime.fromisoformat(times[0]), datetime.fromisoformat(times[-1]))


def _parse_bound(value: object) -> datetime | None:
    if not isinstance(value, str) or not _parseable_datetime(value):
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _npm_dependency_request(summary: dict) -> DependencyRequest | None:
    """The single package run.sh was actually asked to install -- e.g. "left-pad@1.3.0" or a
    local "/samples/x.tgz" path (never an actual PyPI-registry-style version lookup for the
    latter). The requested package name, version and registry are recorded in the evidence."""
    spec = summary.get("package")
    if not spec:
        return None
    resolved = bool(summary.get("install_succeeded"))
    if spec.startswith("/") or spec.startswith("./"):
        return DependencyRequest(
            name=spec, version=None, registry="local-sample", resolved=resolved
        )
    name, _, version = spec.rpartition("@") if "@" in spec[1:] else (spec, "", None)
    name = name or spec
    return DependencyRequest(name=name, version=version or None, registry="npm", resolved=resolved)


def _npm_call_coverage(counts: dict) -> CallCoverage | None:
    """None when the run predates coverage counting, rather than a row of zeros.

    "Not measured" and "measured and found nothing" are different claims, and
    only one of them is evidence about the package.
    """
    if "call_candidates" not in counts:
        return None
    return CallCoverage(
        modules_enumerated=counts.get("modules_enumerated", 0),
        modules_loaded=counts.get("modules_loaded", 0),
        call_candidates=counts.get("call_candidates", 0),
        calls_completed=counts.get("exported_functions_called", 0),
        calls_exception=counts.get("calls_exception", 0),
        calls_type_error=counts.get("calls_type_error", 0),
        calls_rejected=counts.get("calls_rejected", 0),
        calls_timeout=counts.get("calls_timeout", 0),
    )


def build_npm_execution_report(
    summary: dict,
    events: list[dict],
    *,
    event_time_bounds: tuple[str | None, str | None] | None = None,
) -> ExecutionReport:
    # Bounds measured on the full timeline (extractor summary or the loader's
    # pre-cap pass) win over the retained subset, which can lose its endpoints.
    first_event_at, last_event_at = _event_time_bounds(events)
    if event_time_bounds is not None:
        first_event_at = _parse_bound(event_time_bounds[0]) or first_event_at
        last_event_at = _parse_bound(event_time_bounds[1]) or last_event_at
    counts = summary.get("counts") or {}
    dep_request = _npm_dependency_request(summary)
    return ExecutionReport(
        stages=_build_stage_attempts(summary),
        entry_point_kind=_entry_point_kind(summary.get("entry_point_kind")),
        entry_point_path=summary.get("entry_point") or None,
        entry_point_rationale=_entry_point_rationale(summary),
        fallback_used=bool(summary.get("fallback_used")),
        fallback_loaded=list(summary.get("fallback_loaded") or []),
        install_succeeded=summary.get("install_succeeded"),
        import_or_require_succeeded=summary.get("require_or_import_succeeded"),
        first_event_at=first_event_at,
        last_event_at=last_event_at,
        # run.sh's own fix (collectors/stage-log.sh) is exactly what makes this
        # true unconditionally now: a stage that fails/times out no longer
        # skips the collectors that run after it.
        evidence_preserved_on_timeout=True,
        # npm's sandbox always sinkholes rather than silently dropping -- see sandbox/netsim.
        network_blocked=False,
        network_sinkholed=counts.get("sinkholed_requests", 0) > 0,
        observability_ok=summary.get("observability_ok", True),
        resource_limits_verified=summary.get("resource_limits_ok", True),
        dependency_requests=[dep_request] if dep_request else [],
        remote_payload_attempts=remote_payload_attempts(summary.get("network_iocs")),
        call_coverage=_npm_call_coverage(counts),
    )


_NpmOutcome = tuple[StageOutcome, "str | None", "FailureReasonCode | None"]


def _decide_npm_outcome(summary: dict) -> _NpmOutcome:
    # Checked before observability: running untrusted code without confirmed
    # pids/memory/cpu enforcement is a safety problem even if we could see
    # everything it did perfectly -- see run.sh's RESOURCE_LIMIT_FLAG and
    # collectors/verify-resource-limits.sh's own header for why this exists
    # (gVisor's forbidden --ignore-cgroups configuration silently drops
    # Docker's own --memory/--cpus/--pids-limit enforcement without erroring).
    if not summary.get("resource_limits_ok", True):
        failures = ", ".join(summary.get("resource_limit_failures") or []) or "unverified"
        return (
            StageOutcome.FAILED,
            f"resource-limit enforcement could not be verified: {failures}",
            FailureReasonCode.SANDBOX_START_FAILED,
        )
    # Degraded observability no longer forces outcome to FAILED -- run.sh now keeps running the
    # package when netsim/dns/gvisor-trace fails to start, same as PyPI's _decide_pypi_outcome
    # never gating on _pypi_observability_ok. execution.observability_ok (set unconditionally
    # below via build_npm_execution_report) still carries the degradation through; a stage that
    # actually failed because of it still gets FailureReasonCode.OBSERVABILITY_FAILED via
    # _stage_reason_code below.

    install_ok = bool(summary.get("install_succeeded"))
    require_ok = bool(summary.get("require_or_import_succeeded"))
    if "registry_front_unavailable" in (summary.get("observation_gaps") or []):
        return (
            StageOutcome.PARTIAL,
            "npm registry front was requested but unavailable",
            FailureReasonCode.DEPENDENCY_UNAVAILABLE,
        )
    if install_ok and require_ok:
        return StageOutcome.SUCCEEDED, None, None

    stage_status = {s.get("stage"): s.get("status") for s in summary.get("stages") or []}
    reason: FailureReasonCode | None = None
    if not install_ok:
        reason = _stage_reason_code(
            "install", stage_status.get("install", "failed"), summary
        ) or _install_failure_reason_code(summary)
    elif not require_ok:
        rp_status = stage_status.get("require_probe", "failed")
        reason = _stage_reason_code(
            "require_probe", rp_status, summary
        ) or _require_gap_reason_code(summary)

    any_succeeded = any(v == "succeeded" for v in stage_status.values())
    evidence_exists = install_ok or require_ok or any_succeeded
    if evidence_exists:
        detail = "execution did not fully complete -- see execution.stages for what ran and why not"
        return StageOutcome.PARTIAL, detail, reason
    fallback_reason = reason or FailureReasonCode.NO_ENTRY_POINT
    return StageOutcome.FAILED, "no stage produced usable evidence", fallback_reason


def build_npm_signal_bundle(
    *,
    artifact_path: Path,
    artifact_id: UUID,
    npm_root: Path,
    work_root: Path | None,
    timeout_seconds: int = 240,
    producer_version: str = NPM_ADAPTER_VERSION,
    runner: Callable[[Path, str, Path, int], subprocess.CompletedProcess[str]] | None = None,
) -> SignalBundle:
    """Build the npm SignalBundle from one run.sh invocation.

    ``runner`` defaults to running run.sh as a local subprocess (requires the calling
    process itself to already be on Linux with Docker/gVisor). Pass a different
    callable -- e.g. one that shells the run out to a Multipass VM and copies the logs
    back -- to keep this orchestration on a host that can't run run.sh directly. Any
    substitute must accept the same (npm_root, sample_container_path, work_root,
    timeout_seconds) positional shape and return a CompletedProcess whose stdout
    contains run.sh's own "[+] done: ..." marker and whose logs land under
    work_root/logs, exactly as the local runner leaves them.

    The default is resolved inside the function body (not as a parameter default) so
    that tests can keep monkeypatching the module-level ``run_npm_analysis`` name --
    a parameter default binds to the function object at import time and would no
    longer see a patched module attribute.
    """
    if work_root is None:
        raise ValueError("npm DAST requires an explicit data work root")
    runner = runner or run_npm_analysis
    producer = ProducerInfo(name="hyena-dast-npm", version=producer_version)
    sample_path = stage_sample(artifact_path, work_root / "samples", artifact_id)
    result = runner(
        npm_root,
        sample_path,
        work_root,
        timeout_seconds,
    )
    run_id = extract_run_id(result.stdout)
    retried = ""
    if run_id is None and _host_failure_reason(result) is not None:
        # Clean up once, then run once more. Only once: if the disk
        # is still full after this, another attempt fails the same way. The local
        # sweep only means something when run.sh runs on this machine; a remote
        # runner's run.sh sweeps orphans on the sandbox VM itself before it starts.
        if runner is run_npm_analysis:
            _free_space_for_retry(npm_root)
        result = runner(npm_root, sample_path, work_root, timeout_seconds)
        run_id = extract_run_id(result.stdout)
        retried = " (after one cleanup and retry)"
    if run_id is None:
        # `timeout` on the VM exits 124 when it kills the run. That is a different
        # fact from "run.sh failed": the wall clock ran out, so the package may well
        # have kept working. Reporting it as a plain failure would send the
        # investigation at the runtime instead of the cap. No automatic retry -- a
        # second sandbox launch spends the attested
        # budget, so the operator re-runs the sample deliberately.
        wall_clock = result.returncode == WALL_CLOCK_EXIT_CODE
        reason = (
            "npm run.sh was killed by the wall-clock cap"
            if wall_clock
            else "npm run.sh did not report a completed run"
        )
        return SignalBundle(
            artifact_id=artifact_id,
            producer=producer,
            outcome=StageOutcome.FAILED,
            error=f"{reason}{retried} (exit={result.returncode}): "
            f"{result.stderr[-2000:] or result.stdout[-2000:]}",
            reason_code=_host_failure_reason(result)
            or (
                FailureReasonCode.RUNTIME_TIMEOUT if wall_clock else FailureReasonCode.RUNNER_FAILED
            ),
        )

    summary = load_summary(work_root / "logs", run_id)
    if summary is None:
        return SignalBundle(
            artifact_id=artifact_id,
            producer=producer,
            outcome=StageOutcome.FAILED,
            error=f"npm signal extraction produced no summary.json for run {run_id}",
            reason_code=FailureReasonCode.OBSERVABILITY_FAILED,
        )

    loaded = load_events(work_root / "logs", run_id)
    # Older tests and callers may supply a plain event list while migrating to
    # the bounded loader. Real runs always receive LoadedEvents.
    if isinstance(loaded, list):
        first_at, last_at = _event_time_bounds(loaded)
        loaded = LoadedEvents(
            loaded,
            0,
            {},
            first_at.isoformat() if first_at else None,
            last_at.isoformat() if last_at else None,
        )
    events = loaded.events
    summary = {
        **summary,
        "event_reduction": {
            "aggregated_dependency_requires": int(summary.get("dependency_requires", 0) or 0)
            + loaded.aggregated_dependency_requires,
            "dropped_by_kind": loaded.dropped_by_kind,
            "truncated": bool(loaded.dropped_by_kind),
        },
    }
    run_uuid = uuid4()
    # Inner marks first: they sit inside the coarse "install" stage and describe
    # it more precisely, and the first matching window wins.
    windows = load_phase_marks(work_root / "logs", run_id) + _stage_windows(summary)
    signals = [
        map_event_to_envelope(
            event,
            artifact_id=artifact_id,
            run_id=run_uuid,
            producer=producer,
            stage_windows=windows,
        )
        for event in events
    ]
    summary_envelope = map_summary_to_envelope(
        summary,
        artifact_id=artifact_id,
        run_id=run_uuid,
        producer=producer,
        packet_observation=load_packet_observation(work_root / "logs", run_id),
    )
    try:
        details_snapshot = npm_details_snapshot(work_root / "logs", run_id, artifact_id, run_uuid)
    except Exception as exc:
        details_snapshot = bounded_dast_snapshot(
            artifact_id=artifact_id,
            ecosystem=Ecosystem.NPM,
            source_run_id=run_id,
            bundle_run_id=run_uuid,
            sections={},
            unavailable={
                section: f"npm detail snapshot unavailable ({type(exc).__name__})"
                for section in DAST_DETAIL_SECTIONS
            },
        )
    summary_envelope.payload[DAST_DETAILS_KEY] = details_snapshot.model_dump(mode="json")
    signals.append(summary_envelope)
    # Folded ordinary dependency requires were still observed; counting only the kept
    # rows would read a run that did nothing else as having observed nothing.
    observed_event_signals = (
        len(events) + summary["event_reduction"]["aggregated_dependency_requires"]
    )
    # The destinations as signals, not only as execution.remote_payload_attempts: a
    # consumer that renders signals and not the execution report would otherwise never
    # see where the package tried to send. Built from summary.json's network_iocs, which
    # covers connect()-only destinations that never became a timeline event at all.
    signals.extend(
        network_ioc_signals(
            summary.get("network_iocs"),
            ecosystem="npm",
            artifact_id=artifact_id,
            run_id=run_uuid,
            producer=producer,
            grade=ioc_grade,
        )
    )
    # A summary written before the runtime reported execution coverage carries
    # none of these keys. Reading their absence as "did not succeed" would fail
    # every such run, so the classifier is only asked when the run actually said
    # something about coverage; otherwise this repository's own rules decide.
    reports_coverage = any(
        key in summary for key in ("install_succeeded", "require_or_import_succeeded", "stages")
    )
    if reports_coverage:
        outcome, error, reason_code = _decide_npm_outcome(summary)
    else:
        outcome, error, reason_code = StageOutcome.SUCCEEDED, None, None
    execution = build_npm_execution_report(
        summary,
        events,
        event_time_bounds=(
            summary.get("event_first_at") or loaded.first_event_at,
            summary.get("event_last_at") or loaded.last_event_at,
        ),
    )
    # Two rules meet here and both have to hold.
    #
    # The fail-closed ones come first and are never revisited: a run whose
    # observability collectors did not start, or whose resource limits could not
    # be verified, is FAILED no matter what it appears to have produced. Neither
    # is a judgement about the package.
    #
    # For everything else this repository decides the outcome from what was
    # actually observed, because a run that saw real behaviour and then lost a
    # later step is PARTIAL, not FAILED. Its reason strings are also the specific
    # ones ("npm_require_probe_no_entry_point" says the package has nothing to
    # import, which is not a probe that failed), and they are what the reports and
    # the model input cite. reason_code carries the machine-readable
    # classification alongside them.
    if reason_code not in _FAIL_CLOSED_REASONS:
        detailed = runtime_result_error(summary, result.returncode)
        if detailed:
            error = detailed
        if error:
            # The summary envelope is always appended and the destination signals
            # are a regrouping of the same observations, so "did the run observe
            # anything" is about the event signals, not the total.
            completed_stages = sum(
                1 for stage in summary.get("stages") or [] if stage.get("status") == "succeeded"
            )
            outcome = runtime_result_outcome(
                error,
                observed_signals=observed_event_signals,
                completed_stages=completed_stages,
            )
        if reason_code is None and outcome is not StageOutcome.SUCCEEDED:
            reason_code = _error_reason_code(error, summary)
    return SignalBundle(
        run_id=run_uuid,
        artifact_id=artifact_id,
        producer=producer,
        outcome=outcome,
        error=error,
        reason_code=reason_code,
        execution=execution,
        signals=signals,
    )
