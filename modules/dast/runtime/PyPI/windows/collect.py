"""The two ways to get a GuestOutcome: run a KVM guest, or read a stored run.

`analyze.analyze()` takes `collect` as an argument so these are interchangeable. A
re-grade of an old run therefore goes through exactly the same analysis code as a live
one -- there is no second path that could drift.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path

from PyPI.backend.app import instrumentation, runner_source
from PyPI.backend.app.sinkhole import Sinkhole
from PyPI.windows import sandbox
from PyPI.windows.analyze import GuestOutcome
from PyPI.windows.guest_agent import WIN_AUDIT_ADDENDUM

GUEST_WORKSPACE = r"C:\workspace"
GUEST_HARNESS = r"C:\Dast\run"
GUEST_RUN_JSON = rf"{GUEST_WORKSPACE}\guest-run.json"
GUEST_REQUEST_JSON = rf"{GUEST_WORKSPACE}\request.json"
GUEST_ENV_LOG = rf"{GUEST_WORKSPACE}\_env-access.log"
GUEST_CODE_LOG = rf"{GUEST_WORKSPACE}\_code-exec.log"

BOOT_TIMEOUT_S = 240
_SAFE_WHEEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*\.whl$")


def _guest_artifact_name(artifact: Path) -> str:
    """Keep the full wheel name because pip validates all wheel filename tags."""
    if artifact.suffix.lower() == ".whl":
        if not _SAFE_WHEEL_NAME.fullmatch(artifact.name):
            raise ValueError("unsafe Windows wheel filename")
        return artifact.name
    return "artifact" + "".join(artifact.suffixes[-2:])


def _json_lines(text: str) -> list[dict]:
    rows = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def _wait_for_agent(guest: sandbox.Guest, timeout_s: int = BOOT_TIMEOUT_S) -> bool:
    """Windows takes a while to boot. Poll the agent rather than sleeping a fixed time."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if sandbox.agent_ready(guest):
            return True
        time.sleep(5)
    return False


def from_vm(
    artifact: Path,
    *,
    domain: str,
    base_image: Path,
    overlay: Path,
    controls: dict,
    analysis_id: str,
    run_dir: Path,
    agent_source: Path | None = None,
    sysmon_out: Path | None = None,
    connect: str = "qemu:///system",
    analysis_task: str = r"\Dast\Analyze",
) -> GuestOutcome:
    """Drive one guest run and return everything observed.

    The order is not arbitrary:

        fresh overlay -> start -> wait for agent -> check sysmon -> stage files
        -> run -> check sysmon again -> collect -> stop -> discard overlay

    The second Sysmon check is the one people forget. Checking only before the run would
    pass a service that died halfway as a clean observation.

    `controls` is what the operator's provisioning asserts about this guest. This adds
    the live checks it can make itself and claims nothing more.
    """
    artifact_name = _guest_artifact_name(artifact)
    run_dir.mkdir(parents=True, exist_ok=True)
    sinkhole = Sinkhole(run_dir, analysis_id)
    sinkhole.start()
    errors: list[str] = []
    live = dict(controls)
    live.update({
        "fresh_overlay": False,
        "vm_isolated": False,
        "no_host_share": False,
        "network_sinkholed": False,
        "harness_immutable": False,
        "resource_limits": False,
        "observation_agent": False,
        "observation_sysmon": False,
        "guest_not_admin": False,
    })
    if not sinkhole.active or not sinkhole.bridge_interface or not sinkhole.subnet:
        errors.append(f"Windows sinkhole did not start: {sinkhole.status}")
        if sinkhole.active:
            sinkhole.stop()
        return GuestOutcome(
            sinkhole_status=sinkhole.status,
            attestation=sandbox.attest(live).as_payload(),
            errors=errors,
        )
    network_guard = sandbox.HostNetworkGuard(
        bridge=sinkhole.bridge_interface,
        subnet=sinkhole.subnet,
        gateway=sinkhole.bind_ip,
        analysis_id=analysis_id,
    )
    if not network_guard.start():
        errors.append("could not install host-input isolation for the Windows guest")
        sinkhole.stop()
        sinkhole.ca_key.unlink(missing_ok=True)
        return GuestOutcome(
            sinkhole_status=sinkhole.status,
            attestation=sandbox.attest(live).as_payload(),
            errors=errors,
        )

    guest = sandbox.Guest(
        domain=domain, base_image=base_image, overlay=overlay, connect=connect,
        bridge=sinkhole.bridge_interface,
    )
    guest_run: dict = {}
    records: list[dict] = []
    env_log: list[dict] = []
    code_log: list[dict] = []
    overlay_created = False
    domain_started = False
    teardown_error: Exception | None = None
    try:
        sandbox.create_overlay(guest)
        overlay_created = True
        live["fresh_overlay"] = True
        sandbox.start(guest)
        domain_started = True
        # start() rejects non-KVM templates, host shares, extra disks and missing
        # CPU/RAM caps before libvirt sees the transient domain.
        live["vm_isolated"] = True
        live["no_host_share"] = True
        live["resource_limits"] = True

        if not _wait_for_agent(guest):
            errors.append(f"guest agent never answered within {BOOT_TIMEOUT_S}s")
        else:
            live["network_sinkholed"] = sandbox.configure_guest_network(
                guest, sinkhole.subnet, sinkhole.bind_ip
            )
            live["observation_sysmon"] = sandbox.sysmon_running(guest)
            if not live["network_sinkholed"]:
                errors.append("guest NIC could not be attached to the sinkhole")
            elif not live["observation_sysmon"]:
                errors.append("Sysmon service is not running")
            elif not sandbox.analysis_task_ready(guest, analysis_task):
                errors.append(
                    f"scheduled task {analysis_task} is missing or is not a limited-user task"
                )
            else:
                staged = {
                    rf"{GUEST_HARNESS}\guest_agent.py": (
                        agent_source.read_bytes() if agent_source is not None else b""
                    ),
                    rf"{GUEST_WORKSPACE}\{artifact_name}": artifact.read_bytes(),
                    rf"{GUEST_WORKSPACE}\mitm-ca.pem": sinkhole.ca_pem.read_bytes(),
                    rf"{GUEST_HARNESS}\sitecustomize.py": (
                        instrumentation.bootstrap_source() + WIN_AUDIT_ADDENDUM
                    ).encode("utf-8"),
                    rf"{GUEST_HARNESS}\{runner_source.IMPORT_SWEEP_SCRIPT_NAME}": (
                        runner_source.import_sweep_source().encode("utf-8")
                    ),
                    rf"{GUEST_HARNESS}\{runner_source.CALL_SWEEP_SCRIPT_NAME}": (
                        runner_source.call_sweep_source().encode("utf-8")
                    ),
                    GUEST_REQUEST_JSON: json.dumps({
                        "python": "python.exe",
                        "agent": rf"{GUEST_HARNESS}\guest_agent.py",
                        "artifact": rf"{GUEST_WORKSPACE}\{artifact_name}",
                    }).encode("utf-8"),
                }
                if not staged[rf"{GUEST_HARNESS}\guest_agent.py"]:
                    raise sandbox.GuestCommandFailed("guest agent source was not supplied")
                for path, data in staged.items():
                    sandbox.write_guest_file(guest, path, data)

                trusted = sandbox.guest_exec(
                    guest,
                    "certutil.exe",
                    ["-addstore", "-f", "Root", rf"{GUEST_WORKSPACE}\mitm-ca.pem"],
                    timeout_s=60,
                )
                if trusted.get("exitcode"):
                    raise sandbox.GuestCommandFailed(
                        f"could not trust the per-run sinkhole CA: "
                        f"{(trusted.get('stderr') or '').strip()[:300]}"
                    )

                # Staging and NIC setup are harness activity.  The exported log
                # starts immediately before untrusted package execution.
                removed = sandbox.guest_exec(
                    guest,
                    "powershell.exe",
                    [
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        (
                            f"if (Test-Path -LiteralPath '{GUEST_RUN_JSON}') {{ "
                            f"Remove-Item -LiteralPath '{GUEST_RUN_JSON}' -Force "
                            "-ErrorAction Stop }"
                        ),
                    ],
                    timeout_s=60,
                )
                if removed.get("exitcode"):
                    raise sandbox.GuestCommandFailed("could not clear the previous guest result")
                sandbox.clear_sysmon(guest)
                raw_guest_run = sandbox.run_analysis_task(
                    guest, analysis_task, result_path=GUEST_RUN_JSON
                )

                live["observation_sysmon"] = (
                    live["observation_sysmon"] and sandbox.sysmon_running(guest)
                )
                try:
                    guest_run = json.loads(raw_guest_run or "{}")
                except json.JSONDecodeError as exc:
                    errors.append(f"could not read guest-run.json: {exc}")
                    guest_run = {}
                if not isinstance(guest_run, dict):
                    guest_run = {}
                    errors.append("guest-run.json was not an object")
                live["observation_agent"] = guest_run.get("instrumentation_ready") is True
                live["guest_not_admin"] = guest_run.get("is_admin") is False
                live["harness_immutable"] = guest_run.get("harness_writable") is False
                if not live["observation_agent"]:
                    errors.append("guest Python instrumentation was not ready")
                if not live["guest_not_admin"]:
                    errors.append("analysis process did not prove it ran as a standard user")
                if not live["harness_immutable"]:
                    errors.append("analysis user could write to the trusted harness directory")

                records = sandbox.collect_sysmon(guest, sysmon_out)
                env_log = _json_lines(_safe_read(guest, GUEST_ENV_LOG))
                code_log = _json_lines(_safe_read(guest, GUEST_CODE_LOG))
    except (sandbox.GuestCommandFailed, subprocess.TimeoutExpired, OSError) as exc:
        errors.append(f"Windows guest run failed: {exc}")
    finally:
        if domain_started:
            try:
                sandbox.stop(guest)
            except (sandbox.GuestCommandFailed, subprocess.TimeoutExpired) as exc:
                teardown_error = exc
        if teardown_error is None and overlay_created:
            sandbox.discard_overlay(guest)
        if teardown_error is None:
            network_guard.stop()
            sinkhole.stop()
            sinkhole.ca_key.unlink(missing_ok=True)

    if teardown_error is not None:
        # Do not remove the overlay or the sinkhole network while an untrusted
        # VM may still be alive.  This is a hard failure, not a partial report.
        raise sandbox.GuestCommandFailed(
            f"Windows analysis domain could not be stopped; containment left in place: "
            f"{teardown_error}"
        )

    attestation = sandbox.attest(live).as_payload()
    _store_raw_run(run_dir, guest_run, records, env_log, code_log, attestation, sinkhole)
    return GuestOutcome(
        sysmon_records=records,
        stages=guest_run.get("stages") or [],
        harness_pids=guest_run.get("harness_pids") or [],
        file_read_records=guest_run.get("file_read_records") or [],
        env_log=env_log,
        code_log=code_log,
        declared_deps=guest_run.get("declared_deps") or [],
        discovered_modules=guest_run.get("discovered_modules") or [],
        imported_modules=guest_run.get("imported_modules") or [],
        call_coverage=guest_run.get("call_coverage") or {},
        sinkhole_records=sinkhole.records(),
        sinkhole_dns_records=sinkhole.dns_records(),
        sinkhole_status=sinkhole.status,
        infra_ips={sinkhole.bind_ip},
        attestation=attestation,
        guest_identity=guest_run.get("identity") or {},
        errors=errors + (guest_run.get("errors") or []),
    )


def _store_raw_run(
    run_dir: Path,
    guest_run: dict,
    records: list[dict],
    env_log: list[dict],
    code_log: list[dict],
    attestation: dict,
    sinkhole: Sinkhole,
) -> None:
    payloads = {
        "guest-run.json": guest_run,
        "sysmon.json": records,
        "env-log.json": env_log,
        "code-log.json": code_log,
        "attestation.json": attestation,
        "sinkhole.json": sinkhole.records(),
        "sinkhole-dns.json": sinkhole.dns_records(),
        "sinkhole-status.json": sinkhole.status,
    }
    for name, payload in payloads.items():
        (run_dir / name).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )


def _safe_read(guest: sandbox.Guest, path: str) -> str:
    """A missing optional log is not a run failure -- the instrumentation may not have
    written one. A failure to read it is recorded by the caller through the channel
    check, not by raising here."""
    try:
        return sandbox.read_guest_file(guest, path)
    except (sandbox.GuestCommandFailed, subprocess.TimeoutExpired):
        return ""


def from_stored(run_dir: Path) -> GuestOutcome:
    """Re-analyse a run that was already collected, with no VM involved."""
    def load(name, default):
        path = run_dir / name
        if not path.exists():
            return default
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return default

    guest_run = load("guest-run.json", {})
    return GuestOutcome(
        sysmon_records=load("sysmon.json", []),
        stages=guest_run.get("stages") or [],
        harness_pids=guest_run.get("harness_pids") or [],
        file_read_records=guest_run.get("file_read_records") or [],
        fs_diff=load("fs-diff.json", {"created": [], "modified": [], "deleted": []}),
        env_log=load("env-log.json", []),
        code_log=load("code-log.json", []),
        declared_deps=guest_run.get("declared_deps") or [],
        discovered_modules=guest_run.get("discovered_modules") or [],
        imported_modules=guest_run.get("imported_modules") or [],
        call_coverage=guest_run.get("call_coverage") or {},
        sinkhole_records=load("sinkhole.json", []),
        sinkhole_dns_records=load("sinkhole-dns.json", []),
        sinkhole_status=load("sinkhole-status.json", None),
        attestation=load("attestation.json", {}),
        guest_identity=guest_run.get("identity") or {},
        errors=guest_run.get("errors") or [],
    )
