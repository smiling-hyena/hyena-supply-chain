"""What the cycle runner refuses to start on.

These are the checks that separate "the analyzer works" from "the run will work". The
analyzer is exercised on every commit; the VM, the transport and the environment are
touched only when a cycle begins, so the first run after an improvement is where weeks
of drift arrive at once. Each test below is one way a cycle could be lost.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from hyena_dast import preconditions as pre
from hyena_dast.safety import DastSafetyProfile

from scripts import cycle_preconditions as shell


class _Transport:
    """Answers the runtime probe with a fixed set of flags that were 'found'."""

    def __init__(self, found: set[str] | None = None) -> None:
        self.found = (
            found
            if found is not None
            else {pattern for _, pattern, _ in pre._LAUNCH_FLAGS}
            | {pattern for _, patterns, _ in pre._PER_RUNTIME_FLAGS for pattern in patterns}
            | {pattern for *_, pattern, _ in pre._EXECUTOR_FLAGS}
        )
        self.target = "fixture-vm"

    def exec(self, script: str, *, timeout: float | None = None) -> Any:
        hit = any(pattern in script for pattern in self.found)
        return subprocess.CompletedProcess(script, 0, "/path/to/file\n" if hit else "", "")


def _attestation(tmp_path: Path, **overrides: object) -> Path:
    payload: dict[str, object] = {
        "schema_version": 1,
        "environment": "dedicated-linux-analysis-vm",
        "generated_at": "2026-09-09T00:00:00Z",
        "synthetic_only": True,
        "actual_data_allowed": False,
        "linux_vm": True,
        "wsl_absent": True,
        "container_runtime_absent": True,
        "host_mounts_absent": True,
        "docker_socket_absent": True,
        "docker_services_disabled": True,
        "firewall_inbound_deny": True,
        "firewall_outbound_deny": True,
        "encrypted_volume": {
            "luks2": True,
            "mapper_active": True,
            "mounted": True,
            "mount_point": "/var/lib/hyena/quarantine",
            "mount_options": ["nodev", "noexec", "nosuid"],
            "key_residency": "external-ephemeral",
            "persistent_key_absent": True,
        },
        "quarantine": {"owner": "root", "group": "root", "mode": "0700"},
    }
    payload.update(overrides)
    path = tmp_path / "attestation.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _preflight(tmp_path: Path, *, failures: list[str] | None = None) -> Path:
    path = tmp_path / "preflight.json"
    path.write_text(
        json.dumps(
            {
                "vm": "fixture-vm",
                "outcome": "succeeded",
                "checks": [{"check": "process", "value": 3, "ok": True}],
                "failures": failures or [],
                "facts": {
                    "cleanup_verified": True,
                    "metadata_endpoint_blocked": True,
                    "credentials_absent": True,
                },
            }
        ),
        encoding="utf-8",
    )
    return path


def _env(monkeypatch: pytest.MonkeyPatch, **values: str) -> None:
    for name in (*pre.REQUIRED_ENVIRONMENT, *pre.SSH_ENVIRONMENT, "HYENA_DAST_TRANSPORT"):
        monkeypatch.delenv(name, raising=False)
    for name, value in values.items():
        monkeypatch.setenv(name, value)


def test_a_missing_model_endpoint_stops_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without it the LLM runtime falls back to a deterministic stub.

    The run then completes and records verdicts no model produced, which is worse than
    failing: the numbers look like a measurement.
    """

    _env(monkeypatch, HYENA_LLM_API_KEY="k", HYENA_DAST_VM_NAME="vm")

    with pytest.raises(pre.PreconditionError, match="HYENA_LLM_BASE_URL"):
        pre.require_environment()


def test_a_half_configured_ssh_transport_stops_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    """Asking for ssh without a destination must not quietly use the local VM."""

    _env(
        monkeypatch,
        HYENA_LLM_BASE_URL="http://127.0.0.1:8080",
        HYENA_LLM_API_KEY="k",
        HYENA_DAST_VM_NAME="vm",
        HYENA_DAST_TRANSPORT="ssh",
    )

    with pytest.raises(pre.PreconditionError, match="HYENA_DAST_SSH_DESTINATION"):
        pre.require_environment()


def test_a_complete_environment_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _env(
        monkeypatch,
        HYENA_LLM_BASE_URL="http://127.0.0.1:8080",
        HYENA_LLM_API_KEY="k",
        HYENA_DAST_VM_NAME="vm",
    )

    pre.require_environment()


def test_the_profile_is_built_from_evidence_not_from_a_literal(tmp_path: Path) -> None:
    """Every field the profile asserts has to name where it came from.

    The runner used to write eighteen of these as ``True``, including
    ``synthetic_smoke_passed`` on a runner that ran no smoke.
    """

    preconditions = pre.gather(
        attestation_path=_attestation(tmp_path),
        preflight_report_path=_preflight(tmp_path),
        transport=_Transport(),  # type: ignore[arg-type]
        accept_unproven=True,
    )

    profile = pre.build_profile(preconditions, executor_name="multipass-npm", max_runs=10)

    assert isinstance(profile, DastSafetyProfile)
    assert profile.synthetic_smoke_passed is True
    assert preconditions.facts["synthetic_smoke_passed"].source.startswith("preflight:")
    assert preconditions.facts["linux_runtime"].source.startswith("attestation:")
    assert preconditions.facts["resource_limits"].source.startswith("runtime-probe:")


def test_a_silent_preflight_channel_is_not_a_passed_smoke(tmp_path: Path) -> None:
    """A pre-flight that reported failures must not produce a profile claiming a smoke."""

    preconditions = pre.gather(
        attestation_path=_attestation(tmp_path),
        preflight_report_path=_preflight(tmp_path, failures=["the process channel is quiet"]),
        transport=_Transport(),  # type: ignore[arg-type]
        accept_unproven=True,
    )

    with pytest.raises(pre.PreconditionError, match="synthetic_smoke_passed"):
        pre.build_profile(preconditions, executor_name="multipass-npm", max_runs=10)


def test_a_runtime_that_does_not_enforce_a_pid_limit_stops_the_run(tmp_path: Path) -> None:
    """The probe reads the runtime as installed, not as committed.

    A root-owned resource-limit stamp would let the safety gate pass while the run
    dies recording that it had.
    """

    without_limits = {pattern for _, pattern, _ in pre._LAUNCH_FLAGS if "pids-limit" not in pattern}
    preconditions = pre.gather(
        attestation_path=_attestation(tmp_path),
        preflight_report_path=_preflight(tmp_path),
        transport=_Transport(found=without_limits),  # type: ignore[arg-type]
        accept_unproven=True,
    )

    with pytest.raises(pre.PreconditionError, match="resource_limits"):
        pre.build_profile(preconditions, executor_name="multipass-npm", max_runs=10)


def test_an_attestation_that_denies_a_property_stops_the_run(tmp_path: Path) -> None:
    """The attestation is validated before anything is read out of it.

    ``validate_readiness`` refuses the document itself, so the run stops one layer
    earlier than the profile. Either way it stops, which is the property under test.
    """

    from scripts.analysis_vm_readiness import ReadinessError

    with pytest.raises((ReadinessError, pre.PreconditionError), match="docker_socket_absent"):
        pre.gather(
            attestation_path=_attestation(tmp_path, docker_socket_absent=False),
            preflight_report_path=_preflight(tmp_path),
            transport=_Transport(),  # type: ignore[arg-type]
            accept_unproven=True,
        )


def _sandbox_attestation(tmp_path: Path, **overrides: object) -> Path:
    payload: dict[str, object] = {
        "schema_version": 1,
        "environment": "dedicated-linux-sandbox-vm",
        "generated_at": "2026-09-10T00:00:00Z",
        "approved_for_collected_artifacts": True,
        "linux_vm": True,
        "wsl_absent": True,
        "host_mounts_absent": True,
        "firewall_inbound_deny": True,
        "firewall_outbound_deny": True,
        "external_ip_absent": True,
        "docker_present": True,
        "gvisor_runtime_registered": True,
        "gvisor_default_runtime": True,
        "analysis_containers_unprivileged": True,
        "container_docker_socket_absent": True,
        "encrypted_volume": {
            "luks2": True,
            "mapper_active": True,
            "mounted": True,
            "mount_point": "/var/lib/hyena/quarantine",
            "mount_options": ["nodev", "noexec", "nosuid"],
            "key_residency": "external-ephemeral",
            "persistent_key_absent": True,
        },
        "quarantine": {"owner": "root", "group": "root", "mode": "0700"},
    }
    payload.update(overrides)
    path = tmp_path / "sandbox-attestation.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_a_cycle_refuses_a_synthetic_only_attestation(tmp_path: Path) -> None:
    """A cycle runs collected packages; only the sandbox profile authorizes that.

    The validator accepts both profiles, so the runner must check the profile itself,
    or a cycle could run on an attestation describing a machine without Docker.
    """

    with pytest.raises(pre.PreconditionError, match="dedicated-linux-sandbox-vm"):
        pre.require_collected_artifact_attestation(_attestation(tmp_path))

    pre.require_collected_artifact_attestation(_sandbox_attestation(tmp_path))


def test_sandbox_vm_socket_fact_comes_from_the_container_not_the_machine(
    tmp_path: Path,
) -> None:
    """The profile asks whether the analysed code can reach the daemon.

    On the sandbox VM the daemon must be running, so the fact is established from
    whether the socket is passed into the container. Reading the machine-level field
    there is what let an attestation claim an absent daemon on a machine running one.
    """

    preconditions = pre.gather(
        attestation_path=_sandbox_attestation(tmp_path),
        preflight_report_path=_preflight(tmp_path),
        transport=_Transport(),  # type: ignore[arg-type]
        accept_unproven=True,
    )

    assert preconditions.facts["docker_socket_absent"].value is True


def test_sandbox_vm_that_exposes_the_socket_to_the_container_stops_the_run(
    tmp_path: Path,
) -> None:
    from scripts.analysis_vm_readiness import ReadinessError

    with pytest.raises(
        (ReadinessError, pre.PreconditionError), match="container_docker_socket_absent"
    ):
        pre.gather(
            attestation_path=_sandbox_attestation(tmp_path, container_docker_socket_absent=False),
            preflight_report_path=_preflight(tmp_path),
            transport=_Transport(),  # type: ignore[arg-type]
            accept_unproven=True,
        )


def test_unproven_fields_are_refused_unless_they_are_accepted_on_the_record(
    tmp_path: Path,
) -> None:
    """Six profile fields have no check yet. They fail closed.

    Accepting them is possible, but it is written into the evidence report, so a run
    produced that way cannot be mistaken afterwards for a verified one.
    """

    preconditions = pre.gather(
        attestation_path=_attestation(tmp_path),
        preflight_report_path=_preflight(tmp_path),
        transport=_Transport(),  # type: ignore[arg-type]
        accept_unproven=False,
    )

    with pytest.raises(pre.PreconditionError, match="artifact_read_only"):
        pre.build_profile(preconditions, executor_name="multipass-pypi", max_runs=10)

    accepted = pre.gather(
        attestation_path=_attestation(tmp_path),
        preflight_report_path=_preflight(tmp_path),
        transport=_Transport(),  # type: ignore[arg-type]
        accept_unproven=True,
    )
    assert accepted.facts["artifact_read_only"].source.startswith("UNPROVEN")
    # Measured by the pre-flight rather than accepted, since the gate reads it
    # out of that report.
    assert accepted.facts["cleanup_verified"].source.startswith("preflight:")
    assert "facts" in accepted.as_report()
    assert any("not used as a measured value" in note for note in accepted.notes)


def test_a_failed_preflight_refuses_before_anything_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pre-flight is a gate, not a report someone reads afterwards."""

    def failing(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(command, 1)

    monkeypatch.setattr(shell.subprocess, "run", failing)

    with pytest.raises(pre.PreconditionError, match="preflight check"):
        shell.run_preflight(
            work_root=tmp_path / "work", report_path=tmp_path / "preflight.json", vm="fixture-vm"
        )


def test_a_per_run_workspace_must_be_shown_by_every_runtime(tmp_path: Path) -> None:
    """One ecosystem's evidence does not establish a profile-wide field.

    npm names its per-run directories after RUN_ID and PyPI builds each analysis in a
    temporary directory. A match in one runtime says nothing about the other, so the
    fact is established only when both show it.
    """

    npm_only = {pattern for _, pattern, _ in pre._LAUNCH_FLAGS}
    npm_only |= {pre._PER_RUNTIME_FLAGS[0][1][0]}
    npm_only |= {pattern for *_, pattern, _ in pre._EXECUTOR_FLAGS}

    preconditions = pre.gather(
        attestation_path=_attestation(tmp_path),
        preflight_report_path=_preflight(tmp_path),
        transport=_Transport(found=npm_only),  # type: ignore[arg-type]
        accept_unproven=True,
    )

    assert preconditions.facts["per_run_workspace"].value is False
    with pytest.raises(pre.PreconditionError, match="per_run_workspace"):
        pre.build_profile(preconditions, executor_name="multipass-npm", max_runs=10)


def test_per_run_workspace_is_no_longer_accepted_without_evidence() -> None:
    """It moved out of the unproven list, so accept_unproven cannot supply it."""

    assert "per_run_workspace" not in pre.UNPROVEN_FIELDS
    assert "artifact_read_only" in pre.UNPROVEN_FIELDS


def test_npm_evidence_does_not_speak_for_pypi(tmp_path: Path) -> None:
    """One profile field, two machines.

    npm mounts the sample tree read-only, so for an npm run the artifact really is
    read-only. PyPI copies the distribution into the per-run workspace, which is
    mounted rw, so the same claim would be false there. The npm executor gets the
    probe's answer; the PyPI executor still has to accept the field as unproven.
    """

    preconditions = pre.gather(
        attestation_path=_attestation(tmp_path),
        preflight_report_path=_preflight(tmp_path),
        transport=_Transport(),  # type: ignore[arg-type]
        accept_unproven=True,
    )

    assert preconditions.facts["artifact_read_only@npm"].source.startswith("runtime-probe:")
    assert preconditions.facts["artifact_read_only"].source.startswith("UNPROVEN")

    npm = pre.build_profile(preconditions, executor_name="multipass-npm", max_runs=10)
    pypi = pre.build_profile(preconditions, executor_name="multipass-pypi", max_runs=10)

    assert npm.artifact_read_only is True
    assert pypi.artifact_read_only is True  # accepted without evidence, and recorded as such


def test_an_npm_runtime_that_stopped_mounting_samples_read_only_stops_that_run(
    tmp_path: Path,
) -> None:
    without_read_only = {pattern for _, pattern, _ in pre._LAUNCH_FLAGS}
    without_read_only |= {
        pattern for _, patterns, _ in pre._PER_RUNTIME_FLAGS for pattern in patterns
    }

    preconditions = pre.gather(
        attestation_path=_attestation(tmp_path),
        preflight_report_path=_preflight(tmp_path),
        transport=_Transport(found=without_read_only),  # type: ignore[arg-type]
        accept_unproven=True,
    )

    with pytest.raises(pre.PreconditionError, match="artifact_read_only"):
        pre.build_profile(preconditions, executor_name="multipass-npm", max_runs=10)


def test_a_preflight_that_left_containers_behind_stops_the_run(tmp_path: Path) -> None:
    """The one safety field no grep can answer.

    Whether the sandbox tore itself down is only knowable after something ran in it,
    so the pre-flight measures it and the gate reads the measurement.
    """

    report = tmp_path / "preflight.json"
    report.write_text(
        json.dumps(
            {
                "vm": "fixture-vm",
                "outcome": "succeeded",
                "checks": [{"check": "cleanup", "value": 3, "ok": False}],
                "failures": [],
                "facts": {
                    "cleanup_verified": False,
                    "metadata_endpoint_blocked": True,
                    "credentials_absent": True,
                },
            }
        ),
        encoding="utf-8",
    )

    preconditions = pre.gather(
        attestation_path=_attestation(tmp_path),
        preflight_report_path=report,
        transport=_Transport(),  # type: ignore[arg-type]
        accept_unproven=True,
    )

    with pytest.raises(pre.PreconditionError, match="cleanup_verified"):
        pre.build_profile(preconditions, executor_name="multipass-npm", max_runs=10)


def test_what_is_left_unproven_is_named_and_small() -> None:
    """One, for a stated reason.

    ``artifact_read_only`` is proven for npm and is genuinely false for PyPI, which
    copies the distribution into a writable per-run workspace. It stays here for the
    PyPI executor until that path changes.
    """

    assert set(pre.UNPROVEN_FIELDS) == {"artifact_read_only"}


def test_the_preflight_measurements_reach_the_profile(tmp_path: Path) -> None:
    """Three fields the pre-flight measures rather than the probe reads.

    Whether the sandbox tore itself down, whether the fixture's request for the cloud
    metadata address ended at the sinkhole, and whether the VM's own environment
    carries credential-shaped variables. None of the three is answerable by grepping
    the runtime.
    """

    report = tmp_path / "preflight.json"
    report.write_text(
        json.dumps(
            {
                "vm": "fixture-vm",
                "outcome": "succeeded",
                "checks": [],
                "failures": [],
                "facts": {
                    "cleanup_verified": True,
                    "metadata_endpoint_blocked": False,
                    "credentials_absent": True,
                },
            }
        ),
        encoding="utf-8",
    )

    preconditions = pre.gather(
        attestation_path=_attestation(tmp_path),
        preflight_report_path=report,
        transport=_Transport(),  # type: ignore[arg-type]
        accept_unproven=True,
    )

    assert preconditions.facts["metadata_endpoint_blocked"].source.startswith("preflight:")
    with pytest.raises(pre.PreconditionError, match="metadata_endpoint_blocked"):
        pre.build_profile(preconditions, executor_name="multipass-npm", max_runs=10)
