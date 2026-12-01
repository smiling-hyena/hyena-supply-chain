"""Validate a sanitized VM readiness attestation.

Two machines, two profiles, because they are isolated in opposite directions.

``dedicated-linux-analysis-vm`` is the synthetic verification machine: it runs no
container runtime at all, and the attestation proves only that a VM is suitable for
synthetic verification. It never grants permission to collect or analyze real package
artifacts.

``dedicated-linux-sandbox-vm`` is the machine the DAST executors drive. It must run
Docker with gVisor, so demanding ``docker_socket_absent`` of it produces an attestation
that contradicts the machine it names. This profile asks the question that the safety profile
actually needs answered -- whether the *sandbox container* can reach the daemon -- and
asks for the controls that make executing collected code on that VM defensible.

This lives in the module rather than in ``scripts/`` because the analysis daemon has to
ask the same question the cycle runner does, and a daemon cannot import a script. The
CLI in ``scripts/analysis_vm_readiness.py`` is a shell over these functions.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

REQUIRED_MOUNT_OPTIONS = frozenset({"nodev", "noexec", "nosuid"})

ANALYSIS_ENVIRONMENT = "dedicated-linux-analysis-vm"
SANDBOX_ENVIRONMENT = "dedicated-linux-sandbox-vm"

# The synthetic verification machine: nothing on it may execute a collected package,
# so the absence of a container runtime is itself the control.
ANALYSIS_REQUIRED_TRUE = (
    "synthetic_only",
    "linux_vm",
    "wsl_absent",
    "container_runtime_absent",
    "host_mounts_absent",
    "docker_socket_absent",
    "docker_services_disabled",
    "firewall_inbound_deny",
    "firewall_outbound_deny",
)

# The sandbox machine: Docker and gVisor are present by design, so the controls are
# about what a sandbox container can reach from inside and what the VM can reach out to.
SANDBOX_REQUIRED_TRUE = (
    "linux_vm",
    "wsl_absent",
    "host_mounts_absent",
    "firewall_inbound_deny",
    "firewall_outbound_deny",
    "external_ip_absent",
    "gvisor_runtime_registered",
    "gvisor_default_runtime",
    "analysis_containers_unprivileged",
    "container_docker_socket_absent",
)


class ReadinessError(RuntimeError):
    """The VM did not satisfy every required isolation control."""


def _require_true(payload: dict[str, Any], field: str) -> None:
    if payload.get(field) is not True:
        raise ReadinessError(f"attestation field {field} must be true")


def validate_readiness(payload: dict[str, Any]) -> None:
    """Reject incomplete, permissive, stale-format, or secret-bearing attestations."""

    if payload.get("template") is True:
        raise ReadinessError("example attestation must not be used as evidence")
    if payload.get("schema_version") != 1:
        raise ReadinessError("unsupported readiness attestation schema")

    environment = payload.get("environment")
    if environment == SANDBOX_ENVIRONMENT:
        _validate_sandbox(payload)
    elif environment == ANALYSIS_ENVIRONMENT:
        _validate_analysis(payload)
    else:
        raise ReadinessError(
            f"attestation environment must be {ANALYSIS_ENVIRONMENT} or {SANDBOX_ENVIRONMENT}"
        )

    _validate_quarantine_volume(payload)
    _validate_generated_at(payload)
    _reject_secrets(payload)


def load_readiness(path: Path) -> dict[str, Any]:
    """Read an attestation file and validate it, or raise ``ReadinessError``."""

    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ReadinessError("attestation must be a JSON object")
    validate_readiness(payload)
    return payload


def _validate_analysis(payload: dict[str, Any]) -> None:
    if payload.get("actual_data_allowed") is not False:
        raise ReadinessError("readiness attestation must not authorize actual package data")
    for field in ANALYSIS_REQUIRED_TRUE:
        _require_true(payload, field)


def _validate_sandbox(payload: dict[str, Any]) -> None:
    """The machine that executes collected packages, and the controls that allow it.

    ``approved_for_collected_artifacts`` is the one field that says out loud what this
    VM is for. A sandbox attestation that leaves it false is describing a machine that
    is not approved to run collected code, and the cycle must not start on it.

    ``analysis_containers_unprivileged`` is about the containers that execute a package,
    not about every container on the VM. The runner container is privileged on purpose:
    it hosts a nested Docker daemon so the analysis containers can be launched under
    ``runsc``. Asking for "no privileged containers anywhere" would be a control nothing
    could satisfy honestly, which is the failure this profile split exists to end.
    """

    _require_true(payload, "approved_for_collected_artifacts")
    for field in SANDBOX_REQUIRED_TRUE:
        _require_true(payload, field)
    if payload.get("docker_present") is not True:
        raise ReadinessError("sandbox VM must attest that Docker is present")


def _validate_quarantine_volume(payload: dict[str, Any]) -> None:
    encrypted = payload.get("encrypted_volume")
    if not isinstance(encrypted, dict):
        raise ReadinessError("encrypted_volume attestation is required")
    for field in ("luks2", "mapper_active", "mounted", "persistent_key_absent"):
        _require_true(encrypted, field)
    if encrypted.get("key_residency") != "external-ephemeral":
        raise ReadinessError("volume key must be injected from external ephemeral storage")
    if encrypted.get("mount_point") != "/var/lib/hyena/quarantine":
        raise ReadinessError("unexpected quarantine mount point")
    options = encrypted.get("mount_options")
    if not isinstance(options, list) or not REQUIRED_MOUNT_OPTIONS.issubset(options):
        raise ReadinessError("quarantine mount must include nodev,noexec,nosuid")

    quarantine = payload.get("quarantine")
    if not isinstance(quarantine, dict):
        raise ReadinessError("quarantine permission attestation is required")
    if quarantine != {"group": "root", "mode": "0700", "owner": "root"}:
        raise ReadinessError("quarantine must be 0700 root:root")


def _validate_generated_at(payload: dict[str, Any]) -> None:
    generated_at = payload.get("generated_at")
    if not isinstance(generated_at, str) or not generated_at.strip():
        raise ReadinessError("generated_at is required")
    try:
        datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
    except ValueError as error:
        raise ReadinessError("generated_at must be ISO-8601") from error


def _reject_secrets(payload: dict[str, Any]) -> None:
    serialized = json.dumps(payload, sort_keys=True).casefold()
    for forbidden in ("key_material", "passphrase", "private_key", "secret"):
        if forbidden in serialized:
            raise ReadinessError("attestation must not contain key material or secrets")
