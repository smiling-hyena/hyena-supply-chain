from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import pytest

from scripts.analysis_vm_readiness import ReadinessError, validate_readiness

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


def complete_attestation() -> dict[str, object]:
    return {
        "schema_version": 1,
        "environment": "dedicated-linux-analysis-vm",
        "generated_at": "2026-08-26T00:00:00Z",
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


def test_complete_synthetic_readiness_attestation_is_accepted() -> None:
    validate_readiness(complete_attestation())


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("template", True, "example attestation"),
        ("actual_data_allowed", True, "must not authorize"),
        ("host_mounts_absent", False, "host_mounts_absent"),
        ("firewall_outbound_deny", False, "firewall_outbound_deny"),
    ],
)
def test_readiness_fails_closed_for_permissive_or_missing_controls(
    field: str, value: object, message: str
) -> None:
    attestation = complete_attestation()
    attestation[field] = value
    with pytest.raises(ReadinessError, match=message):
        validate_readiness(attestation)


def test_readiness_requires_external_ephemeral_key_and_mount_flags() -> None:
    attestation = complete_attestation()
    encrypted = deepcopy(attestation["encrypted_volume"])
    assert isinstance(encrypted, dict)
    encrypted["key_residency"] = "vm-persistent"
    attestation["encrypted_volume"] = encrypted
    with pytest.raises(ReadinessError, match="external ephemeral"):
        validate_readiness(attestation)

    encrypted["key_residency"] = "external-ephemeral"
    encrypted["mount_options"] = ["nodev", "nosuid"]
    with pytest.raises(ReadinessError, match="nodev,noexec,nosuid"):
        validate_readiness(attestation)


def sandbox_attestation() -> dict[str, object]:
    """The machine the DAST executors drive: Docker and gVisor are present by design."""

    return {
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


def test_sandbox_vm_attests_a_running_docker_instead_of_an_absent_one() -> None:
    """The sandbox VM runs Docker. Demanding its absence forced a false attestation."""

    validate_readiness(sandbox_attestation())

    analysis_shaped = sandbox_attestation()
    analysis_shaped["docker_present"] = False
    with pytest.raises(ReadinessError, match="Docker is present"):
        validate_readiness(analysis_shaped)


@pytest.mark.parametrize(
    ("field", "message"),
    [
        ("approved_for_collected_artifacts", "approved_for_collected_artifacts"),
        ("container_docker_socket_absent", "container_docker_socket_absent"),
        ("gvisor_default_runtime", "gvisor_default_runtime"),
        ("analysis_containers_unprivileged", "analysis_containers_unprivileged"),
        ("external_ip_absent", "external_ip_absent"),
        ("firewall_outbound_deny", "firewall_outbound_deny"),
    ],
)
def test_sandbox_readiness_fails_closed_for_each_execution_control(
    field: str, message: str
) -> None:
    attestation = sandbox_attestation()
    attestation[field] = False
    with pytest.raises(ReadinessError, match=message):
        validate_readiness(attestation)


def test_sandbox_profile_still_requires_the_encrypted_quarantine_volume() -> None:
    attestation = sandbox_attestation()
    encrypted = deepcopy(attestation["encrypted_volume"])
    assert isinstance(encrypted, dict)
    encrypted["mounted"] = False
    attestation["encrypted_volume"] = encrypted
    with pytest.raises(ReadinessError, match="mounted"):
        validate_readiness(attestation)


def test_unknown_environment_is_refused_rather_than_treated_as_analysis() -> None:
    attestation = sandbox_attestation()
    attestation["environment"] = "some-other-machine"
    with pytest.raises(ReadinessError, match="environment must be"):
        validate_readiness(attestation)


def test_analysis_vm_is_created_from_fresh_ubuntu_not_a_dast_clone() -> None:
    manager = (REPOSITORY_ROOT / "scripts/isolation/Manage-AnalysisVm.ps1").read_text(
        encoding="utf-8"
    )

    assert '[string]$BaseSource = "24.04"' in manager
    assert (
        'Invoke-CheckedCommand "multipass" @("launch", $BaseSource, "--name", $VmName)' in manager
    )
    assert 'Invoke-CheckedCommand "multipass" @("stop", $VmName)' in manager
    assert 'multipass" @("clone"' not in manager
    assert "dast-vm" not in manager
