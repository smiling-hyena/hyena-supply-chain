from __future__ import annotations

import json
from pathlib import Path

from scripts.run_synthetic_isolated_e2e import run_synthetic_e2e


def _attestation() -> dict[str, object]:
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


def test_synthetic_fixture_crosses_every_integrated_boundary_without_network_or_execution(
    tmp_path: Path,
) -> None:
    summary = run_synthetic_e2e(tmp_path / "data" / "synthetic-e2e", _attestation())

    assert summary["status"] == "synthetic-e2e-complete"
    assert summary["artifact_identity_verified"] is True
    assert summary["collector_transport"] == "synthetic-in-memory"
    assert summary["dast_outcome"] == "succeeded"
    assert summary["dast_transfer_identity_verified"] is True
    assert summary["package_executed"] is False
    report_path = Path(str(summary["report_path"]))
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["artifact"]["metadata"]["synthetic"] is True
    assert set(report["stage_timings_seconds"]) == {
        "prepare",
        "sast",
        "dast",
        "llm",
        "adjudication",
        "reporter",
    }
    dashboard = json.loads(Path(str(summary["dashboard_input_path"])).read_text(encoding="utf-8"))
    assert dashboard["report_id"] == report["report_id"]
    timings = summary["stage_timings_seconds"]
    assert isinstance(timings, dict)
    assert set(timings) == {
        "collector",
        "artifact_transfer",
        "prepare",
        "sast",
        "dast",
        "llm",
        "adjudication",
        "reporter",
        "dashboard_export",
    }
