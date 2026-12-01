"""The attestation the analysis plane writes for a replaced sandbox VM.

It replaces a person reading the machine, so what matters is that a machine that is not
closed cannot be attested: every check reads the machine, and anything unreadable or
unexpected is a refusal rather than a pass.
"""

from __future__ import annotations

import base64
import json
import subprocess
from datetime import UTC, datetime
from typing import Any

import pytest
from hyena_dast import sandbox_attestation as sa
from hyena_dast.vm_readiness import validate_readiness

NOW = datetime(2026, 9, 14, 2, 7, 45, tzinfo=UTC)

HEALTHY: dict[str, str] = {
    "uname": "Linux 7.0.0-1011-gcp",
    "proc_version": "Linux version 7.0.0-1011-gcp (buildd@lcy02) #11-Ubuntu SMP",
    "wsl_interop": "no",
    "md_name": "dast-vm-01rc=0",
    "md_zone": "projects/000000000000/zones/asia-northeast3-arc=0",
    "md_ip": "10.20.30.9rc=0",
    "md_access": "rc=0",
    "md_accounts": "rc=0",
    "md_source": "10.20.30.6/32rc=0",
    "image": "built_at=2026-09-13T16:09:54Z\nruntime_commit=0000000",
    "docker_info": json.dumps(
        {
            "ServerVersion": "29.8.0",
            "DefaultRuntime": "runsc",
            "Runtimes": {"runc": {}, "runsc": {}, "runsc-trace": {}, "runsc-trace-slot1": {}},
        }
    ),
    "ipt_input": "\n".join(
        [
            "-P INPUT DROP",
            "-A INPUT -i lo -j ACCEPT",
            "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            "-A INPUT -s 35.235.240.0/20 -p tcp -m tcp --dport 22 -j ACCEPT",
            "-A INPUT -s 10.20.30.6/32 -p tcp -m tcp --dport 22 -j ACCEPT",
        ]
    ),
    "ipt_output": "\n".join(
        [
            "-P OUTPUT DROP",
            "-A OUTPUT -o lo -j ACCEPT",
            "-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            "-A OUTPUT -d 169.254.169.254/32 -p tcp -m tcp --dport 80 -j ACCEPT",
            "-A OUTPUT -d 169.254.169.254/32 -p udp -m udp --dport 53 -j ACCEPT",
        ]
    ),
    "ipt_forward": "-P FORWARD DROP",
    "shared_mounts": "",
    "quarantine": json.dumps(
        {
            "luks2": True,
            "mapper_active": True,
            "mounted": True,
            "mount_point": "/var/lib/hyena/quarantine",
            "mount_options": "rw,nosuid,nodev,noexec,relatime",
            "persistent_key_absent": True,
            "quarantine": {"owner": "root", "group": "root", "mode": "0700"},
        }
    ),
    "crypttab": "",
    "npm_flags": "      2 --cap-drop=ALL\n      2 --read-only\n      1 no-new-privileges=true",
    "pypi_flags": '      2 "--cap-drop"\n      3 "--read-only"\n      2 no-new-privileges',
    "socket_refs": "",
    "privileged_refs": "",
    "trace_slots": "runsc-trace /tmp/a.sock /tmp/a.lock\nrunsc-trace-slot1 /tmp/b.sock /tmp/b.lock",
}


def _judge(**changes: str) -> tuple[dict[str, Any], list[str]]:
    return sa.judge({**HEALTHY, **changes}, now=NOW)


def test_a_closed_machine_is_attested_and_passes_the_validator() -> None:
    payload, failures = _judge()

    assert failures == []
    validate_readiness(payload)
    assert payload["approved_for_collected_artifacts"] is True
    assert "standing decision" in payload["_note"]
    assert payload["machine"].startswith("dast-vm-01 (asia-northeast3-a, internal 10.20.30.9")


@pytest.mark.parametrize(
    ("changes", "failure"),
    [
        (
            {"ipt_input": HEALTHY["ipt_input"] + "\n-A INPUT -p tcp -m tcp --dport 8000 -j ACCEPT"},
            "firewall_inbound_deny",
        ),
        (
            {"ipt_input": HEALTHY["ipt_input"].replace("10.20.30.6/32", "0.0.0.0/0")},
            "firewall_inbound_deny",
        ),
        (
            {"ipt_input": HEALTHY["ipt_input"].replace("-P INPUT DROP", "-P INPUT ACCEPT")},
            "firewall_inbound_deny",
        ),
        (
            {"ipt_output": HEALTHY["ipt_output"] + "\n-A OUTPUT -d 8.8.8.8/32 -j ACCEPT"},
            "firewall_outbound_deny",
        ),
        ({"ipt_forward": "-P FORWARD ACCEPT"}, "firewall_outbound_deny"),
        ({"ipt_input": "sudo: a password is required"}, "firewall_unreadable:ipt_input"),
        (
            {
                "ipt_input": "Another app is currently holding the xtables lock. "
                "Perhaps you want to use the -w option?"
            },
            "firewall_unreadable:ipt_input",
        ),
        ({"ipt_input": ""}, "firewall_unreadable:ipt_input"),
        ({"md_access": "34.64.1.2rc=0"}, "external_ip_absent"),
        ({"md_access": "rc=7"}, "external_ip_absent"),
        (
            {"md_accounts": "default/\nhyena@example.iam.gserviceaccount.com/rc=0"},
            "service_account_absent",
        ),
        (
            {
                "docker_info": json.dumps(
                    {
                        "ServerVersion": "29",
                        "DefaultRuntime": "runc",
                        "Runtimes": {"runsc": {}, "runsc-trace": {}},
                    }
                )
            },
            "gvisor_default_runtime",
        ),
        ({"docker_info": "permission denied while trying to connect"}, "docker_present"),
        ({"socket_refs": "/home/hyena/dast/npm/run.sh"}, "container_docker_socket_absent"),
        ({"privileged_refs": "run.sh:12: --privileged"}, "analysis_containers_unprivileged"),
        ({"npm_flags": "      2 --read-only"}, "analysis_containers_unprivileged"),
        ({"shared_mounts": "/mnt/host 9p"}, "host_mounts_absent"),
        ({"wsl_interop": "yes"}, "wsl_absent"),
        ({"proc_version": "Linux version 5.15.90.1-microsoft-standard-WSL2"}, "linux_vm"),
        (
            {"crypttab": "hyena-quarantine /var/lib/hyena-volumes/quarantine.luks /root/key"},
            "encrypted_volume.persistent_key_absent",
        ),
        ({"quarantine": "quarantine-volume: must run as root"}, "encrypted_volume.mounted"),
        ({"trace_slots": ""}, "trace_slots"),
    ],
)
def test_a_machine_that_is_not_closed_is_refused(changes: dict[str, str], failure: str) -> None:
    _, failures = _judge(**changes)

    assert failure in failures


def test_an_ssh_source_is_accepted_only_as_the_machines_own_metadata_names_it() -> None:
    _, failures = _judge(md_source="rc=22")

    assert "firewall_inbound_deny" in failures


class FakeTransport:
    def __init__(self, *, volume_open: bool, create_code: int = 0) -> None:
        self.volume_open = volume_open
        self.create_code = create_code
        self.calls: list[tuple[str, str | None]] = []

    def exec(
        self, script: str, *, timeout: float | None = None, stdin_text: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append((script, stdin_text))
        if script.rstrip().endswith("create"):
            self.volume_open = self.create_code == 0
            return subprocess.CompletedProcess([], self.create_code, "", "no space")
        facts = dict(HEALTHY)
        if not self.volume_open:
            facts["quarantine"] = json.dumps(
                {**json.loads(HEALTHY["quarantine"]), "mounted": False}
            )
        stdout = "".join(
            f"{name}\t{base64.b64encode(value.encode()).decode()}\n"
            for name, value in facts.items()
        )
        return subprocess.CompletedProcess([], 0, stdout, "")

    def push(self, *args: object) -> None: ...
    def pull_file(self, *args: object) -> None: ...
    def pull_dir(self, *args: object) -> None: ...


def test_a_closed_volume_is_opened_with_a_key_that_never_touches_a_command_line() -> None:
    transport = FakeTransport(volume_open=False)

    result = sa.attest_sandbox(transport, now=lambda: NOW)  # type: ignore[arg-type]

    assert result.opened_volume is True
    [(command, key)] = [call for call in transport.calls if call[0].rstrip().endswith("create")]
    assert key is not None and len(key.strip()) >= 32
    assert key.strip() not in command
    assert all(key.strip() not in json.dumps(result.payload) for _ in [0])


def test_an_open_volume_is_left_alone() -> None:
    transport = FakeTransport(volume_open=True)

    result = sa.attest_sandbox(transport, now=lambda: NOW)  # type: ignore[arg-type]

    assert result.opened_volume is False
    assert not any(call[0].rstrip().endswith("create") for call in transport.calls)


def test_a_volume_that_will_not_open_means_no_attestation() -> None:
    transport = FakeTransport(volume_open=False, create_code=2)

    with pytest.raises(sa.SandboxAttestationError, match="quarantine volume"):
        sa.attest_sandbox(transport, now=lambda: NOW)  # type: ignore[arg-type]


def test_the_probe_only_reads() -> None:
    """Nothing in the probe changes the machine; the volume is the one separate write."""

    script = sa.probe_script()

    for verb in ("iptables -A", "iptables -D", "iptables -P", "rm ", "docker run", " create"):
        assert verb not in script
    # Read, and wait for the lock: the machine's own runs hold it while they set up
    # and tear down their per-run chains, and a read that loses that race comes back
    # as an error string rather than as rules.
    assert "iptables -w 10 -S" in script
