"""Write the sandbox VM's attestation from the machine, when the analysis plane connects.

Writing each attestation by hand after reading the machine does not keep up with a
sandbox VM that can be replaced at any time. The analysis plane therefore attests the
machine itself. What this
keeps from the manual procedure is the part that made it evidence rather than paperwork:

* **Every field is read from the machine at the moment of writing.** Nothing is copied
  from a previous attestation or assumed from the image. A check that cannot be read --
  a command that failed, output that does not parse -- is recorded as false, and a false
  required check means no attestation at all.
* **The volume key still comes from outside.** If the quarantine volume is closed (a new
  or rebooted machine), a fresh key is generated here and handed to the VM on the ssh
  session's standard input, exactly as provisioning does, so ``key_residency`` stays
  what it says.
* **The result goes through the same validator** a hand-written attestation does.

What changes is the approval: ``approved_for_collected_artifacts`` is set by that
standing decision instead of per machine, and the note says so.
"""

from __future__ import annotations

import base64
import json
import re
import secrets as token_source
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .vm_layout import npm_root, runtime_search_roots, vm_setup_root
from .vm_readiness import SANDBOX_ENVIRONMENT, validate_readiness
from .vm_transport import VmTransport

POLICY_NOTE = (
    "Written by the analysis plane from read-only checks on the machine at generated_at, "
    "and approved under the operator's standing decision to attest "
    "replacement sandbox VMs automatically."
)
IAP_RANGE = "35.235.240.0/20"
METADATA_ADDRESS = "169.254.169.254"
PROBE_TIMEOUT_SECONDS = 120
VOLUME_TIMEOUT_SECONDS = 600


class SandboxAttestationError(RuntimeError):
    """The machine failed a check the attestation needs; nothing was written."""

    def __init__(self, failures: list[str]) -> None:
        super().__init__("sandbox attestation refused: " + "; ".join(failures))
        self.failures = failures


def probe_script() -> str:
    """One read-only pass over the machine, each value base64-encoded on its own line."""

    npm = npm_root()
    pypi = runtime_search_roots()[1]
    quarantine = f"{vm_setup_root()}/quarantine-volume.sh"
    return "\n".join(
        [
            "set -u",
            'kv() { printf \'%s\\t%s\\n\' "$1" "$(printf \'%s\' "$2" | base64 -w0)"; }',
            "md() { curl -fs -m 5 -H 'Metadata-Flavor: Google' "
            f'"http://{METADATA_ADDRESS}/computeMetadata/v1/instance/$1"; echo "rc=$?"; }}',
            'kv uname "$(uname -sr)"',
            'kv proc_version "$(cat /proc/version 2>&1)"',
            'kv wsl_interop "$([ -e /proc/sys/fs/binfmt_misc/WSLInterop ] && echo yes || echo no)"',
            'kv md_name "$(md name)"',
            'kv md_zone "$(md zone)"',
            'kv md_ip "$(md network-interfaces/0/ip)"',
            # The access-config list is present even without an address; the address is not.
            'kv md_access "$(md network-interfaces/0/access-configs/0/external-ip)"',
            'kv md_accounts "$(md service-accounts/)"',
            'kv md_source "$(md attributes/hyena-analysis-source)"',
            'kv image "$(cat /etc/hyena-dast-image 2>/dev/null)"',
            "kv docker_info \"$(docker info --format '{{json .}}' 2>&1)\"",
            'kv ipt_input "$(sudo -n iptables -w 10 -S INPUT 2>&1)"',
            'kv ipt_output "$(sudo -n iptables -w 10 -S OUTPUT 2>&1)"',
            'kv ipt_forward "$(sudo -n iptables -w 10 -S FORWARD 2>&1 | head -1)"',
            'kv shared_mounts "$(findmnt -rn -t 9p,virtiofs,vboxsf,fuse.sshfs,cifs,nfs,nfs4,drvfs '
            '-o TARGET,FSTYPE 2>/dev/null)"',
            f'kv quarantine "$(sudo -n bash {shlex.quote(quarantine)} status 2>&1)"',
            "kv crypttab \"$(grep -v '^[[:space:]]*#' /etc/crypttab 2>/dev/null "
            "| grep -v '^[[:space:]]*$')\"",
            f"kv npm_flags \"$(grep -oE -- '--cap-drop=ALL|no-new-privileges=true|--read-only' "
            f'{shlex.quote(npm)}/run.sh 2>/dev/null | sort | uniq -c)"',
            'kv pypi_flags "$(grep -rhoE \'\\"--cap-drop\\"|\\"--read-only\\"|no-new-privileges\' '
            f'{shlex.quote(pypi)} --include=*.py 2>/dev/null | sort | uniq -c)"',
            f"kv socket_refs \"$(grep -rl -e 'docker.sock' {shlex.quote(npm)}/run.sh "
            f'{shlex.quote(pypi)} --include=*.py --include=*.sh 2>/dev/null)"',
            f"kv privileged_refs \"$(grep -rn -e '--privileged' {shlex.quote(npm)}/run.sh "
            f'{shlex.quote(pypi)} --include=*.py --include=*.sh 2>/dev/null)"',
            'kv trace_slots "$(cat /etc/hyena-dast/trace-slots 2>/dev/null)"',
            # root:hyena 0640; the attesting user is hyena. Destination and port only are read.
            f'kv windows_remote "$(cat {WINDOWS_REMOTE_CONFIG} 2>/dev/null)"',
        ]
    )


def parse_probe(stdout: str) -> dict[str, str]:
    facts: dict[str, str] = {}
    for line in stdout.splitlines():
        name, _, encoded = line.partition("\t")
        if not name or not _:
            continue
        try:
            facts[name] = base64.b64decode(encoded).decode("utf-8", "replace")
        except ValueError:
            continue
    return facts


def _metadata(value: str) -> tuple[str, int | None]:
    """A metadata read and curl's exit status (22 is a 404: the attribute is absent)."""

    body, _, tail = value.rpartition("rc=")
    try:
        return body.strip(), int(tail.strip())
    except ValueError:
        return value.strip(), None


def _absent(value: str) -> bool:
    body, status = _metadata(value)
    return (status == 0 and body == "") or status == 22


# What a failed read looks like. `2>&1` puts these in the fact, and a fact that could
# not be read must never be mistaken for one that was read and came back open.
_UNREADABLE = re.compile(
    r"xtables lock|Permission denied|sudo:|command not found|iptables:.*(?:No such|Operation)",
    re.IGNORECASE,
)


def unreadable(listing: str) -> bool:
    """Whether this fact says nothing about the firewall, rather than something bad."""

    return not listing.strip() or bool(_UNREADABLE.search(listing))


def _rules(listing: str, chain: str) -> tuple[str | None, list[str]]:
    policy = None
    rules: list[str] = []
    for line in listing.splitlines():
        line = " ".join(line.split())
        if line.startswith(f"-P {chain} "):
            policy = line.split()[2]
        elif line.startswith(f"-A {chain} "):
            rules.append(line)
    return policy, rules


_CONNTRACK = re.compile(
    r"-m conntrack --ctstate (RELATED,ESTABLISHED|ESTABLISHED,RELATED) -j ACCEPT$"
)


def inbound_closed(listing: str, analysis_source: str | None) -> bool:
    """Default deny, and the only ways in are loopback, replies, and ssh from IAP or the plane."""

    policy, rules = _rules(listing, "INPUT")
    if policy != "DROP":
        return False
    allowed_sources = {IAP_RANGE}
    if analysis_source:
        allowed_sources.add(analysis_source)
    for rule in rules:
        if not rule.endswith("-j ACCEPT"):
            continue
        if rule == "-A INPUT -i lo -j ACCEPT" or _CONNTRACK.search(rule):
            continue
        match = re.fullmatch(r"-A INPUT -s (\S+) -p tcp -m tcp --dport 22 -j ACCEPT", rule)
        if match and match.group(1) in allowed_sources:
            continue
        return False
    return True


# The analysis plane's PyPI relay port (hyena_dast.pypi_relay.RELAY_PORT). The one outbound
# rule allowed beyond loopback, replies and the metadata server: the sinkhole's registry front
# reaching the relay on the analysis plane -- that one host, that one port, TCP.
RELAY_PORT = 8765


# The Windows relay (modules/dast/README.md): the Linux DAST VM hands Windows targets to a
# separate KVM host over SSH, configured in this root-owned file. The one extra way out it
# needs is that host's SSH port; it is accepted only as the operator wrote it there.
WINDOWS_REMOTE_CONFIG = "/etc/hyena-dast/windows-remote.json"
_PRIVATE_IPV4 = re.compile(r"(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}")


def windows_relay_egress(config: str) -> tuple[str, int] | None:
    """The (address, port) the Windows relay config names, if it is a private IPv4 host."""

    try:
        data = json.loads(config) if config.strip() else None
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    destination = data.get("destination")
    port = data.get("port", 22)
    if not isinstance(destination, str) or type(port) is not int or not 0 < port < 65536:
        return None
    host = destination.rsplit("@", 1)[-1]
    if not _PRIVATE_IPV4.fullmatch(host) or any(int(part) > 255 for part in host.split(".")):
        return None
    return host, port


def outbound_closed(
    listing: str,
    forward: str,
    analysis_source: str | None = None,
    windows_relay: tuple[str, int] | None = None,
) -> bool:
    """Default deny out and through; out only to loopback, replies, the metadata server and,
    when the analysis plane is named, its PyPI relay port, and when a Windows relay is
    configured, that host's SSH port."""

    policy, rules = _rules(listing, "OUTPUT")
    if policy != "DROP" or _rules(forward, "FORWARD")[0] != "DROP":
        return False
    for rule in rules:
        if not rule.endswith("-j ACCEPT"):
            continue
        if rule == "-A OUTPUT -o lo -j ACCEPT" or _CONNTRACK.search(rule):
            continue
        if re.fullmatch(
            rf"-A OUTPUT -d {re.escape(METADATA_ADDRESS)}/32 "
            r"-p (tcp -m tcp --dport 80|udp -m udp --dport 53) -j ACCEPT",
            rule,
        ):
            continue
        if analysis_source and rule == (
            f"-A OUTPUT -d {analysis_source} -p tcp -m tcp --dport {RELAY_PORT} -j ACCEPT"
        ):
            continue
        if windows_relay and rule in _windows_relay_rules(*windows_relay):
            continue
        return False
    return True


def _windows_relay_rules(host: str, port: int) -> tuple[str, str]:
    base = f"-A OUTPUT -d {host}/32 -p tcp -m tcp --dport {port}"
    return (
        f"{base} -j ACCEPT",
        f"{base} -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT",
    )


def _counts(listing: str) -> dict[str, int]:
    found: dict[str, int] = {}
    for line in listing.splitlines():
        parts = line.split(maxsplit=1)
        if len(parts) == 2 and parts[0].isdigit():
            found[parts[1].strip().strip('"')] = int(parts[0])
    return found


def judge(
    facts: dict[str, str], *, analysis_source: str | None = None, now: datetime
) -> tuple[dict[str, Any], list[str]]:
    """The attestation the facts support, and every required check they do not.

    ``analysis_source`` is the one extra host ssh may come from. Unless the caller names
    it, it is the one the machine's own metadata names -- the same value its startup
    script opened the rule for.
    """

    if analysis_source is None:
        source, status = _metadata(facts.get("md_source", ""))
        if status == 0 and re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}/32", source):
            analysis_source = source

    proc = facts.get("proc_version", "").casefold()
    linux_vm = facts.get("uname", "").startswith("Linux ") and "microsoft" not in proc
    wsl_absent = facts.get("wsl_interop") == "no" and "microsoft" not in proc and "wsl" not in proc

    try:
        docker = json.loads(facts.get("docker_info", ""))
    except ValueError:
        docker = {}
    runtimes = docker.get("Runtimes") if isinstance(docker, dict) else None
    runtimes = runtimes if isinstance(runtimes, dict) else {}

    try:
        volume = json.loads(facts.get("quarantine", ""))
    except ValueError:
        volume = {}
    volume = volume if isinstance(volume, dict) else {}
    options = sorted(option for option in str(volume.get("mount_options", "")).split(",") if option)

    npm_flags = _counts(facts.get("npm_flags", ""))
    pypi_flags = _counts(facts.get("pypi_flags", ""))
    unprivileged = (
        not facts.get("privileged_refs", "").strip()
        and all(
            npm_flags.get(flag)
            for flag in ("--cap-drop=ALL", "no-new-privileges=true", "--read-only")
        )
        and all(pypi_flags.get(flag) for flag in ("--cap-drop", "--read-only", "no-new-privileges"))
    )

    name = _metadata(facts.get("md_name", ""))[0]
    zone = _metadata(facts.get("md_zone", ""))[0].rsplit("/", 1)[-1]
    address = _metadata(facts.get("md_ip", ""))[0]
    slots = [line for line in facts.get("trace_slots", "").splitlines() if line.strip()]
    image = " ".join(facts.get("image", "").split())

    payload: dict[str, Any] = {
        "schema_version": 1,
        "environment": SANDBOX_ENVIRONMENT,
        "generated_at": now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "machine": (
            f"{name or 'unknown'} ({zone or 'unknown zone'}, internal {address or 'unknown'}; "
            f"{image or 'image marker absent'})"
        ),
        "_note": (
            f"{POLICY_NOTE} {len(slots)} trace slot(s); "
            f"service account {'absent' if _absent(facts.get('md_accounts', '')) else 'PRESENT'}."
        ),
        "approved_for_collected_artifacts": True,
        "approved_at": now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "linux_vm": linux_vm,
        "wsl_absent": wsl_absent,
        "host_mounts_absent": not facts.get("shared_mounts", "").strip(),
        "firewall_inbound_deny": inbound_closed(facts.get("ipt_input", ""), analysis_source),
        "firewall_outbound_deny": outbound_closed(
            facts.get("ipt_output", ""),
            facts.get("ipt_forward", ""),
            analysis_source,
            windows_relay_egress(facts.get("windows_remote", "")),
        ),
        "windows_relay_egress": (
            "{}:{}".format(*relay)
            if (relay := windows_relay_egress(facts.get("windows_remote", "")))
            else None
        ),
        "external_ip_absent": _absent(facts.get("md_access", "")),
        "docker_present": bool(isinstance(docker, dict) and docker.get("ServerVersion")),
        "gvisor_runtime_registered": "runsc" in runtimes and "runsc-trace" in runtimes,
        "gvisor_default_runtime": isinstance(docker, dict)
        and docker.get("DefaultRuntime") == "runsc",
        "analysis_containers_unprivileged": bool(unprivileged),
        "container_docker_socket_absent": not facts.get("socket_refs", "").strip(),
        "encrypted_volume": {
            "luks2": volume.get("luks2") is True,
            "mapper_active": volume.get("mapper_active") is True,
            "mounted": volume.get("mounted") is True,
            "mount_point": volume.get("mount_point"),
            "mount_options": options,
            "key_residency": "external-ephemeral",
            "persistent_key_absent": volume.get("persistent_key_absent") is True
            and not facts.get("crypttab", "").strip(),
        },
        "quarantine": volume.get("quarantine")
        if isinstance(volume.get("quarantine"), dict)
        else {},
    }

    # A firewall fact that could not be read is its own outcome. Saying "inbound is
    # open" because the read failed sends someone to look for a hole that is not there,
    # for example when a concurrent run holds the xtables lock and the attestation's own
    # read loses the race.
    unreadable_firewall = [
        name
        for name, listing in (
            ("ipt_input", facts.get("ipt_input", "")),
            ("ipt_output", facts.get("ipt_output", "")),
            ("ipt_forward", facts.get("ipt_forward", "")),
        )
        if unreadable(listing)
    ]

    failures = [
        field
        for field in (
            "linux_vm",
            "wsl_absent",
            "host_mounts_absent",
            "firewall_inbound_deny",
            "firewall_outbound_deny",
            "external_ip_absent",
            "docker_present",
            "gvisor_runtime_registered",
            "gvisor_default_runtime",
            "analysis_containers_unprivileged",
            "container_docker_socket_absent",
        )
        if payload[field] is not True
    ]
    if unreadable_firewall:
        failures = [
            field
            for field in failures
            if field not in {"firewall_inbound_deny", "firewall_outbound_deny"}
        ]
        failures.extend(f"firewall_unreadable:{name}" for name in unreadable_firewall)
    if not _absent(facts.get("md_accounts", "")):
        failures.append("service_account_absent")
    encrypted = payload["encrypted_volume"]
    failures += [
        f"encrypted_volume.{field}"
        for field in ("luks2", "mapper_active", "mounted", "persistent_key_absent")
        if encrypted[field] is not True
    ]
    if not slots:
        failures.append("trace_slots")
    return payload, failures


def volume_open(facts: dict[str, str]) -> bool:
    try:
        volume = json.loads(facts.get("quarantine", ""))
    except ValueError:
        return False
    return isinstance(volume, dict) and volume.get("mounted") is True


@dataclass(frozen=True, slots=True)
class Attestation:
    payload: dict[str, Any]
    opened_volume: bool


def attest_sandbox(
    transport: VmTransport,
    *,
    analysis_source: str | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    open_volume: bool = True,
) -> Attestation:
    """Read the machine, open its quarantine volume if needed, and return an attestation.

    Raises ``SandboxAttestationError`` naming every failed check, or the validator's
    ``ReadinessError`` for anything it refuses.
    """

    script = probe_script()
    facts = parse_probe(transport.exec(script, timeout=PROBE_TIMEOUT_SECONDS).stdout or "")
    opened = False
    if open_volume and not volume_open(facts):
        key = token_source.token_urlsafe(48)
        try:
            created = transport.exec(
                f"sudo -n bash {shlex.quote(vm_setup_root() + '/quarantine-volume.sh')} create",
                timeout=VOLUME_TIMEOUT_SECONDS,
                stdin_text=key + "\n",
            )
        finally:
            del key
        if created.returncode != 0:
            raise SandboxAttestationError(
                [f"quarantine volume could not be opened: {(created.stderr or '').strip()[-200:]}"]
            )
        opened = True
        facts = parse_probe(transport.exec(script, timeout=PROBE_TIMEOUT_SECONDS).stdout or "")

    payload, failures = judge(facts, analysis_source=analysis_source, now=now())
    if failures:
        raise SandboxAttestationError(failures)
    validate_readiness(payload)
    return Attestation(payload=payload, opened_volume=opened)
