"""Host side: drive one Windows guest per analysis under KVM, and attest what it saw.

The host is the same Linux machine that runs the Linux analyzer -- the Windows guest is
nested inside it via KVM, so the sinkhole, the iptables rules and the deployment are all
the ones that are already there. That is why this lives inside PyPI and not in a tree of
its own.

On Linux-analyzing-Linux, `runsc` is one component that both isolates and observes: a
successful start implies the syscall stream. Here the two come from separate mechanisms:

    isolation    KVM domain + a throwaway qcow2 overlay
    observation  Sysmon inside the guest + the guest agent's audit hook

They fail independently. A guest that boots with its Sysmon service stopped is fully
isolated and completely blind, and that must never reach the verdict layer as "nothing
happened". `attest()` is what forces the two to be reported separately.

Two design notes worth keeping:

* **The overlay is the cleanup.** The base image stays read-only and every run gets a
  fresh qcow2 overlay on top of it, thrown away afterwards. There is no snapshot to
  restore and no residue to verify -- the disk the malware wrote to stops existing.
* **No network to the host.** Commands and files cross through the QEMU guest agent over
  a virtio serial channel, not over IP. The guest's network is sinkholed, and opening a
  real channel to the host to fetch logs would put a hole in the thing just attested.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import shutil
import subprocess
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

# Every control the Linux safety gate requires, restated for a KVM-hosted Windows guest.
# Names stay close to the Linux attestation so the two can be diffed by eye. The
# `observation_*` pair is new -- on Linux they came free with runsc.
REQUIRED_CONTROLS = (
    "vm_isolated",              # a KVM domain, not a container
    "fresh_overlay",            # started from a throwaway overlay over a read-only base
    "guest_not_admin",          # the agent runs as a standard user
    "no_host_share",            # no 9p/virtiofs mount, no host disk passed through
    "harness_immutable",        # package user cannot replace the audit/sweep code
    "network_sinkholed",        # egress reaches the sinkhole only
    "no_credentials_in_guest",  # no saved creds, tokens or keys in the image
    "resource_limits",          # vCPU / RAM / disk caps applied
    "observation_sysmon",       # NEW: the service is actually running
    "observation_agent",        # NEW: the audit hook was installed
)

GUEST_AGENT_TIMEOUT_S = 900
MAX_VIRTUAL_DISK_BYTES = 128 * 1024**3


class GuestCommandFailed(RuntimeError):
    pass


@dataclass(frozen=True)
class Attestation:
    controls: dict
    missing: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.missing

    def as_payload(self) -> dict:
        return {"controls": self.controls, "missing": list(self.missing), "ok": self.ok}


@dataclass
class Guest:
    """One analysis cloned from an inactive libvirt template domain.

    ``domain`` is the operator-provisioned template.  ``active_domain`` is a
    transient clone whose only disk is this run's overlay and whose only NIC is
    the per-run sinkhole bridge.  Keeping the two names separate prevents a
    cleanup path from ever destroying the reusable template.
    """

    domain: str
    base_image: Path          # read-only, never written to
    overlay: Path             # this run's throwaway disk
    connect: str = "qemu:///system"
    bridge: str | None = None
    active_domain: str | None = None
    nvram_overlay: Path | None = None

    @property
    def target_domain(self) -> str:
        return self.active_domain or self.domain


@dataclass
class HostNetworkGuard:
    """Allow only sinkhole listeners on the Docker bridge's host address."""

    bridge: str
    subnet: str
    gateway: str
    analysis_id: str
    active: bool = False

    @property
    def chain(self) -> str:
        suffix = re.sub(r"[^A-Za-z0-9]", "", self.analysis_id)[:10].upper() or "DEFAULT"
        return f"DAST_WIN_{suffix}"

    def _iptables(self, *args: str) -> subprocess.CompletedProcess:
        return _run(["iptables", "-w", "10", *args], timeout_s=30)

    def start(self) -> bool:
        commands = [
            ("-N", self.chain),
            ("-A", self.chain, "-p", "udp", "--dport", "53", "-j", "ACCEPT"),
            ("-A", self.chain, "-p", "tcp", "-m", "multiport", "--dports", "80,443",
             "-j", "ACCEPT"),
            ("-A", self.chain, "-j", "DROP"),
            ("-I", "INPUT", "1", "-i", self.bridge, "-s", self.subnet, "-d", self.gateway,
             "-j", self.chain),
        ]
        for command in commands:
            if self._iptables(*command).returncode != 0:
                self.stop()
                return False
        self.active = True
        return True

    def stop(self) -> None:
        self._iptables(
            "-D", "INPUT", "-i", self.bridge, "-s", self.subnet, "-d", self.gateway,
            "-j", self.chain,
        )
        self._iptables("-F", self.chain)
        self._iptables("-X", self.chain)
        self.active = False


def attest(controls: dict) -> Attestation:
    """Refuse rather than assume.

    Every required control must be explicitly `True`. A control absent from the dict is
    missing, not false-by-default; a truthy `"yes"` or `1` does not pass either. The
    failure this guards against is a readiness script that stopped emitting a key, which
    would otherwise read as a pass.
    """
    missing = tuple(name for name in REQUIRED_CONTROLS if controls.get(name) is not True)
    return Attestation(controls=dict(controls), missing=missing)


def _run(argv: list[str], timeout_s: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv, capture_output=True, text=True, errors="replace", timeout=timeout_s,
        check=False,
    )


def virsh(guest: Guest, *args: str, timeout_s: int = 120) -> subprocess.CompletedProcess:
    return _run(["virsh", "-c", guest.connect, *args], timeout_s=timeout_s)


# --- disk lifecycle -----------------------------------------------------------

def create_overlay(guest: Guest) -> None:
    """A fresh copy-on-write disk over the read-only base.

    Cheap (seconds, near-zero bytes) and total: everything the malware writes lands in
    the overlay and nowhere else.
    """
    if not guest.base_image.is_file():
        raise GuestCommandFailed(f"base image does not exist: {guest.base_image}")
    info = _run(["qemu-img", "info", "--output=json", str(guest.base_image)])
    try:
        virtual_size = int(json.loads(info.stdout or "{}").get("virtual-size", 0))
    except (json.JSONDecodeError, TypeError, ValueError):
        virtual_size = 0
    if info.returncode != 0 or not (0 < virtual_size <= MAX_VIRTUAL_DISK_BYTES):
        raise GuestCommandFailed("base image virtual disk must be readable and no larger than 128GiB")
    guest.overlay.parent.mkdir(parents=True, exist_ok=True)
    guest.overlay.unlink(missing_ok=True)
    result = _run([
        "qemu-img", "create", "-f", "qcow2",
        "-b", str(guest.base_image), "-F", "qcow2", str(guest.overlay),
    ])
    if result.returncode != 0:
        raise GuestCommandFailed(f"overlay create failed: {(result.stderr or '').strip()}")


def discard_overlay(guest: Guest) -> None:
    """Throw the disk away. This *is* the cleanup step.

    Container cleanup has to be verified afterwards because a container can leave
    residue. Here the disk the malware wrote to stops existing, so there is nothing to
    verify -- the one place this runtime is easier to argue than the Linux one.
    """
    guest.overlay.unlink(missing_ok=True)
    if guest.nvram_overlay is not None:
        guest.nvram_overlay.unlink(missing_ok=True)
        guest.nvram_overlay = None


def _prepare_nvram(template_xml: str, guest: Guest) -> None:
    """Clone mutable UEFI variables so the template NVRAM is never reused."""
    root = ET.fromstring(template_xml)
    nvram = root.find("./os/nvram")
    if nvram is None:
        return
    source = Path((nvram.text or "").strip())
    if not source.is_file():
        raise GuestCommandFailed(f"template NVRAM does not exist: {source}")
    target = guest.overlay.with_suffix(guest.overlay.suffix + ".nvram.fd")
    shutil.copyfile(source, target)
    guest.nvram_overlay = target


def _transient_domain_xml(template_xml: str, guest: Guest, run_name: str) -> str:
    """Clone a domain XML while replacing every host-facing run resource.

    A template may contain one boot disk and one or more old NIC definitions.
    The disk is replaced with the fresh overlay and all NICs are replaced by a
    single tap on the sinkhole bridge.  Host shares and extra writable disks are
    rejected rather than silently inherited by an untrusted workload.
    """
    try:
        root = ET.fromstring(template_xml)
    except ET.ParseError as exc:
        raise GuestCommandFailed(f"template domain XML is invalid: {exc}") from None

    if root.get("type") != "kvm":
        raise GuestCommandFailed("template domain must use type='kvm'")
    name = root.find("name")
    devices = root.find("devices")
    if name is None or devices is None:
        raise GuestCommandFailed("template domain has no name/devices section")
    name.text = run_name
    old_uuid = root.find("uuid")
    if old_uuid is not None:
        root.remove(old_uuid)
    if any(str(child.tag).rsplit("}", 1)[-1] == "commandline" for child in root):
        raise GuestCommandFailed("template domain contains a custom QEMU command line")
    for host_binding in ("seclabel", "resource"):
        node = root.find(host_binding)
        if node is not None:
            root.remove(node)

    if devices.findall("filesystem"):
        raise GuestCommandFailed("template domain contains a host filesystem share")
    for forbidden in ("hostdev", "tpm", "smartcard", "redirdev"):
        if devices.findall(forbidden):
            raise GuestCommandFailed(f"template domain contains unsupported device: {forbidden}")
    try:
        vcpus = int(root.findtext("vcpu") or "0")
        memory = root.find("memory")
        memory_value = int(memory.text or "0") if memory is not None else 0
        memory_scale = {
            "b": 1 / 1024,
            "bytes": 1 / 1024,
            "k": 1,
            "kb": 1,
            "kib": 1,
            "m": 1024,
            "mb": 1024,
            "mib": 1024,
            "g": 1024 * 1024,
            "gb": 1024 * 1024,
            "gib": 1024 * 1024,
        }.get((memory.get("unit", "KiB") if memory is not None else "KiB").lower())
        memory_kib = int(memory_value * memory_scale) if memory_scale is not None else 0
    except (TypeError, ValueError):
        vcpus = memory_kib = 0
    if not (1 <= vcpus <= 8) or not (262_144 <= memory_kib <= 16 * 1024 * 1024):
        raise GuestCommandFailed("template vCPU/RAM limits must be 1-8 CPUs and 256MiB-16GiB")

    disks = [d for d in devices.findall("disk") if d.get("device") == "disk"]
    if len(disks) != 1:
        raise GuestCommandFailed(
            f"template must contain exactly one writable disk, found {len(disks)}"
        )
    disk = disks[0]
    disk.set("type", "file")
    driver = disk.find("driver")
    if driver is None:
        driver = ET.SubElement(disk, "driver")
    driver.set("name", "qemu")
    driver.set("type", "qcow2")
    source = disk.find("source")
    if source is None:
        source = ET.SubElement(disk, "source")
    source.attrib.clear()
    for child in list(source):
        source.remove(child)
    source.set("file", str(guest.overlay.resolve()))
    for stale in ("backingStore", "auth"):
        stale_node = disk.find(stale)
        if stale_node is not None:
            disk.remove(stale_node)
    readonly = disk.find("readonly")
    if readonly is not None:
        disk.remove(readonly)

    # Installation media and floppy images are host files too.  A prepared base
    # image no longer needs them, so the transient analysis domain inherits none.
    for extra in list(devices.findall("disk")):
        if extra is not disk:
            devices.remove(extra)

    for interface in list(devices.findall("interface")):
        devices.remove(interface)
    if not guest.bridge:
        raise GuestCommandFailed("no sinkhole bridge supplied for the analysis domain")
    interface = ET.SubElement(devices, "interface", {"type": "bridge"})
    ET.SubElement(interface, "source", {"bridge": guest.bridge})
    ET.SubElement(interface, "model", {"type": "virtio"})

    qga_channels = [
        channel
        for channel in devices.findall("channel")
        if channel.find("target") is not None
        and channel.find("target").get("name") == "org.qemu.guest_agent.0"
    ]
    if len(qga_channels) != 1:
        raise GuestCommandFailed("template must contain exactly one QEMU guest agent channel")
    for channel in list(devices.findall("channel")):
        if channel not in qga_channels:
            devices.remove(channel)
    qga_source = qga_channels[0].find("source")
    if qga_source is None:
        qga_source = ET.SubElement(qga_channels[0], "source")
    qga_source.attrib.clear()
    qga_source.set("mode", "bind")
    for device_name in ("graphics", "audio", "sound", "serial", "console"):
        for device in list(devices.findall(device_name)):
            devices.remove(device)

    nvram = root.find("./os/nvram")
    if nvram is not None:
        if guest.nvram_overlay is None:
            raise GuestCommandFailed("template NVRAM was not cloned for this run")
        nvram.text = str(guest.nvram_overlay.resolve())

    return ET.tostring(root, encoding="unicode")


def start(guest: Guest) -> None:
    """Create a transient clone of the template and boot the fresh overlay."""
    dumped = virsh(guest, "dumpxml", guest.domain)
    if dumped.returncode != 0 or not dumped.stdout.strip():
        raise GuestCommandFailed(
            f"could not read template domain {guest.domain}: "
            f"{(dumped.stderr or '').strip()}"
        )
    suffix = uuid.uuid4().hex[:12]
    prefix = re.sub(r"[^A-Za-z0-9_-]", "-", guest.domain)[:35] or "dast-win"
    run_name = f"{prefix}-{suffix}"
    _prepare_nvram(dumped.stdout, guest)
    xml = _transient_domain_xml(dumped.stdout, guest, run_name)
    guest.active_domain = run_name
    xml_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".xml", prefix="dast-win-", delete=False
        ) as handle:
            handle.write(xml)
            xml_path = Path(handle.name)
        result = virsh(guest, "create", str(xml_path))
        if result.returncode != 0:
            guest.active_domain = None
            raise GuestCommandFailed(
                f"transient domain start failed: {(result.stderr or '').strip()}"
            )
    finally:
        if xml_path is not None:
            xml_path.unlink(missing_ok=True)


def stop(guest: Guest) -> None:
    # destroy, not shutdown: a guest running malware is not asked politely, and a clean
    # shutdown would let anything still running act on its way out.
    if not guest.active_domain:
        return
    domain = guest.active_domain
    result = virsh(guest, "destroy", domain)
    if result.returncode != 0 and "domain is not running" not in (result.stderr or "").lower():
        raise GuestCommandFailed(f"could not destroy {domain}: {(result.stderr or '').strip()}")
    for _ in range(30):
        state = virsh(guest, "domstate", domain, timeout_s=10)
        if state.returncode != 0 or state.stdout.strip().lower() in {"shut off", "shutdown"}:
            guest.active_domain = None
            return
        time.sleep(0.2)
    raise GuestCommandFailed(f"domain {domain} is still running after destroy")


# --- talking to the guest, without a network ----------------------------------

def agent(guest: Guest, command: dict, timeout_s: int = 120) -> dict:
    """One QEMU guest agent command, over the virtio serial channel.

    Not SSH, not a share: the guest's network is sinkholed and must stay that way.
    """
    result = virsh(guest, "qemu-agent-command", guest.target_domain, json.dumps(command),
                   timeout_s=timeout_s)
    raw = (result.stdout or "").strip()
    if result.returncode != 0 or not raw:
        raise GuestCommandFailed(
            f"{command.get('execute')}: {(result.stderr or 'no response').strip()[:300]}"
        )
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GuestCommandFailed(f"{command.get('execute')}: bad JSON: {exc}") from None
    if payload.get("error"):
        raise GuestCommandFailed(
            f"{command.get('execute')}: guest agent error: "
            f"{json.dumps(payload['error'], ensure_ascii=False)[:300]}"
        )
    return payload.get("return", {})


def agent_ready(guest: Guest) -> bool:
    """Is the guest agent answering yet? Used to wait out the boot."""
    try:
        agent(guest, {"execute": "guest-ping"}, timeout_s=15)
        return True
    except (GuestCommandFailed, subprocess.TimeoutExpired):
        return False


def guest_exec(guest: Guest, path: str, args: list[str],
               timeout_s: int = GUEST_AGENT_TIMEOUT_S) -> dict:
    """Run a program in the guest and wait for it, returning exit code and output.

    `guest-exec` returns immediately with a pid; the status has to be polled. Polling is
    done through `guest-exec-status` rather than a sleep loop on the host so a fast run
    returns fast.
    """
    started = agent(guest, {"execute": "guest-exec", "arguments": {
        "path": path, "arg": args, "capture-output": True}})
    pid = started.get("pid")
    if pid is None:
        raise GuestCommandFailed("guest-exec returned no pid")

    deadline = timeout_s
    step = 2
    while deadline > 0:
        status = agent(guest, {"execute": "guest-exec-status",
                               "arguments": {"pid": pid}}, timeout_s=30)
        if status.get("exited"):
            return {
                "exitcode": status.get("exitcode"),
                "stdout": _b64(status.get("out-data")),
                "stderr": _b64(status.get("err-data")),
            }
        _sleep(step)
        deadline -= step
    raise GuestCommandFailed(f"guest-exec timed out after {timeout_s}s")


def _sleep(seconds: int) -> None:
    import time
    time.sleep(seconds)


def _b64(value: str | None) -> str:
    if not value:
        return ""
    try:
        return base64.b64decode(value).decode("utf-8", "replace")
    except ValueError:
        return ""


def read_guest_file(guest: Guest, path: str, max_bytes: int = 16 * 1024 * 1024) -> str:
    """Read a guest file through the agent, in chunks, and close the handle.

    `guest-file-read` caps each call, so a Sysmon export has to be looped. The handle is
    closed in a finally: leaking handles across runs eventually wedges the agent.
    """
    opened = agent(guest, {"execute": "guest-file-open",
                           "arguments": {"path": path, "mode": "r"}})
    handle = opened if isinstance(opened, int) else opened.get("return")
    if handle is None:
        return ""
    chunks: list[str] = []
    total = 0
    try:
        while total < max_bytes:
            piece = agent(guest, {"execute": "guest-file-read",
                                  "arguments": {"handle": handle, "count": 1 << 20}})
            text = _b64(piece.get("buf-b64"))
            chunks.append(text)
            total += len(text)
            if piece.get("eof") or not text:
                break
    finally:
        try:
            agent(guest, {"execute": "guest-file-close", "arguments": {"handle": handle}})
        except GuestCommandFailed:
            pass
    return "".join(chunks)


def write_guest_file(guest: Guest, path: str, data: bytes) -> None:
    """Put a file into the guest -- the artifact, the agent, the sweep runners."""
    opened = agent(guest, {"execute": "guest-file-open",
                           "arguments": {"path": path, "mode": "wb"}})
    handle = opened if isinstance(opened, int) else opened.get("return")
    if handle is None:
        raise GuestCommandFailed(f"could not open {path} for writing")
    try:
        # Do not put a whole wheel in one `virsh` argv.  execve's argument limit
        # is commonly ~2 MiB and real wheels regularly exceed it.  QGA also
        # reports the actual byte count, which must be checked before advancing.
        chunk_size = 256 * 1024
        for offset in range(0, len(data), chunk_size):
            chunk = data[offset : offset + chunk_size]
            written = agent(guest, {"execute": "guest-file-write", "arguments": {
                "handle": handle, "buf-b64": base64.b64encode(chunk).decode()}},
                timeout_s=300)
            if int(written.get("count", -1)) != len(chunk):
                raise GuestCommandFailed(
                    f"short write to {path}: expected {len(chunk)}, "
                    f"wrote {written.get('count')}"
                )
    finally:
        try:
            agent(guest, {"execute": "guest-file-close", "arguments": {"handle": handle}})
        except GuestCommandFailed:
            pass


# --- observation --------------------------------------------------------------

def sysmon_running(guest: Guest) -> bool:
    """Is the observation half alive?

    Called after boot and again after the run. The second call is the one that matters:
    a service stopped mid-run leaves a partial event stream that looks exactly like a
    package that went quiet.
    """
    try:
        out = guest_exec(guest, "powershell.exe", [
            "-NoProfile", "-Command",
            "(Get-Service -Name Sysmon* -ErrorAction SilentlyContinue).Status",
        ], timeout_s=60)
    except (GuestCommandFailed, subprocess.TimeoutExpired):
        return False
    return "Running" in (out.get("stdout") or "")


def clear_sysmon(guest: Guest) -> None:
    """Remove provisioning/history events before the untrusted run starts."""
    out = guest_exec(guest, "wevtutil.exe", [
        "cl", "Microsoft-Windows-Sysmon/Operational",
    ], timeout_s=60)
    if out.get("exitcode"):
        raise GuestCommandFailed(
            f"could not clear Sysmon log: {(out.get('stderr') or '').strip()[:300]}"
        )


def configure_guest_network(guest: Guest, subnet: str, gateway: str) -> bool:
    """Give the sinkhole-attached NIC a deterministic address and DNS server."""
    network = ipaddress.ip_network(subnet, strict=True)
    gateway_ip = ipaddress.ip_address(gateway)
    if gateway_ip not in network or gateway_ip in {network.network_address, network.broadcast_address}:
        raise GuestCommandFailed(f"sinkhole gateway {gateway} is outside {subnet}")
    guest_ip = str(next(ip for ip in network.hosts() if str(ip) != gateway))
    script = (
        "$n=Get-NetAdapter | Where-Object {$_.Status -ne 'Disabled'} | "
        "Sort-Object ifIndex | Select-Object -First 1; "
        "if(-not $n){exit 20}; $i=$n.ifIndex; "
        "Disable-NetAdapterBinding -InterfaceIndex $i -ComponentID ms_tcpip6 "
        "-ErrorAction Stop | Out-Null; "
        "Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue; "
        "Get-NetRoute -InterfaceIndex $i -DestinationPrefix '0.0.0.0/0' "
        "-ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue; "
        f"New-NetIPAddress -InterfaceIndex $i -IPAddress '{guest_ip}' "
        f"-PrefixLength {network.prefixlen} -DefaultGateway '{gateway}' -ErrorAction Stop | Out-Null; "
        f"Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses '{gateway}' "
        "-ErrorAction Stop"
    )
    out = guest_exec(guest, "powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script],
                     timeout_s=90)
    return out.get("exitcode") == 0


def analysis_task_ready(guest: Guest, task_name: str) -> bool:
    """Verify that the immutable launcher task runs as a limited, non-system user."""
    normalized = "\\" + task_name.strip("\\")
    task_path, _, short_name = normalized.rpartition("\\")
    task_path = (task_path or "\\") + ("" if task_path.endswith("\\") else "\\")
    def quote(value: str) -> str:
        return value.replace("'", "''")
    script = (
        f"$t=Get-ScheduledTask -TaskName '{quote(short_name)}' "
        f"-TaskPath '{quote(task_path)}' -ErrorAction Stop; "
        "$a=@($t.Actions)[0]; [pscustomobject]@{UserId=$t.Principal.UserId; "
        "RunLevel=[string]$t.Principal.RunLevel; Execute=$a.Execute; "
        "Arguments=$a.Arguments} | ConvertTo-Json -Compress"
    )
    out = guest_exec(
        guest,
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", script],
        timeout_s=60,
    )
    if out.get("exitcode"):
        return False
    try:
        task = json.loads((out.get("stdout") or "").strip())
    except json.JSONDecodeError:
        return False
    user = str(task.get("UserId") or "").lower()
    arguments = str(task.get("Arguments") or "").lower()
    account = user.rsplit("\\", 1)[-1]
    forbidden_users = {"system", "localsystem", "administrator", "local service", "network service"}
    return (
        bool(user)
        and account not in forbidden_users
        and str(task.get("RunLevel") or "").lower() == "limited"
        and "run-analysis.ps1" in arguments
        and "c:\\workspace" not in arguments
    )


def run_analysis_task(
    guest: Guest,
    task_name: str,
    *,
    result_path: str,
    timeout_s: int = GUEST_AGENT_TIMEOUT_S,
) -> str:
    """Start the pre-provisioned unprivileged task and wait for its JSON result."""
    started = guest_exec(guest, "schtasks.exe", ["/Run", "/TN", task_name], timeout_s=60)
    if started.get("exitcode"):
        raise GuestCommandFailed(
            f"analysis task did not start: {(started.get('stderr') or '').strip()[:300]}"
        )
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            raw = read_guest_file(guest, result_path).strip()
            if raw:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    return raw
        except (GuestCommandFailed, json.JSONDecodeError):
            pass
        time.sleep(2)
    raise GuestCommandFailed(f"analysis task timed out after {timeout_s}s")


SYSMON_EXPORT_PS = (
    "$rows=@(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' "
    "-ErrorAction SilentlyContinue | ForEach-Object { $x=[xml]$_.ToXml(); "
    "$h=@{EventID=$_.Id}; $x.Event.EventData.Data | ForEach-Object { "
    "$h[$_.Name]=$_.'#text' }; $h }); "
    "$json=ConvertTo-Json -InputObject $rows -Depth 4 -Compress; "
    "[IO.File]::WriteAllText('C:\\workspace\\sysmon.json',$json,"
    "(New-Object Text.UTF8Encoding($false)))"
)


def collect_sysmon(guest: Guest, out_path: Path | None = None) -> list[dict]:
    """Sysmon's operational log out of the guest, as flat dicts.

    The EventData array is folded into flat keys inside the guest, so the translator
    receives the shape it expects and never has to know about Windows event XML. Written
    to a file first because a large export does not fit in one agent response.
    """
    try:
        exported = guest_exec(
            guest,
            "powershell.exe",
            ["-NoProfile", "-Command", SYSMON_EXPORT_PS],
            timeout_s=300,
        )
        if exported.get("exitcode"):
            raise GuestCommandFailed(
                f"Sysmon export failed: {(exported.get('stderr') or '').strip()[:300]}"
            )
        raw = read_guest_file(guest, r"C:\workspace\sysmon.json").lstrip("\ufeff").strip()
    except (GuestCommandFailed, subprocess.TimeoutExpired):
        return []
    if not raw:
        return []
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(raw, encoding="utf-8")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return []
    # ConvertTo-Json emits a bare object, not a list, when there is exactly one event.
    return parsed if isinstance(parsed, list) else [parsed]
