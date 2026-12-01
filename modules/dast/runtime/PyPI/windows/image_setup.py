"""Prepare a Microsoft VHD as the inactive libvirt template used by Dast-win.

This module deliberately stops at the host/guest boundary.  It converts and registers
the disk, but it never claims that Python, QGA, Sysmon or the limited-user task exist;
those are verified by the live runtime after the operator provisions Windows.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

MAX_VIRTUAL_DISK_BYTES = 128 * 1024**3
MIN_CONVERSION_HEADROOM_BYTES = 5 * 1024**3
SUPPORTED_VHD_FORMATS = frozenset({"vpc", "vhdx"})
QGA_CHANNEL = "org.qemu.guest_agent.0"


class ImageSetupError(RuntimeError):
    """The uploaded image or host configuration is not safe to use."""


@dataclass(frozen=True)
class PreparedImage:
    source_format: str
    virtual_size: int
    base_image: Path
    domain: str
    started: bool


def _command(argv: list[str], *, timeout_s: int = 3600) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ImageSetupError(f"could not run {argv[0]}: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "no diagnostic output").strip()
        raise ImageSetupError(f"{' '.join(argv[:2])} failed: {detail[:1000]}")
    return result


def _require_tool(name: str) -> None:
    if not shutil.which(name):
        raise ImageSetupError(f"required host tool is missing: {name}")


def _safe_domain_name(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", value):
        raise ImageSetupError("domain name must contain only letters, digits, '.', '_' or '-'")
    return value


def image_info(path: Path) -> dict:
    if not path.is_file():
        raise ImageSetupError(f"image does not exist: {path}")
    result = _command(["qemu-img", "info", "--output=json", str(path)])
    try:
        info = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise ImageSetupError("qemu-img returned invalid image metadata") from exc
    if not isinstance(info, dict):
        raise ImageSetupError("qemu-img returned unexpected image metadata")
    return info


def validate_uploaded_vhd(path: Path) -> tuple[str, int]:
    info = image_info(path)
    source_format = str(info.get("format") or "")
    if source_format not in SUPPORTED_VHD_FORMATS:
        raise ImageSetupError(
            f"uploaded image format is {source_format!r}; expected Microsoft VHD/VHDX"
        )
    try:
        virtual_size = int(info.get("virtual-size", 0))
    except (TypeError, ValueError):
        virtual_size = 0
    if not (0 < virtual_size <= MAX_VIRTUAL_DISK_BYTES):
        raise ImageSetupError("VHD virtual size must be between 1 byte and 128 GiB")
    return source_format, virtual_size


def _check_conversion_space(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(destination.parent).free
    # qemu-img writes sparse qcow2, so the uploaded VHD's allocated size plus explicit
    # headroom is a conservative bound without demanding its entire virtual capacity.
    required = source.stat().st_size + MIN_CONVERSION_HEADROOM_BYTES
    if free < required:
        raise ImageSetupError(
            f"not enough free space below {destination.parent}: "
            f"need at least {required // 1024**3} GiB"
        )


def convert_vhd(source: Path, destination: Path) -> tuple[str, int]:
    """Convert one uploaded VHD atomically; never overwrite an existing base image."""
    source = source.resolve()
    destination = destination.resolve()
    if source == destination:
        raise ImageSetupError("source VHD and destination qcow2 must be different files")
    if destination.exists():
        raise ImageSetupError(f"refusing to overwrite existing base image: {destination}")
    source_format, virtual_size = validate_uploaded_vhd(source)
    _check_conversion_space(source, destination)
    staging = destination.with_name(f".{destination.name}.{uuid4().hex}.partial")
    try:
        _command(
            [
                "qemu-img",
                "convert",
                "-p",
                "-f",
                source_format,
                "-O",
                "qcow2",
                "-o",
                "compat=1.1,lazy_refcounts=on",
                str(source),
                str(staging),
            ]
        )
        converted = image_info(staging)
        if converted.get("format") != "qcow2":
            raise ImageSetupError("converted disk is not qcow2")
        _command(["qemu-img", "check", str(staging)])
        os.replace(staging, destination)
    finally:
        staging.unlink(missing_ok=True)
    destination.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IWGRP)
    return source_format, virtual_size


def template_xml(
    *,
    domain: str,
    base_image: Path,
    vcpus: int = 2,
    memory_mib: int = 4096,
    provisioning_network: str | None = None,
) -> str:
    """Build the provisioning template; the runtime later strips its UI and old NIC."""
    _safe_domain_name(domain)
    if not (1 <= vcpus <= 8):
        raise ImageSetupError("template vCPUs must be between 1 and 8")
    if not (256 <= memory_mib <= 16 * 1024):
        raise ImageSetupError("template memory must be between 256 MiB and 16 GiB")
    if provisioning_network is not None:
        _safe_domain_name(provisioning_network)

    root = ET.Element("domain", {"type": "kvm"})
    ET.SubElement(root, "name").text = domain
    ET.SubElement(root, "memory", {"unit": "MiB"}).text = str(memory_mib)
    ET.SubElement(root, "vcpu", {"placement": "static"}).text = str(vcpus)
    os_node = ET.SubElement(root, "os", {"firmware": "efi"})
    ET.SubElement(os_node, "type", {"arch": "x86_64", "machine": "q35"}).text = "hvm"
    firmware = ET.SubElement(os_node, "firmware")
    ET.SubElement(firmware, "feature", {"enabled": "no", "name": "secure-boot"})
    ET.SubElement(os_node, "boot", {"dev": "hd"})
    features = ET.SubElement(root, "features")
    ET.SubElement(features, "acpi")
    ET.SubElement(features, "apic")
    ET.SubElement(root, "cpu", {"mode": "host-passthrough", "check": "none"})
    ET.SubElement(root, "clock", {"offset": "localtime"})
    ET.SubElement(root, "on_poweroff").text = "destroy"
    ET.SubElement(root, "on_reboot").text = "restart"
    ET.SubElement(root, "on_crash").text = "destroy"

    devices = ET.SubElement(root, "devices")
    disk = ET.SubElement(devices, "disk", {"type": "file", "device": "disk"})
    ET.SubElement(disk, "driver", {"name": "qemu", "type": "qcow2", "cache": "none"})
    ET.SubElement(disk, "source", {"file": str(base_image.resolve())})
    ET.SubElement(disk, "target", {"dev": "sda", "bus": "sata"})
    ET.SubElement(devices, "controller", {"type": "sata", "index": "0"})
    channel = ET.SubElement(devices, "channel", {"type": "unix"})
    ET.SubElement(channel, "target", {"type": "virtio", "name": QGA_CHANNEL})
    if provisioning_network is not None:
        interface = ET.SubElement(devices, "interface", {"type": "network"})
        ET.SubElement(interface, "source", {"network": provisioning_network})
        ET.SubElement(interface, "model", {"type": "e1000e"})
    ET.SubElement(devices, "input", {"type": "tablet", "bus": "usb"})
    ET.SubElement(
        devices,
        "graphics",
        {"type": "vnc", "autoport": "yes", "listen": "127.0.0.1"},
    )
    video = ET.SubElement(devices, "video")
    ET.SubElement(video, "model", {"type": "qxl"})
    ET.indent(root)
    return ET.tostring(root, encoding="unicode")


def _virsh(connect: str, *args: str) -> subprocess.CompletedProcess:
    return _command(["virsh", "-c", connect, *args], timeout_s=120)


def _domain_exists(connect: str, domain: str) -> bool:
    try:
        result = subprocess.run(
            ["virsh", "-c", connect, "dominfo", domain],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ImageSetupError(f"could not query libvirt: {exc}") from exc
    if result.returncode == 0:
        return True
    detail = (result.stderr or result.stdout or "").lower()
    if "failed to get domain" in detail or "no domain with matching name" in detail:
        return False
    raise ImageSetupError(f"could not query libvirt domain {domain}: {detail.strip()[:500]}")


def _set_runtime_permissions(base_image: Path) -> None:
    overlay_dir = base_image.parent / "dast-win-overlays"
    overlay_dir.mkdir(parents=True, exist_ok=True)
    overlay_dir.chmod(0o2770)
    try:
        shutil.chown(base_image, user="libvirt-qemu", group="kvm")
        shutil.chown(overlay_dir, group="kvm")
    except (LookupError, PermissionError) as exc:
        raise ImageSetupError(
            "could not assign the Ubuntu libvirt-qemu:kvm permissions; run as root "
            "after PyPI/scripts/setup_ubuntu.sh"
        ) from exc


def prepare_uploaded_vhd(
    source: Path,
    *,
    base_image: Path,
    domain: str = "dast-win",
    connect: str = "qemu:///system",
    vcpus: int = 2,
    memory_mib: int = 4096,
    provisioning_network: str | None = None,
    start: bool = False,
) -> PreparedImage:
    """Convert the VHD, define an inactive template and optionally start provisioning."""
    _require_tool("qemu-img")
    _require_tool("virsh")
    _safe_domain_name(domain)
    if _domain_exists(connect, domain):
        raise ImageSetupError(f"refusing to replace existing libvirt domain: {domain}")
    source_format, virtual_size = convert_vhd(source, base_image)
    _set_runtime_permissions(base_image)
    xml = template_xml(
        domain=domain,
        base_image=base_image,
        vcpus=vcpus,
        memory_mib=memory_mib,
        provisioning_network=provisioning_network,
    )
    xml_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", suffix=".xml", prefix="dast-win-", delete=False
        ) as handle:
            handle.write(xml)
            xml_path = Path(handle.name)
        _virsh(connect, "define", str(xml_path))
    finally:
        if xml_path is not None:
            xml_path.unlink(missing_ok=True)
    if start:
        _virsh(connect, "start", domain)
    return PreparedImage(source_format, virtual_size, base_image.resolve(), domain, start)


def finalize_base_image(
    *,
    base_image: Path,
    domain: str = "dast-win",
    connect: str = "qemu:///system",
    attestation_path: Path,
    confirm_no_credentials: bool,
) -> None:
    """Freeze a provisioned image only after the operator shuts down and attests it."""
    if not confirm_no_credentials:
        raise ImageSetupError(
            "refusing to attest the guest without --confirm-no-credentials"
        )
    state = _virsh(connect, "domstate", domain).stdout.strip().lower()
    if state not in {"shut off", "shutdown"}:
        raise ImageSetupError(f"template domain must be shut off before finalizing (state={state})")
    info = image_info(base_image)
    if info.get("format") != "qcow2":
        raise ImageSetupError("base image is not qcow2")
    _command(["qemu-img", "check", str(base_image)])
    dumped = _virsh(connect, "dumpxml", domain).stdout
    try:
        root = ET.fromstring(dumped)
    except ET.ParseError as exc:
        raise ImageSetupError("libvirt returned invalid domain XML") from exc
    channels = [
        channel
        for channel in root.findall("./devices/channel")
        if channel.find("target") is not None
        and channel.find("target").get("name") == QGA_CHANNEL
    ]
    if len(channels) != 1:
        raise ImageSetupError("template must contain exactly one QEMU guest agent channel")
    nvram = root.find("./os/nvram")
    if nvram is None or not (nvram.text or "").strip():
        raise ImageSetupError("template has no initialized UEFI NVRAM; boot it once first")
    _set_runtime_permissions(base_image)
    base_image.chmod(stat.S_IRUSR | stat.S_IRGRP)
    attestation_path.parent.mkdir(parents=True, exist_ok=True)
    staging = attestation_path.with_name(f".{attestation_path.name}.partial")
    staging.write_text(
        json.dumps({"no_credentials_in_guest": True}, indent=2) + "\n",
        encoding="utf-8",
    )
    os.replace(staging, attestation_path)
    try:
        shutil.chown(attestation_path, user="root", group="kvm")
    except (LookupError, PermissionError) as exc:
        raise ImageSetupError(
            "could not assign the no-credentials attestation to root:kvm"
        ) from exc
    attestation_path.chmod(stat.S_IRUSR | stat.S_IRGRP)
