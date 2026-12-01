from __future__ import annotations

import json
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from PyPI.windows import image_setup


def _result(stdout: str = "", stderr: str = "", returncode: int = 0):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def _required_element(parent: ET.Element, path: str) -> ET.Element:
    element = parent.find(path)
    assert element is not None
    return element


def test_template_has_one_disk_qga_and_no_network_by_default(tmp_path):
    root = ET.fromstring(
        image_setup.template_xml(
            domain="dast-win",
            base_image=tmp_path / "base.qcow2",
        )
    )

    assert root.get("type") == "kvm"
    assert root.findtext("name") == "dast-win"
    disks = root.findall("./devices/disk")
    assert len(disks) == 1
    assert _required_element(disks[0], "source").get("file") == str(
        (tmp_path / "base.qcow2").resolve()
    )
    assert _required_element(disks[0], "target").get("bus") == "sata"
    channels = root.findall("./devices/channel")
    assert len(channels) == 1
    assert _required_element(channels[0], "target").get("name") == image_setup.QGA_CHANNEL
    assert root.findall("./devices/interface") == []
    assert _required_element(root, "./os/firmware/feature").get("name") == "secure-boot"


def test_template_adds_only_the_explicit_provisioning_network(tmp_path):
    root = ET.fromstring(
        image_setup.template_xml(
            domain="dast-win",
            base_image=tmp_path / "base.qcow2",
            provisioning_network="default",
        )
    )

    interfaces = root.findall("./devices/interface")
    assert len(interfaces) == 1
    assert _required_element(interfaces[0], "source").get("network") == "default"
    assert _required_element(interfaces[0], "model").get("type") == "e1000e"


@pytest.mark.parametrize("bad_name", ["", "a b", "../guest", "x" * 64])
def test_template_rejects_unsafe_domain_names(tmp_path, bad_name):
    with pytest.raises(image_setup.ImageSetupError, match="domain name"):
        image_setup.template_xml(domain=bad_name, base_image=tmp_path / "base.qcow2")


def test_validate_uploaded_vhd_accepts_only_bounded_vhd(monkeypatch, tmp_path):
    source = tmp_path / "server.vhd"
    source.write_bytes(b"fixture")
    monkeypatch.setattr(
        image_setup,
        "image_info",
        lambda path: {"format": "vpc", "virtual-size": 64 * 1024**3},
    )

    assert image_setup.validate_uploaded_vhd(source) == ("vpc", 64 * 1024**3)

    monkeypatch.setattr(
        image_setup,
        "image_info",
        lambda path: {"format": "raw", "virtual-size": 64 * 1024**3},
    )
    with pytest.raises(image_setup.ImageSetupError, match="expected Microsoft VHD"):
        image_setup.validate_uploaded_vhd(source)


def test_convert_vhd_is_atomic_and_refuses_overwrite(monkeypatch, tmp_path):
    source = tmp_path / "server.vhd"
    destination = tmp_path / "base.qcow2"
    source.write_bytes(b"uploaded-vhd")
    monkeypatch.setattr(
        image_setup,
        "validate_uploaded_vhd",
        lambda path: ("vpc", 64 * 1024**3),
    )
    monkeypatch.setattr(image_setup, "_check_conversion_space", lambda *args: None)

    def fake_command(argv, **kwargs):
        if argv[1] == "convert":
            Path(argv[-1]).write_bytes(b"qcow2")
            return _result()
        if argv[1] == "info":
            return _result(json.dumps({"format": "qcow2", "virtual-size": 64 * 1024**3}))
        if argv[1] == "check":
            return _result()
        raise AssertionError(argv)

    monkeypatch.setattr(image_setup, "_command", fake_command)

    assert image_setup.convert_vhd(source, destination) == ("vpc", 64 * 1024**3)
    assert destination.read_bytes() == b"qcow2"
    assert not list(tmp_path.glob("*.partial"))
    with pytest.raises(image_setup.ImageSetupError, match="refusing to overwrite"):
        image_setup.convert_vhd(source, destination)


def test_finalize_requires_operator_attestation(tmp_path):
    with pytest.raises(image_setup.ImageSetupError, match="confirm-no-credentials"):
        image_setup.finalize_base_image(
            base_image=tmp_path / "base.qcow2",
            domain="dast-win",
            attestation_path=tmp_path / "attestation.json",
            confirm_no_credentials=False,
        )


def test_finalize_makes_attestation_readable_to_runtime_group(monkeypatch, tmp_path):
    base = tmp_path / "base.qcow2"
    base.write_bytes(b"qcow2")
    attestation = tmp_path / "windows-attestation.json"
    chowns = []

    def fake_virsh(_connect, command, *_args):
        if command == "domstate":
            return _result("shut off\n")
        if command == "dumpxml":
            return _result(
                "<domain><os><nvram>/tmp/nvram.fd</nvram></os><devices>"
                '<channel><target name="org.qemu.guest_agent.0"/></channel>'
                "</devices></domain>"
            )
        raise AssertionError(command)

    monkeypatch.setattr(image_setup, "_virsh", fake_virsh)
    monkeypatch.setattr(image_setup, "image_info", lambda _path: {"format": "qcow2"})
    monkeypatch.setattr(image_setup, "_command", lambda *_args, **_kwargs: _result())
    monkeypatch.setattr(image_setup, "_set_runtime_permissions", lambda _path: None)
    monkeypatch.setattr(
        image_setup.shutil,
        "chown",
        lambda path, **kwargs: chowns.append((Path(path), kwargs)),
    )

    image_setup.finalize_base_image(
        base_image=base,
        domain="dast-win",
        attestation_path=attestation,
        confirm_no_credentials=True,
    )

    assert json.loads(attestation.read_text(encoding="utf-8")) == {"no_credentials_in_guest": True}
    assert chowns == [(attestation, {"user": "root", "group": "kvm"})]
