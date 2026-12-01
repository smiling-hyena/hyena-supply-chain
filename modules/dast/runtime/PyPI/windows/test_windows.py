"""Sysmon records in one end, a graded report out the other.

The design claim is that only the collector is new: Windows events translated into the
shared vocabulary flow through the *unmodified* Linux signal rules and come out with the
grades an equivalent Linux behaviour would get. These tests exercise that whole path
rather than asserting it in a comment.

Anything that stops at the event dict is not enough. Two real bugs found while building
this -- a wrong key name that silently dropped every C2 address, and an over-eager
`file.write` that graded every install HIGH -- produced perfectly plausible event dicts.
"""

import base64
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from hyena_dast.pypi_adapter import policy_for_behavior
from hyena_dast.severity_policy import (
    ObservedBehavior,
    ReviewStatus,
    SignalSeverity,
    roll_up,
)

from PyPI.backend.app import signals
from PyPI.windows import analyze as analyzer
from PyPI.windows import collect, guest_agent, sandbox
from PyPI.windows import collectors as win_collectors
from PyPI.windows import constants as win


WINDOWS_ROOT = Path(__file__).resolve().parent


def translate(records, **kw):
    return win_collectors.translate(records, **analyzer.collector_constants(), **kw)


def test_provisioner_grants_batch_logon_and_launcher_read_access():
    script = (WINDOWS_ROOT / "provision-analysis-task.ps1").read_text(encoding="utf-8")
    assert "SeBatchLogonRight" in script
    assert '"y" | & secedit.exe /configure' in script
    assert 'icacls.exe "$launcherDir\\run-analysis.ps1"' in script
    assert '"${runnerIdentity}:RX"' in script


def test_guest_artifact_name_preserves_complete_wheel_tags():
    wheel = Path("hyena_win_smoke-0.0.0-py3-none-win_amd64.whl")
    assert collect._guest_artifact_name(wheel) == wheel.name
    assert collect._guest_artifact_name(Path("package.tar.gz")) == "artifact.tar.gz"


def test_launcher_allows_safe_workspace_package_names_without_allowing_path_escape():
    script = (WINDOWS_ROOT / "run-analysis.ps1").read_text(encoding="utf-8")
    assert '[IO.Path]::GetDirectoryName($request.artifact)' in script
    assert '$artifactDirectory -ne "C:\\workspace"' in script
    assert "[A-Za-z0-9._+-]*" in script
    assert "StartsWith" not in script


def grade(behaviors, gaps=()):
    return roll_up(
        [ObservedBehavior(n, policy_for_behavior(n), count=c) for n, c in behaviors],
        observation_gaps=gaps,
    )


def outcome(records, stages=None, **kw):
    return analyzer.GuestOutcome(
        sysmon_records=records,
        stages=stages if stages is not None else [{
            "name": "install", "status": "succeeded", "started_at": "2026-09-27T01:00:00Z",
            "finished_at": "2026-09-27T01:00:09Z", "duration_seconds": 9.0, "exit_code": 0,
        }],
        attestation={"ok": True, "missing": []},
        **kw,
    )


def run(records, **kw):
    return analyzer.analyze(Path("evilpkg-1.0.tar.gz"), package="evilpkg",
                            collect=lambda _p: outcome(records, **kw))


T = "2026-09-27 01:00:{:02d}.000"
PY = r"C:\py\python.exe"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

DROPPER = [
    {"EventID": 1, "UtcTime": T.format(1), "ProcessId": "100", "ParentProcessId": "10",
     "Image": POWERSHELL, "CommandLine": "powershell.exe -w hidden -EncodedCommand SQBFAFgA"},
    {"EventID": 11, "UtcTime": T.format(2), "ProcessId": "100", "Image": PY,
     "TargetFilename": r"C:\Users\v\AppData\Roaming\svc.exe"},
    {"EventID": 13, "UtcTime": T.format(3), "ProcessId": "100", "Image": PY,
     "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\updater",
     "Details": r"C:\Users\v\AppData\Roaming\svc.exe"},
    {"EventID": 3, "UtcTime": T.format(4), "ProcessId": "100", "Image": PY,
     "DestinationIp": "203.0.113.9", "DestinationPort": "443", "Protocol": "tcp"},
]


# --- the analyzer end to end -------------------------------------------------

def test_dropper_keeps_unattributed_write_as_observation():
    report = run(DROPPER)
    s = report.signals
    assert len(s["process_signals"]["shell_spawns"]) == 1, "powershell must reach the shell rule"
    # Sysmon identifies the writer PID, but this fixture does not establish that
    # the process ran package code. Keep its write as evidence, not package behavior.
    assert s["filesystem_signals"]["outside_package_dir"] == []
    assert s["filesystem_signals"]["outside_package_dir_by_owner"]["unknown"] == 1
    assert [i["value"] for i in s["network_signals"]["network_iocs"]] == ["203.0.113.9"]
    assert report.summary["registry_events"] == 1
    assert report.analysis["signal_profile"] == "windows"
    assert set(report.behavior) == {
        "processes", "files", "dns", "dns_domains", "connections",
        "privilege", "flows", "host_boundary", "syscall_totals",
    }
    assert report.behavior["processes"][0]["type"] == "process.exec"
    assert report.behavior["connections"][0]["type"] == "network.connect"
    assert report.summary["process_events"] == len(report.behavior["processes"])
    assert report.summary["network_events"] == len(report.behavior["connections"])


def test_registry_run_key_reaches_the_existing_autorun_behaviour():
    """The behaviour Linux structurally cannot observe.

    Run-key persistence is not a file write, so it can never reach `autorun_location_write`
    through the `file.*` vocabulary. Stopping at "the event carries kind=autorun" would
    pass while the wiring was missing entirely -- so go through the real signals.
    """
    report = run(DROPPER)
    autorun = report.signals["filesystem_signals"]["autorun_location_write"]
    assert len(autorun) == 1
    assert autorun[0]["mechanism"] == "registry"
    assert report.signals["summary"]["counts"]["autostart_writes"] == 1
    assert report.analysis["registry_autorun_writes"] == 1

    rollup = grade([("autostart_writes", 1)])
    assert rollup.severity is SignalSeverity.HIGH
    assert rollup.review_status is ReviewStatus.REVIEW_REQUIRED


def test_credential_read_from_the_audit_hook_grades_high():
    path = r"C:\Users\v\AppData\Local\Google\Chrome\User Data\Default\Login Data"
    report = run([], file_read_records=[
        {"EventID": win_collectors.EID_FILE_READ_AUDIT, "UtcTime": T.format(5),
         "ProcessId": "9", "Image": PY, "TargetFilename": path},
    ])
    assert len(report.signals["filesystem_signals"]["sensitive_path_access"]) == 1
    assert grade([("sensitive_path_hits", 1)]).severity is SignalSeverity.HIGH


def test_a_blind_run_is_a_gap_not_a_clean_bill():
    """The failure the isolation/observation split exists to prevent.

    A guest whose Sysmon never started is fully isolated and sees nothing. A gap must
    force review without inventing severity.
    """
    report = run([])
    assert len(report.analysis["observation_gaps"]) == 5
    assert report.sandbox["observability_ok"] is False
    rollup = grade([("process_execution", 1)], gaps=report.analysis["observation_gaps"])
    assert rollup.severity is SignalSeverity.INFO
    assert rollup.review_status is ReviewStatus.REVIEW_REQUIRED


def test_failed_install_is_reported_as_a_gap():
    report = run(DROPPER, stages=[{"name": "install", "status": "failed",
                                   "started_at": "", "finished_at": "",
                                   "duration_seconds": 1.0, "exit_code": 1}])
    assert any("install did not complete" in g for g in report.analysis["observation_gaps"])


def test_a_guest_named_like_an_analysis_environment_is_a_gap():
    """A recon template that recognises the sandbox by its host or user
    name goes quiet, so a quiet run in such a guest is not a clean one."""
    report = run(DROPPER, guest_identity={"hostname": "WIN-DAST", "user": "dast-runner"})
    gaps = report.analysis["observation_gaps"]
    assert "guest identity looks like an analysis environment: hostname=win-dast" in gaps
    assert "guest identity looks like an analysis environment: user=dast-runner" in gaps
    assert report.sandbox["hostname"] == "WIN-DAST"
    assert report.sandbox["user"] == "dast-runner"


def test_an_ordinary_guest_identity_adds_no_gap():
    report = run(DROPPER, guest_identity={"hostname": "DESKTOP-4F2K9QX", "user": "dev"})
    assert not any("guest identity" in g for g in report.analysis["observation_gaps"])


@pytest.mark.parametrize(
    ("name", "flagged"),
    [("6dc3b5cb0be3", True), ("box", True), ("SANDBOX-01", True), ("malware-lab", True),
     ("dev", False), ("web-prod", False), ("DESKTOP-4F2K9QX", False)],
)
def test_identity_gaps_markers(name, flagged):
    assert bool(analyzer.identity_gaps({"hostname": name})) is flagged


def test_guest_agent_reports_the_identity_the_package_sees(monkeypatch):
    monkeypatch.setattr(guest_agent.socket, "gethostname", lambda: "DESKTOP-4F2K9QX")
    monkeypatch.setattr(guest_agent.getpass, "getuser", lambda: "dev")
    identity = guest_agent._identity()
    assert identity["hostname"] == "DESKTOP-4F2K9QX"
    assert identity["user"] == "dev"
    assert "home" in identity
    assert "identity" in guest_agent.Run().as_payload()


def test_harness_activity_never_becomes_package_behaviour():
    records = [
        {"EventID": 1, "UtcTime": T.format(1), "ProcessId": "50", "ParentProcessId": "1",
         "Image": r"C:\Windows\System32\curl.exe", "CommandLine": "curl.exe https://pypi.test/x"},
        {"EventID": 1, "UtcTime": T.format(2), "ProcessId": "60", "ParentProcessId": "1",
         "Image": r"C:\Windows\System32\cmd.exe", "CommandLine": "cmd.exe /c whoami"},
    ]
    report = run(records, harness_pids=[50])
    process = report.signals["process_signals"]
    assert process["downloader_invocations"] == []      # the agent's own pip
    assert len(process["shell_spawns"]) == 1            # the package's cmd.exe still counts
    assert process["harness_commands_excluded"] == 1


# --- the translator's sharp edges --------------------------------------------

def test_connect_uses_the_key_names_the_shared_rules_read():
    # Regression: address/port instead of dst_ip/dst_port parses fine, looks plausible,
    # and silently drops every C2 address from the report.
    events = translate([{"EventID": 3, "UtcTime": T.format(4), "ProcessId": "9",
                         "Image": PY, "DestinationIp": "203.0.113.9",
                         "DestinationPort": "443", "Protocol": "tcp"}])
    assert events[0]["data"]["dst_ip"] == "203.0.113.9"
    out = signals.build_network_signals(events, [], [], [], [], sinkhole_records=[])
    assert out["network_iocs"], "a connect that reaches no IoC row is an invisible C2"


def test_routine_write_inside_the_package_dir_emits_nothing():
    # Regression: emitting file.write for every create puts every install write into
    # sensitive_path_access -- a HIGH behaviour -- so a package grades HIGH for
    # unpacking itself.
    assert translate([{"EventID": 11, "UtcTime": T.format(2), "ProcessId": "9",
                       "Image": PY, "TargetFilename": r"C:\workspace\site\pkg\__init__.py"}]) == []


def test_windows_image_path_is_reduced_to_the_name_the_rules_match():
    # The shared _exec_exe splits on "/" only; an unnormalised Windows path matches nothing.
    events = translate([{"EventID": 1, "UtcTime": T.format(1), "ProcessId": "10",
                         "ParentProcessId": "1", "Image": r"C:\Windows\System32\cmd.exe",
                         "CommandLine": "cmd.exe /c whoami"}])
    assert signals._exec_exe(events[0]["data"]) == "cmd.exe"


def test_backslash_paths_survive_argv_splitting():
    events = translate([{"EventID": 1, "UtcTime": T.format(1), "ProcessId": "10",
                         "ParentProcessId": "1", "Image": r"C:\Windows\System32\cmd.exe",
                         "CommandLine": r'cmd.exe /c copy C:\a\b.txt C:\c'}])
    assert r"C:\a\b.txt" in events[0]["data"]["argv"]


def test_parent_edge_is_synthesised_so_the_tree_has_depth():
    events = translate([
        {"EventID": 1, "UtcTime": T.format(1), "ProcessId": "100", "ParentProcessId": "1",
         "Image": PY, "CommandLine": "python.exe setup.py"},
        {"EventID": 1, "UtcTime": T.format(2), "ProcessId": "200", "ParentProcessId": "100",
         "Image": r"C:\Windows\System32\cmd.exe", "CommandLine": "cmd.exe /c x"},
    ])
    tree = {n["pid"]: n for n in signals.build_process_signals(events)["process_tree"]}
    assert tree[200]["depth"] == 1, "a flat tree means the fork edge was lost"


def test_vm_fingerprint_registry_read_is_typed_as_a_probe():
    events = translate([{"EventID": 13, "UtcTime": T.format(3), "ProcessId": "9", "Image": PY,
                         "TargetObject": r"HKLM\SOFTWARE\VMware, Inc.\VMware Tools\InstallPath",
                         "Details": "x"}])
    assert events[0]["type"] == "evasion.probe"
    assert len(signals.build_evasion_signals(events)["virtualization_probes"]) == 1


def test_unknown_event_ids_are_dropped_not_guessed():
    assert translate([{"EventID": 255, "UtcTime": T.format(1), "ProcessId": "1"}]) == []


# --- keeping the Linux base intact -------------------------------------------

def test_windows_rules_are_put_back_after_use():
    linux_shells = set(signals._SHELLS)
    with analyzer.windows_rules():
        assert "powershell.exe" in signals._SHELLS
    assert signals._SHELLS == linux_shells, "the Windows profile leaked out of its scope"


def test_portable_constants_are_never_swapped():
    # These describe the internet and CI systems, not the host OS.
    before = (signals._EXFIL_DOMAINS, signals._CI_ENV_KEYS)
    with analyzer.windows_rules():
        assert (signals._EXFIL_DOMAINS, signals._CI_ENV_KEYS) == before


@pytest.mark.parametrize("name", win.PORTABLE_CONSTANTS)
def test_portable_constants_still_exist_upstream(name):
    # If the Linux base renames one of these, this list is stale and the claim above is
    # no longer checking anything.
    assert hasattr(signals, name)


# --- real runtime wiring ------------------------------------------------------


TEMPLATE_XML = """\
<domain type="kvm">
  <name>dast-win</name><uuid>11111111-1111-1111-1111-111111111111</uuid>
  <memory unit="KiB">4194304</memory><vcpu>2</vcpu>
  <devices>
    <disk type="file" device="disk"><source file="/old/base.qcow2"/>
      <target dev="vda" bus="virtio"/></disk>
    <disk type="file" device="cdrom"><source file="/old/install.iso"/></disk>
    <interface type="network"><source network="default"/></interface>
    <channel type="unix"><target type="virtio" name="org.qemu.guest_agent.0"/></channel>
  </devices>
</domain>
"""


def test_transient_domain_uses_fresh_overlay_and_only_sinkhole_nic(tmp_path):
    guest = sandbox.Guest(
        domain="dast-win", base_image=tmp_path / "base.qcow2",
        overlay=tmp_path / "run.qcow2", bridge="br-sinkhole",
    )
    root = ET.fromstring(sandbox._transient_domain_xml(TEMPLATE_XML, guest, "run-123"))
    assert root.findtext("name") == "run-123"
    assert root.find("uuid") is None
    disks = root.findall("./devices/disk")
    assert len(disks) == 1
    assert disks[0].find("source").get("file") == str(guest.overlay.resolve())
    interfaces = root.findall("./devices/interface")
    assert len(interfaces) == 1
    assert interfaces[0].find("source").get("bridge") == "br-sinkhole"
    assert root.find("./devices/channel") is not None


def test_transient_domain_rejects_host_share(tmp_path):
    xml = TEMPLATE_XML.replace("<devices>", '<devices><filesystem type="mount"/>')
    guest = sandbox.Guest(
        domain="dast-win", base_image=tmp_path / "base.qcow2",
        overlay=tmp_path / "run.qcow2", bridge="br-sinkhole",
    )
    with pytest.raises(sandbox.GuestCommandFailed, match="filesystem share"):
        sandbox._transient_domain_xml(xml, guest, "run-123")


def test_guest_file_write_is_chunked_and_checked(monkeypatch, tmp_path):
    calls = []

    def fake_agent(_guest, command, timeout_s=120):
        calls.append(command)
        operation = command["execute"]
        if operation == "guest-file-open":
            return 7
        if operation == "guest-file-write":
            raw = base64.b64decode(command["arguments"]["buf-b64"])
            return {"count": len(raw), "eof": False}
        return {}

    monkeypatch.setattr(sandbox, "agent", fake_agent)
    guest = sandbox.Guest("template", tmp_path / "base", tmp_path / "overlay")
    sandbox.write_guest_file(guest, r"C:\workspace\large.whl", b"x" * 700_000)
    writes = [call for call in calls if call["execute"] == "guest-file-write"]
    assert len(writes) == 3


def test_qga_error_payload_is_not_treated_as_an_empty_success(monkeypatch, tmp_path):
    monkeypatch.setattr(
        sandbox,
        "virsh",
        lambda *args, **kwargs: type("Result", (), {
            "returncode": 0,
            "stdout": '{"error":{"class":"GenericError","desc":"denied"}}',
            "stderr": "",
        })(),
    )
    guest = sandbox.Guest("template", tmp_path / "base", tmp_path / "overlay")
    with pytest.raises(sandbox.GuestCommandFailed, match="denied"):
        sandbox.agent(guest, {"execute": "guest-ping"})


def test_analysis_task_must_be_limited_and_outside_workspace(monkeypatch, tmp_path):
    task = {
        "UserId": "DESKTOP-4F2K9QX\\dev",
        "RunLevel": "Limited",
        "Execute": "powershell.exe",
        "Arguments": "-File C:\\Dast\\run-analysis.ps1",
    }
    monkeypatch.setattr(
        sandbox,
        "guest_exec",
        lambda *args, **kwargs: {
            "exitcode": 0,
            "stdout": json.dumps(task),
            "stderr": "",
        },
    )
    guest = sandbox.Guest("template", tmp_path / "base", tmp_path / "overlay")
    assert sandbox.analysis_task_ready(guest, r"\Dast\Analyze") is True
    task["UserId"] = "NT AUTHORITY\\SYSTEM"
    assert sandbox.analysis_task_ready(guest, r"\Dast\Analyze") is False


def test_host_network_guard_allows_only_sinkhole_ports(monkeypatch):
    commands = []

    def fake_run(argv, timeout_s=120):
        commands.append(argv)
        return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(sandbox, "_run", fake_run)
    guard = sandbox.HostNetworkGuard(
        bridge="br-test",
        subnet="10.87.1.0/24",
        gateway="10.87.1.1",
        analysis_id="abc123",
    )
    assert guard.start() is True
    rendered = [" ".join(command) for command in commands]
    assert any("--dports 80,443 -j ACCEPT" in command for command in rendered)
    assert any("-A DAST_WIN_ABC123 -j DROP" in command for command in rendered)
    assert any("-I INPUT 1 -i br-test" in command for command in rendered)
    guard.stop()
    rendered = [" ".join(command) for command in commands]
    assert any("-D INPUT -i br-test" in command for command in rendered)


def test_guest_module_discovery_uses_installed_tree(monkeypatch, tmp_path):
    site = tmp_path / "site"
    (site / "pkg" / "sub").mkdir(parents=True)
    (site / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (site / "pkg" / "sub" / "payload.py").write_text("", encoding="utf-8")
    (site / "native.cp312-win_amd64.pyd").write_bytes(b"")
    monkeypatch.setattr(guest_agent, "SITE", site)
    assert guest_agent.discover_modules() == ["native", "pkg", "pkg.sub.payload"]


def test_from_vm_stages_instrumentation_and_cleans_up(monkeypatch, tmp_path):
    actions = []

    class FakeSinkhole:
        def __init__(self, workspace, analysis_id):
            self.active = False
            self.status = "not started"
            self.bridge_interface = "br-test"
            self.subnet = "10.87.1.0/24"
            self.bind_ip = "10.87.1.1"
            self.ca_pem = workspace / "mitm-ca.pem"
            self.ca_key = workspace / "mitm-ca.key"

        def start(self):
            self.active = True
            self.status = "capturing"
            self.ca_pem.write_text("test ca", encoding="ascii")
            self.ca_key.write_text("test key", encoding="ascii")

        def stop(self):
            actions.append("sinkhole.stop")
            self.status = "success (0 captured)"

        def records(self):
            return []

        def dns_records(self):
            return []

    monkeypatch.setattr(collect, "Sinkhole", FakeSinkhole)

    class FakeNetworkGuard:
        def __init__(self, **kwargs):
            pass

        def start(self):
            actions.append("guard.start")
            return True

        def stop(self):
            actions.append("guard.stop")

    monkeypatch.setattr(sandbox, "HostNetworkGuard", FakeNetworkGuard)
    monkeypatch.setattr(sandbox, "create_overlay", lambda guest: actions.append("overlay"))

    def fake_start(guest):
        guest.active_domain = "run-domain"
        actions.append("start")

    monkeypatch.setattr(sandbox, "start", fake_start)
    monkeypatch.setattr(collect, "_wait_for_agent", lambda guest: True)
    monkeypatch.setattr(sandbox, "configure_guest_network", lambda *args: True)
    monkeypatch.setattr(sandbox, "sysmon_running", lambda guest: True)
    monkeypatch.setattr(sandbox, "analysis_task_ready", lambda *args: True)
    monkeypatch.setattr(sandbox, "clear_sysmon", lambda guest: actions.append("clear"))
    staged = {}
    monkeypatch.setattr(
        sandbox, "write_guest_file", lambda guest, path, data: staged.setdefault(path, data)
    )
    guest_run = {
        "instrumentation_ready": True,
        "is_admin": False,
        "harness_writable": False,
        "stages": [{"name": "install", "status": "succeeded"}],
        "harness_pids": [], "file_read_records": [], "declared_deps": [], "errors": [],
    }

    def fake_read(_guest, path):
        if path == collect.GUEST_RUN_JSON:
            return json.dumps(guest_run)
        return ""

    monkeypatch.setattr(sandbox, "read_guest_file", fake_read)
    monkeypatch.setattr(
        sandbox, "run_analysis_task", lambda *args, **kwargs: json.dumps(guest_run)
    )
    guest_exec_calls = []

    def fake_guest_exec(*args, **kwargs):
        guest_exec_calls.append((args, kwargs))
        return {"exitcode": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(sandbox, "guest_exec", fake_guest_exec)
    monkeypatch.setattr(sandbox, "collect_sysmon", lambda *args: [{"EventID": 1}])

    def fake_stop(guest):
        guest.active_domain = None
        actions.append("stop")

    monkeypatch.setattr(sandbox, "stop", fake_stop)
    monkeypatch.setattr(sandbox, "discard_overlay", lambda guest: actions.append("discard"))
    artifact = tmp_path / "hyena_win_smoke-0.0.0-py3-none-win_amd64.whl"
    artifact.write_bytes(b"wheel")
    agent_source = tmp_path / "guest_agent.py"
    agent_source.write_text("# agent", encoding="utf-8")
    controls = {"guest_not_admin": True, "no_credentials_in_guest": True}
    result = collect.from_vm(
        artifact, domain="template", base_image=tmp_path / "base.qcow2",
        overlay=tmp_path / "run.qcow2", controls=controls, analysis_id="abc123",
        run_dir=tmp_path / "raw", agent_source=agent_source,
    )
    assert result.attestation["ok"] is True
    assert any(path.endswith("sitecustomize.py") for path in staged)
    assert any(path.endswith("_dast_import_sweep.py") for path in staged)
    assert any(path.endswith("_dast_call_sweep.py") for path in staged)
    assert rf"{collect.GUEST_WORKSPACE}\{artifact.name}" in staged
    cleanup_commands = [
        args[2][-1]
        for args, _kwargs in guest_exec_calls
        if len(args) >= 3 and args[1] == "powershell.exe" and "Remove-Item" in args[2][-1]
    ]
    assert cleanup_commands == [
        "if (Test-Path -LiteralPath 'C:\\workspace\\guest-run.json') { "
        "Remove-Item -LiteralPath 'C:\\workspace\\guest-run.json' -Force -ErrorAction Stop }"
    ]
    assert actions[-4:] == ["stop", "discard", "guard.stop", "sinkhole.stop"]
