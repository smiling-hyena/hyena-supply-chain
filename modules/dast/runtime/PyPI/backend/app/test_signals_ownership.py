from . import collectors, signals


def _event(kind, pid, path=None, *, cwd=None, argv=None):
    data = {"path": path, "cwd": cwd} if kind == "file.write_outside_site" else {
        "exe": "/usr/bin/python", "cwd": cwd, "argv": argv or []
    }
    return {"type": kind, "pid": pid, "stage": "install", "timestamp": "2026-10-04T00:00:00Z", "data": data}


def test_snapshot_without_writer_does_not_promote_but_package_home_write_does():
    events = [
        _event("process.exec", 10, cwd="/workspace/_src/target", argv=["sh", "/workspace/_src/target/setup.sh"]),
        _event("process.exec", 11, argv=["python", "-m", "pip", "install"]),
        _event("file.write_outside_site", 10, "/home/user/.config/hook"),
        _event("file.write_outside_site", 11, "/tmp/tmpabcdefgh"),
    ]
    diff = {"created": [{"path": "/home/user/.config/unattributed"}], "modified": [], "deleted": []}
    signals.mark_event_owners(events, "target")
    result = signals.build_filesystem_signals(diff, events, "/workspace", set(), "target")
    assert [item["path"] for item in result["outside_package_dir"]] == ["/home/user/.config/hook"]
    assert result["outside_package_dir_by_owner"]["build_tool"] == 1
    assert [item["path"] for item in result["outside_package_dir_observed"]] == ["/home/user/.config/unattributed"]


def test_code_counts_only_target_package_and_keeps_other_owner_counts():
    def compile_at(path):
        return {"type": "code.compile", "pid": 9, "stage": "install", "timestamp": "2026-10-04T00:00:00Z",
                "data": {"filename": "<string>", "caller_file": path}}

    events = [
        compile_at("/workspace/site/target/__init__.py"),
        compile_at("/workspace/site/dependency/__init__.py"),
        compile_at("/usr/local/lib/python3.12/site-packages/setuptools/build_meta.py"),
        compile_at(None),
    ]
    signals.mark_event_owners(events, "target")
    result = signals.build_code_signals(events, set(), package_name="target")
    assert len(result["eval_exec_calls"]) == 1
    assert result["compiles_by_owner"] == {"package": 1, "build_tool": 1, "harness": 0, "unknown": 2}


def test_relay_endpoint_is_labelled_and_not_a_package_connection():
    events = [
        {"type": "network.connect", "stage": "install", "timestamp": "2026-10-04T00:00:00Z", "pid": 3,
         "data": {"dst_ip": "10.86.1.1", "dst_port": 12150}},
        {"type": "network.connect", "stage": "install", "timestamp": "2026-10-04T00:00:01Z", "pid": 3,
         "data": {"dst_ip": "203.0.113.5", "dst_port": 443}},
    ]
    signals.mark_relay_connections(events, ("10.86.1.1", 12150))
    flows = [
        {"src": "10.0.0.2", "dst": "10.86.1.1", "dst_port": 12150, "packets": 2},
        {"src": "10.0.0.2", "dst": "203.0.113.5", "dst_port": 443, "packets": 1},
    ]
    result = signals.build_network_signals(events, flows, [], [], [])
    assert events[0]["data"]["relay"] is True
    assert result["registry_relay_connects"] == 1
    assert result["connection_events"] == 1
    assert [item["ip"] for item in result["raw_connect_targets"]] == ["203.0.113.5"]
    assert [item["dst"] for item in result["registry_relay_pcap_flows"]] == ["10.86.1.1"]
    assert [item["dst"] for item in result["destinations"]] == ["203.0.113.5"]


def test_relay_pcap_without_connect_trace_is_still_excluded():
    flows = [{"src": "10.0.0.2", "dst": "10.86.1.1", "dst_port": 12150, "packets": 2}]
    result = signals.build_network_signals(
        [], flows, [], [], [], relay_endpoint=("10.86.1.1", 12150)
    )
    assert result["registry_relay_pcap_flows"] == flows
    assert result["destinations"] == []
    assert result["raw_connect_targets"] == []
    assert signals.external_iocs(result["network_iocs"]) == []


def test_relay_endpoint_uses_active_sandbox_front():
    from types import SimpleNamespace
    from .package import _relay_endpoint

    sinkhole = SimpleNamespace(active=True, relay_active=True, bind_ip="10.86.1.1")
    assert _relay_endpoint(sinkhole) == ("10.86.1.1", 8443)
    sinkhole.relay_active = False
    assert _relay_endpoint(sinkhole) is None


def test_file_sweep_own_files_are_not_package_writes():
    assert collectors._outside_package_dir("/workspace/_dast_file_sweep.py") is False
    assert collectors._outside_package_dir("/workspace/_file-sweep-targets.json") is False
    assert collectors._outside_package_dir("/workspace/payload.sh") is True
