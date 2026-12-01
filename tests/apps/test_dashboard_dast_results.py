"""DAST presentation keeps missing measurements and observation limits visible."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def describe(value):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required")
    program = """
        globalThis.$t=text=>text;
        globalThis.$tf=(text,...fields)=>text.replace(/\{(\d+)\}/g,(m,i)=>fields[i]);
        const fs=require('fs'),p=require('./apps/dashboard/assets/dast-results.js');
        const value=JSON.parse(fs.readFileSync(0,'utf8')),before=JSON.stringify(value);
        const result=p.describe(value);
        if(JSON.stringify(value)!==before)throw Error('Input was changed');
        process.stdout.write(JSON.stringify(result));
    """
    return json.loads(
        subprocess.run(
            [node, "-e", program],
            cwd=ROOT,
            input=json.dumps(value),
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        ).stdout
    )


def section(result, name):
    return next(item for item in result["sections"] if item["id"] == name)


def snapshot(**sections):
    return {"context": {"status": "available", "snapshot": {"sections": sections}}}


def test_absent_measurements_stay_unknown_and_recorded_zero_stays_zero():
    absent = describe({})
    assert absent["coverage"]["install"] is None
    assert absent["coverage"]["modules"] == {"loaded": None, "total": None}
    assert all(x["count"] is None for x in absent["sections"])
    measured = describe(
        {
            "execution": {
                "install_succeeded": False,
                "call_coverage": {
                    "modules_loaded": 0,
                    "modules_enumerated": 0,
                    "calls_completed": 0,
                },
            }
        }
    )
    assert measured["coverage"]["install"] is False
    assert measured["coverage"]["calls"]["returned"] == 0
    assert measured["coverage"]["calls"]["exceptions"] is None


def test_summary_wins_without_combining_overlapping_error_counts():
    result = describe(
        {
            "execution": {"call_coverage": {"calls_completed": 99}},
            "summary": {
                "counts": {
                    "exported_functions_called": 2,
                    "call_candidates": 7,
                    "calls_exception": 3,
                    "calls_type_error": 2,
                    "calls_rejected": 1,
                    "calls_timeout": 1,
                },
                "called_functions": [
                    {
                        "path": "tool.run",
                        "outcome": "exception",
                        "error_type": "TypeError",
                        "error": "Keep punctuation.",
                    }
                ],
                "module_sweep": [{"module": "tool.js", "ok": False, "error": "Cannot load."}],
            },
        }
    )
    coverage = result["coverage"]
    assert coverage["calls"] == {
        "total": 7,
        "returned": 2,
        "exceptions": 3,
        "typeErrors": 2,
        "rejected": 1,
        "timeouts": 1,
    }
    assert coverage["callRows"][0]["cells"][-1] == "Keep punctuation."
    assert coverage["moduleRows"][0]["cells"][-1] == "Cannot load."


def test_file_differences_do_not_invent_operations_or_hide_failures():
    npm = describe(
        snapshot(
            filesystem={
                "status": "available",
                "data": {
                    "changed_paths": ["/tmp/example"],
                    "chmod_results": [{"path": "/tmp/example", "succeeded": False}],
                },
            }
        )
    )
    assert len(section(npm, "filesystem")["rows"]) == 1
    assert section(npm, "filesystem")["rows"][0]["cells"][0] == "Changes\nPermission change result"
    assert section(npm, "filesystem")["rows"][0]["cells"][2] == "Permission change Failed"
    pypi = describe(
        snapshot(
            filesystem={
                "status": "available",
                "data": {
                    "created": [{"path": "/tmp/new"}],
                    "modified": [],
                    "deleted": ["/tmp/old"],
                },
            }
        )
    )
    assert [x["cells"][0] for x in section(pypi, "filesystem")["rows"]] == ["Created", "Deleted"]


def test_network_attempts_and_correlation_checks_are_not_success_or_malice():
    result = describe(
        snapshot(
            network={
                "status": "available",
                "data": {
                    "raw_connect_targets": [{"ip": "192.0.2.1", "port": 443}],
                    "connection_failures": [],
                    "known_gaps": ["Outcome not recorded."],
                },
            },
            correlations={
                "status": "available",
                "data": {
                    "chains": [
                        {"title": "First then second.", "verified": True, "gap_seconds": 0.5},
                    ]
                },
            },
        )
    )
    net = section(result, "network_records")
    assert net["rows"][0]["cells"][0] == "Connection attempt"
    assert net["knownGaps"] == ["Outcome not recorded."]
    assert net["truncated"] is False
    assert net["count"] == 1
    grouped = section(result, "network")
    assert grouped["rows"][0]["cells"][0] == "192.0.2.1:443"
    assert grouped["rows"][0]["cells"][4] == "Connection attempt 1"
    assert "a malicious verdict is not confirmed" in section(result, "correlations")["note"]


def test_partial_and_unknown_sections_do_not_report_complete_zero():
    result = describe(
        snapshot(
            env={
                "status": "partial",
                "data": {"key_access_counts": {}},
                "truncated_paths": ["key_access_counts"],
            },
            code={"status": "available", "data": {"requires": []}},
        )
    )
    assert section(result, "env")["count"] is None
    assert section(result, "env")["truncated"] is True
    assert section(result, "code")["count"] == 0
    assert section(result, "process")["count"] is None


def test_pypi_fields_and_packet_state_are_preserved():
    value = snapshot(
        env={"data": {"keys_accessed": {"HOME": 3}}},
        process={"data": {"process_tree": [{"pid": 7, "ppid": 2, "exe": "python"}]}},
        timing={"data": {"max_processes": 0}},
    )
    value["summary"] = {"packet_observation": {"status": "partial", "kernel_dropped": 4}}
    value["execution"] = {
        "stages": [
            {"name": "install", "status": "failed", "exit_code": 1, "detail": "Original reason."}
        ]
    }
    result = describe(value)
    assert section(result, "env")["rows"][0]["cells"] == ["Variable lookup", "HOME", "3"]
    assert section(result, "process")["rows"][0]["cells"][:3] == ["7", "2", "python"]
    assert result["coverage"]["packet"]["kernel_dropped"] == 4
    assert result["coverage"]["stageRows"][0]["cells"][-1] == "Original reason."


def test_native_npm_probe_supplies_rows_without_overwriting_report_values():
    value = snapshot(
        coverage={
            "status": "available",
            "data": {
                "entry_point": "fallback.js",
                "entry_point_kind": "fallback",
                "fallback_used": True,
                "module_sweep_enumerated": 4,
                "module_sweep_loaded": 3,
                "module_sweep": [{"module": "fallback.js", "ok": True}],
                "attempts": [{"declared": "missing.js", "ok": False, "error": "Missing."}],
                "called_functions": [{"path": "entry.run", "outcome": "returned"}],
            },
        }
    )
    value["execution"] = {
        "entry_point_path": "reported.js",
        "fallback_used": False,
        "call_coverage": {"calls_completed": 5},
    }
    result = describe(value)["coverage"]
    assert result["entry"]["path"] == "reported.js"
    assert result["entry"]["fallback"] is False
    assert result["modules"] == {"loaded": 3, "total": 4}
    assert result["calls"]["returned"] == 5
    assert result["moduleRows"][0]["cells"][:2] == ["fallback.js", "Loaded"]
    assert result["callRows"][0]["cells"][0] == "entry.run"
    assert result["attemptRows"][0]["cells"][-1] == "Missing."


def test_native_pypi_candidates_are_not_successful_imports():
    value = snapshot(
        coverage={
            "status": "available",
            "data": {
                "import_sweep_modules": ["one", "two"],
                "import_sweep": {"loaded": 1},
                "call_coverage": {
                    "total": 2,
                    "outcomes": {"returned": 1, "exception": 1},
                    "error_types": {"TypeError": 1},
                },
            },
        }
    )
    result = describe(value)["coverage"]
    assert result["modules"] == {"loaded": 1, "total": 2}
    assert all(row["cells"][1] == "Result not recorded" for row in result["moduleRows"])
    assert result["import"] is None
    assert result["calls"] == {
        "total": 2,
        "returned": 1,
        "exceptions": 1,
        "typeErrors": 1,
        "rejected": 0,
        "timeouts": 0,
    }


def test_native_complete_empty_differs_from_partial_or_missing():
    empty = describe(
        snapshot(
            coverage={
                "status": "available",
                "data": {
                    "called_functions": [],
                    "import_sweep_modules": [],
                },
            }
        )
    )["coverage"]
    assert empty["calls"]["total"] == 0
    assert empty["calls"]["returned"] == 0
    assert empty["modules"] == {"loaded": None, "total": 0}
    partial = describe(
        snapshot(
            coverage={
                "status": "partial",
                "data": {
                    "called_functions": [],
                    "import_sweep_modules": [],
                    "call_coverage": {"total": 7, "outcomes": {}},
                },
            }
        )
    )["coverage"]
    assert partial["calls"]["total"] == 7
    assert partial["calls"]["returned"] is None
    assert partial["modules"]["total"] is None
    missing = describe(snapshot(coverage={"status": "available", "data": {}}))["coverage"]
    assert missing["calls"]["total"] is None


def test_malformed_rows_survive_and_process_commands_supply_missing_paths():
    value = snapshot(
        coverage={
            "status": "available",
            "data": {
                "module_sweep": [None, 7, {"module": "ok", "ok": True}],
                "called_functions": [None],
                "attempts": [None],
            },
        },
        process={
            "status": "available",
            "data": {
                "process_tree": [None, {"pid": 2}, {"pid": 3}, {"pid": 4}],
                "commands": [
                    None,
                    {"pid": 2, "pathname": "/bin/sh", "argv": ["sh"]},
                    {"pid": 3, "exe": "python"},
                    {"pid": 4, "process_name": "worker"},
                ],
            },
        },
        filesystem={"status": "available", "data": {"changed_paths": [None]}},
    )
    value["execution"] = {"stages": [None]}
    result = describe(value)
    assert result["coverage"]["calls"]["returned"] is None
    assert len(result["coverage"]["moduleRows"]) == 3
    assert result["coverage"]["attemptRows"][0]["cells"][-1] == "No information"
    assert [row["cells"][2] for row in section(result, "process")["rows"]] == [
        "No information",
        "/bin/sh",
        "python",
        "worker",
    ]


def test_reexecution_keeps_every_command_in_order_and_orphans_remain_visible():
    result = describe(
        snapshot(
            process={
                "status": "available",
                "data": {
                    "process_tree": [{"pid": 5, "ppid": 1, "pathname": "/bin/python"}],
                    "commands": [
                        {"pid": 5, "pathname": "/bin/sh", "argv": ["sh", "-c", "echo hello"]},
                        {
                            "pid": 5,
                            "pathname": "/bin/python",
                            "argv": ["python", "tool.py", "--first", "--second"],
                        },
                        {"pid": 5, "pathname": "/bin/python", "argv": ["python", "again.py", ""]},
                        {"pathname": "/bin/no-pid", "argv": ["no-pid"]},
                        {"pid": 8, "exe": "other", "args": ["other", "arg"]},
                    ],
                },
            }
        )
    )
    rows = section(result, "process")["rows"]
    assert len(rows) == 3  # One tree row and two commands absent from the tree.
    assert rows[0]["cells"][2] == "/bin/sh\n/bin/python"
    assert rows[0]["cells"][3].splitlines() == [
        'sh -c "echo hello"',
        "python tool.py --first --second",
        'python again.py ""',
    ]
    assert rows[1]["cells"][2] == "/bin/no-pid"
    assert rows[2]["cells"][2] == "other"


def test_status_and_phase_lookup_does_not_read_inherited_properties():
    result = describe(
        {
            "execution": {
                "stages": [
                    {"name": "constructor", "status": "toString"},
                    {"name": "__proto__", "status": "hasOwnProperty"},
                ]
            },
            "summary": {"called_functions": [{"outcome": "constructor"}]},
        }
    )
    assert result["coverage"]["stageRows"][0]["cells"][:2] == ["constructor", "toString"]
    assert result["coverage"]["stageRows"][1]["cells"][:2] == ["__proto__", "hasOwnProperty"]
    assert result["coverage"]["callRows"][0]["cells"][2] == "constructor"


def test_supplemental_file_paths_merge_without_losing_type_or_original_notes():
    result = describe(
        snapshot(
            filesystem={
                "status": "available",
                "data": {
                    "created": [{"path": "/tmp/tool", "mode": "0o755"}],
                    "outside_package_dir": [
                        "/tmp/tool",
                        {"path": "/outside-only", "note": "Trace only."},
                    ],
                    "sensitive_path_hits": ["/sensitive-only"],
                    "sensitive_path_access": [
                        {"path": "/sensitive-only", "type": "file.read", "stage": "install"}
                    ],
                    "autostart_writes": ["/startup-only"],
                    "autorun_location_write": [{"path": "/startup-only"}],
                    "exec_drop_chmod": [{"path": "/tmp/tool", "mode": "0o755"}],
                },
            }
        )
    )
    fs = section(result, "filesystem")
    assert fs["count"] == 4
    paths = {r["cells"][1]: r["cells"] for r in fs["rows"]}
    # What the package did beyond installing leads the kind column.
    assert paths["/tmp/tool"][0].splitlines() == [
        "Outside the package path",
        "Created files and execute permission changes",
        "Created",
    ]
    assert "Trace only." in paths["/outside-only"][2]
    assert "File read" in paths["/sensitive-only"][2]
    assert "install" in paths["/sensitive-only"][3]
    assert "Write to auto-run path" in paths["/startup-only"][0]


def test_network_auxiliary_formats_keep_recorded_details_without_success_claim():
    result = describe(
        snapshot(
            network={
                "status": "partial",
                "data": {
                    "sni_records": [
                        {
                            "Src": "192.0.2.1",
                            "Dst": "192.0.2.2",
                            "DstPort": 443,
                            "SNI": "one.invalid",
                        }
                    ],
                    "sni_mismatches": [
                        {
                            "src": "192.0.2.3",
                            "dst": "192.0.2.4",
                            "dst_port": 8443,
                            "sni": "two.invalid",
                            "resolved_ips": ["192.0.2.5"],
                        }
                    ],
                    "local_listeners": [{"ip": "127.0.0.1", "port": 8000, "pid": 8}],
                    "destinations": [
                        {"src": "192.0.2.1", "dst": "192.0.2.2", "dst_port": 443, "packets": 0}
                    ],
                    "domain_entropy": [{"domain": "one.invalid", "entropy": 2.5}],
                    "connection_failures": [],
                },
            }
        )
    )
    net = section(result, "network_records")
    assert net["count"] is None
    assert len(net["rows"]) == 5
    assert net["rows"][0]["cells"][2] == "one.invalid"
    assert "Destination port: 443" in net["rows"][0]["cells"][3]
    assert "DNS reply address: 192.0.2.5" in net["rows"][1]["cells"][3]
    assert "PID: 8" in net["rows"][2]["cells"][3]
    assert "Recorded packets: 0" in net["rows"][3]["cells"][3]
    assert net["rows"][4]["cells"][3] == "2.5"
    assert all(r["cells"][0] != "Connection error record" for r in net["rows"])


def test_legacy_nested_probe_and_direct_probe_supply_the_same_detail_rows():
    probe = {
        "entry_point": "inner.js",
        "module_sweep": [{"module": "inner.js", "ok": True}],
        "called_functions": [{"module": "inner.js", "path": "inner.js.run", "outcome": "returned"}],
        "attempts": [{"declared": "inner.js", "path": "inner.js", "ok": True}],
    }
    direct = describe(snapshot(coverage={"status": "available", "data": probe}))["coverage"]
    nested = describe(
        snapshot(
            coverage={
                "status": "available",
                "data": {
                    "require_probe": probe,
                    "entry_point": "outer.js",
                },
            }
        )
    )["coverage"]
    for key in ("moduleRows", "callRows", "attemptRows", "calls"):
        assert direct[key] == nested[key]
    assert direct["entry"]["path"] == "inner.js"
    assert nested["entry"]["path"] == "outer.js"


def test_internal_section_reason_is_retained_separately_from_display_note():
    result = describe(
        snapshot(network={"status": "unavailable", "reason": "legacy_snapshot_missing."})
    )
    net = section(result, "network")
    assert net["reason"] == "legacy_snapshot_missing."
    assert "legacy_snapshot_missing" not in (net["note"] or "")


def test_call_name_only_removes_an_exact_module_prefix_followed_by_dot():
    result = describe(
        {
            "summary": {
                "called_functions": [
                    {"module": "pkg.module", "path": "pkg.module.run"},
                    {"module": "pkg.module", "path": "pkg.moduleNested.run"},
                    {"module": "pkg.module", "path": "pkg.module"},
                    {"module": "pkg.module", "path": "other.run"},
                ]
            }
        }
    )
    assert [r["cells"][0] for r in result["coverage"]["callRows"]] == [
        "run",
        "pkg.moduleNested.run",
        "pkg.module",
        "other.run",
    ]


def overview(result, name):
    return next(item for item in result["overview"] if item["id"] == name)


def test_overview_missing_is_not_empty_and_partial_is_explicit():
    missing = describe({})
    assert all(x["summary"] == "Detail records not confirmed" for x in missing["overview"])
    assert all(not x["details"] for x in missing["overview"])
    empty = describe(
        snapshot(
            process={"status": "available", "data": {"commands": []}},
            filesystem={"status": "available", "data": {"changed_paths": []}},
            network={"status": "partial", "data": {"dns_queries": []}},
        )
    )
    assert overview(empty, "process")["summary"] == "No processes were recorded"
    assert "Changed paths: 0" in overview(empty, "filesystem")["details"]
    net = overview(empty, "network")
    assert net["status"] == "partial"
    assert net["details"][0] == "Based on stored records"
    assert "Connection attempt records not confirmed" in net["details"]
    assert "0 connection attempts" not in net["details"]


def test_process_overview_counts_distinct_pid_and_limits_file_examples():
    result = describe(
        snapshot(
            process={
                "status": "available",
                "data": {
                    "process_tree": [
                        {"pid": 1, "pathname": "/bin/sh"},
                        {"pid": 2, "exe": "python"},
                    ],
                    "commands": [
                        {"pid": 1, "pathname": "/bin/sh"},
                        {"pid": 1, "pathname": "/usr/bin/node"},
                        {"pid": 2, "exe": "python"},
                        {"pathname": "/extra/hidden-fourth"},
                    ],
                },
            }
        )
    )
    item = overview(result, "process")
    assert "Processes with a PID: 2" in item["details"]
    assert item["summary"] == "sh, node, python executables are recorded"
    assert "hidden-fourth" not in item["summary"]
    assert not any("install tool" in detail for detail in item["details"])


def test_file_overview_does_not_classify_changed_paths_or_fill_missing_operations():
    changed = describe(
        snapshot(filesystem={"status": "partial", "data": {"changed_paths": ["/a", "/b"]}})
    )
    item = overview(changed, "filesystem")
    assert "Changed paths: 2" in item["details"]
    assert "Creation and modification are not distinguished" in item["details"]
    explicit = describe(snapshot(filesystem={"status": "available", "data": {"created": []}}))
    item = overview(explicit, "filesystem")
    assert item["summary"] == "No recorded Created paths"
    assert item["details"] == [
        "Created paths: 0",
        "Changed records not checked",
        "Deleted records not checked",
    ]


def test_network_overview_separates_dns_responses_from_queries_and_connection_attempts():
    result = describe(
        snapshot(
            network={
                "status": "available",
                "data": {
                    "dns_queries": [
                        {"kind": "query", "domain": "one.invalid"},
                        {"kind": "reply", "domain": "one.invalid"},
                        {"kind": "reply", "domain": "two.invalid"},
                    ],
                    "raw_connect_targets": [{"ip": "192.0.2.1"}, {"ip": "192.0.2.2"}],
                    "sinkholed_requests": [],
                    "connection_failures": [],
                },
            }
        )
    )
    item = overview(result, "network")
    assert "DNS queries: 1" in item["details"]
    assert "DNS replies: 2" in item["details"]
    assert "Connection attempts: 2" in item["details"]
    assert "Requests collected in the analysis environment: 0" in item["details"]
    assert "success" not in item["summary"]
    assert item["details"][-1] == "Example targets: one.invalid, two.invalid, 192.0.2.1"
    untyped = describe(
        snapshot(
            network={"status": "available", "data": {"dns_queries": [{"domain": "one.invalid"}]}}
        )
    )
    assert "DNS queries: 1" not in overview(untyped, "network")["details"]


@pytest.mark.parametrize(
    "key,record,label,example",
    [
        ("destinations", {"dst": "192.0.2.1", "packets": 1}, "Packet traffic", "192.0.2.1"),
        (
            "ip_hardcode_bypass_attempts",
            {"ip": "192.0.2.3", "port": 443},
            "Connection attempt to an IP not in the DNS responses",
            "192.0.2.3",
        ),
        ("sni_records", {"SNI": "one.invalid"}, "TLS server name", "one.invalid"),
        (
            "sni_mismatches",
            {"sni": "two.invalid"},
            "TLS server name and DNS address mismatch",
            "two.invalid",
        ),
        (
            "local_listeners",
            {"ip": "127.0.0.1", "port": 8000},
            "Local listening socket",
            "127.0.0.1",
        ),
        (
            "connection_failures",
            {"ip": "192.0.2.2", "exit_errorno": "111"},
            "Connection error",
            "192.0.2.2",
        ),
    ],
)
def test_auxiliary_network_records_alone_are_visible_in_overview(key, record, label, example):
    result = describe(snapshot(network={"status": "available", "data": {key: [record]}}))
    item = overview(result, "network")
    assert label in item["summary"]
    assert "no " not in item["summary"].lower()
    assert "DNS query records not confirmed" in item["details"]
    assert item["details"][-1] == "Example targets: " + example
    assert example in str(section(result, "network")["rows"])


@pytest.mark.parametrize("status", ["available", "partial"])
def test_explicit_empty_overviews_omit_repeated_zero_counts(status):
    result = describe(
        snapshot(
            network={
                "status": status,
                "data": {"dns_queries": [], "raw_connect_targets": [], "sinkholed_requests": []},
            },
            filesystem={"status": status, "data": {"created": [], "modified": [], "deleted": []}},
        )
    )
    for name in ("network", "filesystem"):
        item = overview(result, name)
        assert "no " in item["summary"].lower()
        assert item["details"] == (["Based on stored records"] if status == "partial" else [])
    with_flow = describe(
        snapshot(
            network={
                "status": status,
                "data": {
                    "dns_queries": [],
                    "raw_connect_targets": [],
                    "sinkholed_requests": [],
                    "destinations": [{"dst": "192.0.2.1", "packets": 1}],
                },
            }
        )
    )
    assert "Packet traffic" in overview(with_flow, "network")["summary"]


def test_network_rows_are_one_per_destination_and_the_sandbox_is_folded():
    result = describe(
        snapshot(
            network={
                "status": "available",
                "data": {
                    "dns_queries": [
                        {"kind": "query", "domain": "later.invalid", "trigger": "require_probe"},
                        {
                            "kind": "query",
                            "domain": "c2.invalid",
                            "owner": "package",
                            "trigger": "lifecycle",
                        },
                        {"kind": "reply", "domain": "c2.invalid", "address": "192.0.2.9"},
                    ],
                    "raw_connect_targets": [
                        {"ip": "10.86.3.1", "port": 8443, "owner": "installer"},
                        {"ip": "10.86.3.1", "port": 53},
                        {
                            "ip": "192.0.2.9",
                            "port": 443,
                            "owner": "package",
                            "trigger": "lifecycle",
                        },
                        {"ip": "127.0.0.1", "port": 8080},
                    ],
                    "sinkholed_requests": [
                        {
                            "host": "c2.invalid",
                            "method": "POST",
                            "path": "/up",
                            "owner": "package",
                            "trigger": "lifecycle",
                        }
                    ],
                },
            }
        )
    )
    net = section(result, "network")
    assert [r["cells"][0] for r in net["rows"]] == ["c2.invalid:443", "later.invalid"]
    first = net["rows"][0]["cells"]
    assert first[1:4] == ["Package", "Install script", "POST /up"]
    assert first[4].splitlines() == [
        "DNS query 1",
        "DNS reply 1",
        "Connection attempt 1",
        "Collected requests 1",
        "Intercepted by sinkhole",
    ]
    assert net["rows"][1]["cells"][2] == "Load test"
    assert [r["cells"][0] for r in net["folded"]["rows"]] == ["10.86.3.1", "127.0.0.1:8080"]
    assert net["count"] == 4
    item = overview(result, "network")
    assert "Analysis environment traffic 3 excluded" in item["details"]
    assert "10.86.3.1" not in item["details"][-1]


def test_harness_and_installer_processes_are_folded_with_owner_and_stage_shown():
    result = describe(
        snapshot(
            process={
                "status": "available",
                "data": {
                    "commands": [
                        {"pid": 2, "pathname": "/usr/bin/touch", "owner": "harness"},
                        {"pid": 9, "pathname": "/usr/local/bin/npm", "owner": "installer"},
                        {
                            "pid": 30,
                            "pathname": "/bin/sh",
                            "argv": ["sh", "-c", "node install.js"],
                            "owner": "package",
                            "trigger": "lifecycle",
                        },
                    ]
                },
            }
        )
    )
    proc = section(result, "process")
    assert [r["cells"][0] for r in proc["rows"]] == ["30"]
    assert proc["rows"][0]["cells"][4:] == ["Package", "Install script"]
    assert [r["cells"][4] for r in proc["folded"]["rows"]] == ["Analysis tool", "install tool"]
    item = overview(result, "process")
    assert item["summary"].startswith("sh ")
    assert "Execution of analysis and install tools 2 included" in item["details"]


def test_install_files_are_folded_and_writes_outside_the_package_lead():
    result = describe(
        snapshot(
            filesystem={
                "status": "available",
                "data": {
                    "changed_paths": ["/app/node_modules/dep/index.js", "/tmp/evil"],
                    "outside_package_dir": ["/tmp/evil"],
                },
            }
        )
    )
    fs = section(result, "filesystem")
    assert [r["cells"][1] for r in fs["rows"]] == ["/tmp/evil"]
    assert fs["rows"][0]["cells"][0].splitlines() == ["Outside the package path", "Changes"]
    assert [r["cells"][1] for r in fs["folded"]["rows"]] == ["/app/node_modules/dep/index.js"]
    assert fs["folded"]["label"] == "Files created by install"
