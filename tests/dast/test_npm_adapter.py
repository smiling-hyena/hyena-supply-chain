from __future__ import annotations

import copy
import json
import subprocess
from pathlib import Path
from uuid import uuid4

import pytest
from hyena_contracts import (
    EntryPointKind,
    ExecutionReport,
    FailureReasonCode,
    ProducerInfo,
    SignalSeverity,
    StageOutcome,
)
from hyena_dast import npm_adapter, pypi_adapter


def successful_summary() -> dict:
    return {
        "exit_code": "0",
        "counts": {},
        "require_probe": {
            "probed": [{"name": "synthetic", "required": True}],
            "bin_probed": [],
        },
    }


def test_opaque_store_object_is_staged_as_local_npm_tarball(tmp_path) -> None:
    source = tmp_path / "sha256.artifact"
    source.write_bytes(b"synthetic archive placeholder")
    artifact_id = uuid4()
    samples = tmp_path / "data/samples"
    target = npm_adapter.stage_sample(source, samples, artifact_id)
    assert target == f"/samples/{artifact_id}.tgz"
    assert (samples / f"{artifact_id}.tgz").read_bytes() == source.read_bytes()


@pytest.mark.parametrize(
    "mutation,reason",
    [
        ({"exit_code": "unknown"}, "install"),
        ({"require_probe": None}, "missing"),
        ({"require_probe": {"error": "missing manifest"}}, "failed"),
        ({"require_probe": {"probed": [], "bin_probed": []}}, "target_count"),
        ({"require_probe": {"probed": [{"required": False}]}}, "target_failed"),
        ({"require_probe": {"probed": [{"required": True}]}}, "bin_probe_missing"),
        (
            {"require_probe": {"probed": [{"required": True}], "bin_probed": [{"exitCode": None}]}},
            "bin_probe_failed",
        ),
        (
            {
                "require_probe": {
                    "probed": [{"required": True}],
                    "bin_probed": [{"exitCode": 0, "timedOut": True}],
                }
            },
            "bin_probe_failed",
        ),
    ],
)
def test_npm_internal_failure_is_not_success(mutation, reason) -> None:
    summary = successful_summary() | mutation
    assert reason in (npm_adapter.runtime_result_error(summary, 0) or "")


def test_npm_probe_without_an_entry_point_is_its_own_reason_and_stays_partial() -> None:
    # Most probe "timeouts" were packages Node could not
    # resolve an entry point for. The run itself was fine, so the reason must say so
    # and the observations must survive as PARTIAL rather than read as a probe fault.
    summary = successful_summary() | {
        "require_probe": {
            "probed": [{"name": "synthetic", "required": False, "error": "Cannot find module"}],
            "bin_probed": [],
            "error": "require_probe_no_entry_point",
        }
    }
    error = npm_adapter.runtime_result_error(summary, 0)
    assert error == "npm_require_probe_no_entry_point"
    assert npm_adapter.runtime_result_outcome(error, observed_signals=4) is StageOutcome.PARTIAL


def test_npm_probe_timeout_is_still_reported_as_a_probe_failure() -> None:
    summary = successful_summary() | {
        "require_probe": {"probed": [], "bin_probed": [], "error": "require_probe_timed_out"}
    }
    assert npm_adapter.runtime_result_error(summary, 0) == "npm_require_probe_failed_or_missing"


def test_npm_complete_probe_succeeds_but_driver_failure_does_not() -> None:
    summary = successful_summary()
    assert npm_adapter.runtime_result_error(summary, 0) is None
    assert "driver_failed" in (npm_adapter.runtime_result_error(summary, 124) or "")


@pytest.mark.parametrize(
    ("error", "summary", "expected"),
    [
        ("npm_driver_failed:exit=124", {}, FailureReasonCode.RUNNER_FAILED),
        ("npm_lifecycle_did_not_return", {}, FailureReasonCode.INSTALL_TIMEOUT),
        ("npm_install_failed_or_unverified", {}, FailureReasonCode.INSTALL_FAILED),
        (
            "npm_install_failed_or_unverified",
            {"install_failure": {"kind": "lifecycle_script_failed"}},
            FailureReasonCode.PACKAGE_CODE_FAILED,
        ),
        (
            "npm_install_failed_or_unverified",
            {"install_failure": {"kind": "dependency_unavailable"}},
            FailureReasonCode.DEPENDENCY_UNAVAILABLE,
        ),
        ("npm_require_probe_failed_or_missing", {}, FailureReasonCode.PROBE_RESULT_MISSING),
        (
            "npm_require_probe_failed_or_missing",
            {"require_probe": {"error": "require_probe_timed_out"}},
            FailureReasonCode.RUNTIME_TIMEOUT,
        ),
        (
            "npm_require_probe_failed_or_missing",
            {"require_probe": {"error": "require_probe_failed:exit=1"}},
            FailureReasonCode.PACKAGE_CODE_FAILED,
        ),
        ("npm_require_probe_no_entry_point", {}, FailureReasonCode.NO_ENTRY_POINT),
        ("npm_require_probe_target_failed", {}, FailureReasonCode.PACKAGE_CODE_FAILED),
        ("npm_bin_probe_missing", {}, FailureReasonCode.PROBE_RESULT_MISSING),
    ],
)
def test_every_runtime_error_has_a_reason_code(error, summary, expected) -> None:
    assert npm_adapter._error_reason_code(error, summary) is expected


def test_npm_bundle_preserves_observations_when_probe_fails(tmp_path, monkeypatch) -> None:
    source = tmp_path / "synthetic.tgz"
    source.write_bytes(b"synthetic placeholder; runtime is mocked")
    summary = copy.deepcopy(successful_summary())
    summary["require_probe"]["error"] = "missing manifest"
    monkeypatch.setattr(
        npm_adapter,
        "run_npm_analysis",
        lambda *a, **kw: subprocess.CompletedProcess([], 0, "[+] done: fixture", ""),
    )
    monkeypatch.setattr(npm_adapter, "load_summary", lambda *a: summary)
    monkeypatch.setattr(
        npm_adapter,
        "load_events",
        lambda *a: [
            {"source": "network", "kind": "sinkholed_request", "detail": {"synthetic": True}}
        ],
    )
    bundle = npm_adapter.build_npm_signal_bundle(
        artifact_path=source,
        artifact_id=uuid4(),
        npm_root=tmp_path,
        work_root=tmp_path / "data",
    )
    # The run observed a real event, so the observations are usable; the probe
    # that did not finish stays visible through outcome PARTIAL plus the error.
    assert bundle.outcome is StageOutcome.PARTIAL, bundle.error
    assert bundle.error == "npm_require_probe_failed_or_missing"
    assert bundle.reason_code is FailureReasonCode.PROBE_RESULT_MISSING
    assert len(bundle.signals) == 2
    assert bundle.signals[-1].payload["require_probe"]["error"] == "missing manifest"


def test_npm_bundle_counts_folded_dependency_requires_as_observed(tmp_path, monkeypatch) -> None:
    source = tmp_path / "synthetic.tgz"
    source.write_bytes(b"synthetic placeholder; runtime is mocked")
    summary = copy.deepcopy(successful_summary())
    summary["require_probe"]["error"] = "missing manifest"
    summary["dependency_requires"] = 40
    summary["stages"] = []
    monkeypatch.setattr(
        npm_adapter,
        "run_npm_analysis",
        lambda *a, **kw: subprocess.CompletedProcess([], 0, "[+] done: fixture", ""),
    )
    monkeypatch.setattr(npm_adapter, "load_summary", lambda *a: summary)
    monkeypatch.setattr(npm_adapter, "load_events", lambda *a: [])
    bundle = npm_adapter.build_npm_signal_bundle(
        artifact_path=source,
        artifact_id=uuid4(),
        npm_root=tmp_path,
        work_root=tmp_path / "data",
    )
    # Only ordinary dependency requires happened: folded away, but still observations.
    assert bundle.outcome is StageOutcome.PARTIAL, bundle.error


def test_npm_bundle_without_observations_is_failed(tmp_path, monkeypatch) -> None:
    source = tmp_path / "synthetic.tgz"
    source.write_bytes(b"synthetic placeholder; runtime is mocked")
    summary = copy.deepcopy(successful_summary())
    summary["require_probe"]["error"] = "missing manifest"
    monkeypatch.setattr(
        npm_adapter,
        "run_npm_analysis",
        lambda *a, **kw: subprocess.CompletedProcess([], 0, "[+] done: fixture", ""),
    )
    monkeypatch.setattr(npm_adapter, "load_summary", lambda *a: summary)
    monkeypatch.setattr(npm_adapter, "load_events", lambda *a: [])
    bundle = npm_adapter.build_npm_signal_bundle(
        artifact_path=source,
        artifact_id=uuid4(),
        npm_root=tmp_path,
        work_root=tmp_path / "data",
    )
    assert bundle.outcome is StageOutcome.FAILED
    assert bundle.error == "npm_require_probe_failed_or_missing"


def test_npm_driver_failure_is_never_partial() -> None:
    assert (
        npm_adapter.runtime_result_outcome("npm_driver_failed:exit=124", observed_signals=12)
        is StageOutcome.FAILED
    )
    assert npm_adapter.runtime_result_outcome(None, observed_signals=0) is StageOutcome.SUCCEEDED


def test_npm_lifecycle_timeout_keeps_observations_as_partial() -> None:
    # A lifecycle that never returned (soft cap) is recorded as exit_code
    # "lifecycle_timeout" by run.sh. It must be a distinct, PARTIAL-eligible
    # reason -- not conflated with a crashed install, and never discarded as
    # FAILED while observations exist.
    summary = successful_summary() | {"exit_code": "lifecycle_timeout"}
    error = npm_adapter.runtime_result_error(summary, 0)
    assert error == "npm_lifecycle_did_not_return"
    assert npm_adapter.runtime_result_outcome(error, observed_signals=12) is StageOutcome.PARTIAL
    # With nothing observed, even this reason stays FAILED.
    assert npm_adapter.runtime_result_outcome(error, observed_signals=0) is StageOutcome.FAILED


# ---------------------------------------------------------------------------
# Execution coverage, from the upstream DAST work. Brought over as whole
# tests rather than merged into the ones above: these assert on the new
# execution report and the fail-closed gates, the ones above assert on this
# repository's own evidence-preserving outcome rules, and both have to hold.
#
# Each bundle call is given a work_root under tmp_path. This repository refuses
# to run DAST without an explicit one, so that artifacts and traces stay inside
# data/ -- upstream has no such requirement and its tests pass none.
# ---------------------------------------------------------------------------

# Three upstream tests for run_npm_analysis's own process-group teardown are not
# carried over: they assert on a signature and module constants this repository's
# adapter does not have. The same behaviour is covered here by
# tests/dast/test_sandbox_hardening.py, against this adapter's actual API.

PRODUCER = ProducerInfo(name="hyena-dast-npm", version="test")


def test_extract_run_id_parses_done_line(tmp_path):
    stdout = "[*] running...\n[+] done: logs/20260823-101500-1234\ntotal 8\n"
    assert npm_adapter.extract_run_id(stdout) == "20260823-101500-1234"


def test_extract_run_id_returns_none_without_done_line(tmp_path):
    assert npm_adapter.extract_run_id("[*] build failed\n") is None


def _write_npm_events(tmp_path, events):
    root = tmp_path / "npm"
    signals = root / "logs" / "run-1" / "signals"
    signals.mkdir(parents=True)
    (signals / "events.jsonl").write_text(
        "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8"
    )
    return root


def test_event_loader_aggregates_only_ordinary_dependency_requires(tmp_path):
    def event(at, owner, kind, specifier):
        return {
            "time": f"2026-10-04T00:00:{at:02d}Z",
            "owner": owner,
            "source": "code",
            "kind": kind,
            "detail": {"specifier": specifier},
        }

    root = _write_npm_events(
        tmp_path,
        [
            event(0, "dependency", "require", "./ordinary.js"),
            event(1, "dependency", "require", "node:fs"),
            event(2, "package", "require", "./index.js"),
            event(3, "harness", "require", "./probe.js"),
            event(4, "dependency", "require_error", "./missing.js"),
            event(5, "dependency", "require", "node:path"),
        ],
    )
    loaded = npm_adapter.load_events(root / "logs", "run-1")
    assert loaded.aggregated_dependency_requires == 2
    assert [(e["owner"], e["kind"]) for e in loaded.events] == [
        ("dependency", "require"),
        ("package", "require"),
        ("harness", "require"),
        ("dependency", "require_error"),
    ]
    assert loaded.events[0]["detail"]["specifier"] == "node:fs"
    assert loaded.first_event_at == "2026-10-04T00:00:00Z"
    assert loaded.last_event_at == "2026-10-04T00:00:05Z"
    assert loaded.dropped_by_kind == {}


def test_event_cap_keeps_late_package_and_high_priority_evidence(tmp_path):
    ordinary = [
        {"owner": "dependency", "source": "env", "kind": "get", "detail": {"key": "PATH"}}
        for _ in range(1005)
    ]
    package = {"owner": "package", "source": "env", "kind": "get", "detail": {"key": "TOKEN"}}
    requests = [
        {"owner": "package", "source": "network", "kind": "sinkholed_request", "detail": {}}
        for _ in range(1005)
    ]
    canary = {
        "owner": "package",
        "source": "network",
        "kind": "sinkholed_request",
        "detail": {"canary_hits": [{"own_service": False}]},
    }
    root = _write_npm_events(tmp_path, [*ordinary, package, *requests, canary])
    loaded = npm_adapter.load_events(root / "logs", "run-1")
    assert package in loaded.events
    assert canary in loaded.events
    assert loaded.dropped_by_kind == {"env.get": 5, "network.sinkholed_request": 6}
    assert len(loaded.events) == 2001


def test_event_cap_keeps_late_request_with_sandbox_values(tmp_path):
    ordinary = [
        {"owner": "package", "source": "network", "kind": "sinkholed_request", "detail": {}}
        for _ in range(1005)
    ]
    carried = {
        "owner": "package",
        "source": "network",
        "kind": "sinkholed_request",
        "detail": {"carries": ["hostname"]},
    }
    root = _write_npm_events(tmp_path, [*ordinary, carried])
    loaded = npm_adapter.load_events(root / "logs", "run-1")
    assert carried in loaded.events
    assert loaded.dropped_by_kind["network.sinkholed_request"] == 6


def test_event_loader_rejects_malformed_jsonl(tmp_path):
    root = _write_npm_events(tmp_path, [])
    path = root / "logs" / "run-1" / "signals" / "events.jsonl"
    path.write_text('{"source":"code"}\n{broken\n', encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        npm_adapter.load_events(root / "logs", "run-1")


def _event_envelope(artifact_id, source, kind, detail, owner=None):
    return npm_adapter.map_event_to_envelope(
        {"time": "t", "source": source, "kind": kind, "detail": detail, "owner": owner},
        artifact_id=artifact_id,
        run_id=uuid4(),
        producer=PRODUCER,
    )


def _summary_envelope(artifact_id, summary):
    return npm_adapter.map_summary_to_envelope(
        summary, artifact_id=artifact_id, run_id=uuid4(), producer=PRODUCER
    )


def test_sinkholed_request_is_an_observation_not_a_finding(artifact_id):
    """The sandbox sinkholes every outbound request, so the request itself is
    a fact. A body that looks like it carried a secret is what
    turns it into a review item -- and still not a confirmed attack."""
    plain = _event_envelope(artifact_id, "network", "sinkholed_request", {"domain": "evil.example"})
    assert plain.severity is SignalSeverity.INFO
    assert plain.signal_type == "dast.npm.network.sinkholed_request"
    assert plain.evidence[0].location == "evil.example"
    assert plain.payload["severity_policy"]["review_required"] is False

    with_secret = _event_envelope(
        artifact_id,
        "network",
        "sinkholed_request",
        {"domain": "evil.example", "exfil_pattern_hits": ["aws_credentials"]},
    )
    assert with_secret.severity is SignalSeverity.MEDIUM
    assert with_secret.payload["severity_policy"]["review_required"] is True
    assert with_secret.confidence < 1.0


def test_event_policy_grades_routine_build_behavior_as_observation(artifact_id):
    for source, kind in (("dns", "query"), ("process", "execve"), ("code", "require")):
        envelope = _event_envelope(artifact_id, source, kind, {})
        assert envelope.severity is SignalSeverity.INFO, (source, kind)

    unknown = _event_envelope(artifact_id, "mystery", "thing", {})
    assert unknown.severity is SignalSeverity.INFO
    assert unknown.payload["severity_policy"]["mapped"] is False


def test_long_sleep_needs_review_and_our_own_keepalive_does_not(artifact_id):
    """A minute-plus sleep is an evasion shape, so it is a MEDIUM review item
    rather than a standalone HIGH (a sleep is not an attack action).
    The harness's own 300s keepalive is neither -- events.jsonl keeps both, and
    the flag on the detail is what separates them."""
    package = _event_envelope(
        artifact_id,
        "gvisor_strace",
        "long_sleep_request",
        {"requested_seconds": 90, "harness": False, "installer_bin_link": False},
    )
    assert package.severity is SignalSeverity.MEDIUM
    assert package.payload["severity_policy"]["review_required"] is True
    assert package.signal_type == "dast.npm.gvisor_strace.long_sleep_request"

    keepalive = _event_envelope(
        artifact_id,
        "gvisor_strace",
        "long_sleep_request",
        {"requested_seconds": 300, "harness": True, "installer_bin_link": False},
    )
    assert keepalive.severity is SignalSeverity.INFO

    bin_link = _event_envelope(
        artifact_id,
        "gvisor_strace",
        "chmod_attempt",
        {
            "path": "/app/node_modules/pkg/cli.js",
            "harness": False,
            "installer_bin_link": True,
        },
    )
    assert bin_link.severity is SignalSeverity.INFO


def test_summary_rollup_never_sums_and_never_escalates_on_repetition(artifact_id):
    once = _summary_envelope(artifact_id, {"counts": {"outside_package_dir": 1}})
    many = _summary_envelope(artifact_id, {"counts": {"outside_package_dir": 7}})
    assert once.severity is many.severity is SignalSeverity.MEDIUM
    assert many.payload["severity_policy"]["behaviors"][0]["count"] == 7

    # Three separate MEDIUM behaviors stay MEDIUM: there is no score to add up.
    stacked = _summary_envelope(
        artifact_id,
        {"counts": {"outside_package_dir": 2, "eval_calls": 3, "sleep_then_activity": 1}},
    )
    assert stacked.severity is SignalSeverity.MEDIUM


def test_summary_rollup_does_not_promote_weak_leads(artifact_id):
    """CI/VM fingerprint checks and shell spawns are circumstantial. Any number
    of them, in any combination, must stay LOW."""
    envelope = _summary_envelope(
        artifact_id,
        {
            "counts": {
                "ci_env_var_checks": 4,
                "vm_fingerprint_file_access": 3,
                "shell_spawns": 12,
                "sleep_requests": 5,
                "env_full_enumerations": 2,
            }
        },
    )
    assert envelope.severity is SignalSeverity.LOW
    assert envelope.payload["severity_policy"]["promoted_by"] == []


def test_dropped_then_executed_alone_is_a_review_item_not_high(artifact_id):
    """A postinstall building a native module writes files and runs them, so
    this shape alone no longer forces HIGH."""
    envelope = _summary_envelope(artifact_id, {"counts": {"dropped_then_executed": 1}})
    assert envelope.severity is SignalSeverity.MEDIUM
    policy = envelope.payload["severity_policy"]
    assert policy["review_status"] == "review_required"
    assert "dropped_then_executed" in policy["review_reasons"]
    assert envelope.payload["review_required"] is True


def test_download_needs_review_only_when_what_it_fetched_ran(artifact_id):
    fetched = _summary_envelope(artifact_id, {"counts": {"downloader_invocations": 2}})
    assert fetched.severity is SignalSeverity.MEDIUM
    assert fetched.payload["review_required"] is False

    ran = _summary_envelope(
        artifact_id, {"counts": {"downloader_invocations": 1, "download_then_execute": 1}}
    )
    assert ran.payload["review_required"] is True

    built = _summary_envelope(artifact_id, {"counts": {"build_outputs_executed": 3}})
    assert built.severity is SignalSeverity.INFO
    assert built.payload["review_required"] is False


def test_dependency_shells_are_reported_but_not_held_against_the_package(artifact_id):
    envelope = _summary_envelope(artifact_id, {"counts": {"dependency_shell_spawns": 2}})
    assert envelope.severity is SignalSeverity.INFO
    assert envelope.payload["review_required"] is False
    rows = envelope.payload["severity_policy"]["behaviors"]
    assert [(row["behavior"], row["count"]) for row in rows] == [("dependency_shell_spawns", 2)]


def test_local_and_metadata_destinations_are_not_findings(artifact_id):
    envelope = _summary_envelope(
        artifact_id, {"counts": {"local_network_iocs": 3, "metadata_endpoint_iocs": 1}}
    )
    assert envelope.severity is SignalSeverity.LOW
    assert envelope.payload["review_required"] is False


def test_summary_rollup_reports_high_on_a_concrete_attack_behavior(artifact_id):
    envelope = _summary_envelope(artifact_id, {"counts": {"autostart_writes": 1}})
    assert envelope.severity is SignalSeverity.HIGH
    assert envelope.payload["severity_policy"]["promoted_by"] == ["autostart_writes"]
    assert envelope.payload["severity_policy"]["scored"] is False


def test_a_fork_only_process_is_a_mapped_observation(artifact_id):
    """The extractor names the parent of a process that connected or read
    the environment without ever exec'ing, so its lineage does not stop there."""
    envelope = _event_envelope(
        artifact_id,
        "process",
        "fork",
        {"pid": 66, "ppid": 65, "process_name": "bash", "lineage_source": "clone"},
    )
    assert envelope.signal_type == "dast.npm.process.fork"
    assert envelope.severity is SignalSeverity.INFO
    assert envelope.payload["severity_policy"]["mapped"] is True
    assert envelope.payload["detail"]["ppid"] == 65


def test_a_dependencys_request_keeps_its_policy_and_says_whose_it_is(artifact_id):
    """A request the extractor traced to a dependency's code is still graded as a
    request; the owner is carried for the adjudicator, which decides what a
    dependency's evidence is worth. Only runtime, installer and harness
    are taken out here."""
    detail = {
        "domain": "o1.ingest.sentry.io",
        "pid": 40,
        "attribution": "socket",
        "origin_file": "/app/node_modules/@sentry/node/build/transport.js",
    }
    envelope = npm_adapter.map_event_to_envelope(
        {
            "time": "t",
            "owner": "dependency",
            "source": "network",
            "kind": "sinkholed_request",
            "detail": detail,
        },
        artifact_id=artifact_id,
        run_id=uuid4(),
        producer=PRODUCER,
    )
    assert envelope.payload["owner"] == "dependency"
    assert envelope.payload["detail"]["origin_file"].endswith("@sentry/node/build/transport.js")
    assert (
        envelope.payload["severity_policy"]["rationale"]
        == "Outbound request caught by the sinkhole observed"
    )


def test_non_package_owner_events_are_observations(artifact_id):
    """events.jsonl names who acted (npm/analysis/extractor/attribution.go).
    Node itself, npm and this probe are not the package, so an eval or a long
    sleep they own is not a package behavior, whatever its kind."""
    for owner in ("runtime", "installer", "harness"):
        envelope = npm_adapter.map_event_to_envelope(
            {
                "time": "t",
                "owner": owner,
                "trigger": "lifecycle",
                "source": "code",
                "kind": "eval",
                "detail": {},
            },
            artifact_id=artifact_id,
            run_id=uuid4(),
            producer=PRODUCER,
        )
        assert envelope.severity is SignalSeverity.INFO, owner
        assert envelope.payload["owner"] == owner

    package = npm_adapter.map_event_to_envelope(
        {
            "time": "t",
            "owner": "package",
            "trigger": "lifecycle",
            "source": "code",
            "kind": "eval",
            "detail": {},
        },
        artifact_id=artifact_id,
        run_id=uuid4(),
        producer=PRODUCER,
    )
    assert package.severity is SignalSeverity.MEDIUM


def test_probe_only_attack_is_capped_at_review(artifact_id):
    """A behavior seen only inside a function the probe called with its own
    arguments is still the package's code, so it stays a review item -- but the
    package did not start it, so it is not HIGH on its own."""
    counts = {"counts": {"base64_decode_then_exec": 1}}
    started = _summary_envelope(artifact_id, counts)
    assert started.severity is SignalSeverity.HIGH

    probed = _summary_envelope(
        artifact_id, {**counts, "probe_only_behaviors": ["base64_decode_then_exec"]}
    )
    assert probed.severity is SignalSeverity.MEDIUM
    assert probed.payload["review_required"] is True
    assert "base64_decode_then_exec" in probed.payload["severity_policy"]["review_reasons"]


def test_npm_publish_during_install_is_an_attack(artifact_id):
    envelope = _summary_envelope(artifact_id, {"counts": {"npm_publish_invocations": 1}})
    assert envelope.severity is SignalSeverity.HIGH
    assert envelope.payload["review_required"] is True


def test_decode_near_exec_is_weak_and_shipped_literal_is_observed(artifact_id):
    """A decode and an eval that are only close in time are a weak lead; the
    attack behavior needs the executed source to contain the decoded output."""
    near = _summary_envelope(artifact_id, {"counts": {"base64_decode_near_exec": 3}})
    assert near.severity is SignalSeverity.LOW

    shipped = _event_envelope(artifact_id, "code", "function_ctor", {"shipped_literal": True})
    assert shipped.severity is SignalSeverity.INFO
    built = _event_envelope(
        artifact_id, "code", "function_ctor", {"shipped_literal": False}, owner="package"
    )
    assert built.severity is SignalSeverity.MEDIUM


def test_canary_value_decides_between_authentication_and_theft(artifact_id):
    """A planted canary value going to its own service is a client
    authenticating; the same value anywhere else is the attack behavior."""
    own = _event_envelope(
        artifact_id,
        "network",
        "sinkholed_request",
        {
            "canary_hits": [
                {"name": "OPENAI_API_KEY", "location": "header:authorization", "own_service": True}
            ],
            "exfil_pattern_hits": ["generic_secret_key"],
        },
    )
    assert own.severity is SignalSeverity.INFO

    stolen = _event_envelope(
        artifact_id,
        "network",
        "sinkholed_request",
        {"canary_hits": [{"name": "OPENAI_API_KEY", "location": "body", "own_service": False}]},
    )
    assert stolen.severity is SignalSeverity.HIGH
    assert stolen.payload["severity_policy"]["review_required"] is True

    field_name = _event_envelope(
        artifact_id, "network", "sinkholed_request", {"exfil_pattern_hits": ["generic_secret_key"]}
    )
    assert field_name.severity is SignalSeverity.LOW

    summary = _summary_envelope(
        artifact_id,
        {"counts": {"canary_to_own_service": 4, "exfil_pattern_requests": 4}},
    )
    assert summary.severity is SignalSeverity.LOW
    assert summary.payload["review_required"] is False

    theft = _summary_envelope(artifact_id, {"counts": {"canary_to_third_party": 1}})
    assert theft.severity is SignalSeverity.HIGH


def test_only_verified_chains_promote(artifact_id):
    unverified = _summary_envelope(
        artifact_id,
        {"counts": {"correlation_chains": 3, "verified_correlation_chains": 0}},
    )
    assert unverified.severity is SignalSeverity.INFO
    assert (
        "unverified_behavior_chain" in unverified.payload["severity_policy"]["unverified_evidence"]
    )

    verified = _summary_envelope(
        artifact_id,
        {"counts": {"correlation_chains": 1, "verified_correlation_chains": 1}},
    )
    assert verified.severity is SignalSeverity.MEDIUM

    # A verified chain together with sensitive-data evidence is the one
    # explicit promotion rule npm has.
    with_secret = _summary_envelope(
        artifact_id,
        {
            "counts": {
                "correlation_chains": 1,
                "verified_correlation_chains": 1,
                "exfil_value_pattern_requests": 1,
            }
        },
    )
    assert with_secret.severity is SignalSeverity.HIGH
    assert "verified_behavior_chain" in with_secret.payload["severity_policy"]["promoted_by"]

    # A secret field *name* in the body is what every SDK call sends. It is
    # not sensitive-data evidence, so the chain stays a review item.
    field_name_only = _summary_envelope(
        artifact_id,
        {
            "counts": {
                "correlation_chains": 1,
                "verified_correlation_chains": 1,
                "exfil_pattern_requests": 1,
            }
        },
    )
    assert field_name_only.severity is SignalSeverity.MEDIUM


def test_quiet_run_is_info_but_a_blind_run_needs_review(artifact_id):
    quiet = _summary_envelope(
        artifact_id, {"run_id": "r1", "package": "left-pad", "counts": {}, "highlights": []}
    )
    assert quiet.severity is SignalSeverity.INFO
    assert quiet.payload["review_required"] is False

    blind = _summary_envelope(
        artifact_id,
        {
            "counts": {},
            "observability_ok": False,
            "observability_failures": ["gvisor_trace_incomplete"],
            "install_succeeded": False,
        },
    )
    assert blind.severity is SignalSeverity.INFO
    assert blind.payload["review_required"] is True
    gaps = blind.payload["severity_policy"]["observation_gaps"]
    assert any("gvisor_trace_incomplete" in gap for gap in gaps)
    assert "install_incomplete" in gaps


def _stage(name: str, status: str, exit_code: int = 0) -> dict:
    return {
        "stage": name,
        "status": status,
        "exit_code": exit_code,
        "started_at": None,
        "ended_at": None,
    }


def test_build_npm_signal_bundle_assembles_events_and_summary(monkeypatch, artifact_id, tmp_path):
    npm_root = tmp_path / "npm"
    npm_root.mkdir()

    monkeypatch.setattr(npm_adapter, "stage_sample", lambda *a, **k: "/samples/x.tgz")
    monkeypatch.setattr(
        npm_adapter,
        "run_npm_analysis",
        lambda *a, **k: subprocess.CompletedProcess(
            args=[], returncode=0, stdout="[+] done: logs/run-1\n", stderr=""
        ),
    )
    monkeypatch.setattr(
        npm_adapter,
        "load_events",
        lambda *a, **k: [
            {"time": "t", "source": "process", "kind": "execve", "detail": {"argv": ["node"]}}
        ],
    )
    monkeypatch.setattr(
        npm_adapter,
        "load_summary",
        lambda *a, **k: {
            "run_id": "run-1",
            "package": "left-pad",
            "counts": {},
            "highlights": [],
            "entry_point": "left-pad/index.js",
            "entry_point_kind": "main",
            "fallback_used": False,
            "fallback_loaded": [],
            "install_succeeded": True,
            "require_or_import_succeeded": True,
            "observability_ok": True,
            "stages": [
                _stage("install", "succeeded"),
                _stage("require_probe", "succeeded"),
            ],
        },
    )

    bundle = npm_adapter.build_npm_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "left-pad.tgz",
        artifact_id=artifact_id,
        npm_root=npm_root,
    )
    assert bundle.outcome is StageOutcome.SUCCEEDED, bundle.error
    assert bundle.artifact_id == artifact_id
    assert len(bundle.signals) == 2  # one event envelope + one summary rollup
    assert {s.artifact_id for s in bundle.signals} == {artifact_id}
    assert {s.run_id for s in bundle.signals} == {bundle.run_id}
    assert bundle.execution is not None
    assert bundle.execution.entry_point_kind is EntryPointKind.MAIN
    assert bundle.execution.install_succeeded is True
    assert len(bundle.execution.stages) == 2
    assert len(bundle.execution.dependency_requests) == 1
    assert bundle.execution.dependency_requests[0].name == "left-pad"
    assert bundle.execution.dependency_requests[0].registry == "npm"
    assert bundle.execution.dependency_requests[0].resolved is True


def test_compacted_bundle_preserves_summary_and_full_time_bounds(
    monkeypatch, artifact_id, tmp_path
):
    root = _write_npm_events(
        tmp_path,
        [
            {
                "time": "2026-10-04T00:00:05Z",
                "owner": "package",
                "trigger": "lifecycle",
                "source": "process",
                "kind": "execve",
                "detail": {"argv": ["node"]},
            },
        ],
    )
    summary = {
        "run_id": "run-1",
        "package": "target@1.0.0",
        "counts": {"sensitive_requires": 2},
        "dependency_requires": 130000,
        "event_first_at": "2026-10-04T00:00:00Z",
        "event_last_at": "2026-10-04T00:00:10Z",
        "install_succeeded": True,
        "require_or_import_succeeded": True,
        "observability_ok": True,
        "resource_limits_ok": True,
        "stages": [_stage("install", "succeeded"), _stage("require_probe", "succeeded")],
        "network_iocs": [],
    }
    signals = root / "logs" / "run-1" / "signals"
    (signals / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    monkeypatch.setattr(npm_adapter, "stage_sample", lambda *a, **k: "/samples/x.tgz")
    monkeypatch.setattr(
        npm_adapter,
        "run_npm_analysis",
        lambda *a, **k: subprocess.CompletedProcess([], 0, "[+] done: logs/run-1\n", ""),
    )

    bundle = npm_adapter.build_npm_signal_bundle(
        artifact_path=tmp_path / "target.tgz",
        artifact_id=artifact_id,
        npm_root=tmp_path,
        work_root=root,
    )
    compacted_summary = next(s for s in bundle.signals if s.signal_type == "dast-summary")
    assert compacted_summary.payload["counts"] == summary["counts"]
    assert compacted_summary.payload["event_reduction"] == {
        "aggregated_dependency_requires": 130000,
        "dropped_by_kind": {},
        "truncated": False,
    }
    assert bundle.execution is not None
    assert bundle.execution.first_event_at is not None
    assert bundle.execution.last_event_at is not None
    assert bundle.execution.first_event_at.isoformat() == "2026-10-04T00:00:00+00:00"
    assert bundle.execution.last_event_at.isoformat() == "2026-10-04T00:00:10+00:00"
    assert bundle.outcome is StageOutcome.SUCCEEDED
    assert len(bundle.signals) == 2
    reloaded = type(bundle).model_validate_json(bundle.model_dump_json())
    assert reloaded.model_dump() == bundle.model_dump()


def test_sensitive_require_counter_changes_grade_so_retention_must_not_change_it():
    before = npm_adapter._summary_rollup({"counts": {"sensitive_requires": 0}})
    after = npm_adapter._summary_rollup({"counts": {"sensitive_requires": 1}})
    assert before.severity is SignalSeverity.INFO
    assert after.severity is SignalSeverity.LOW
    assert after.review_status is before.review_status


def test_npm_dependency_request_parses_registry_spec_and_scoped_packages(tmp_path):
    # Each of these returns None for a summary with no package spec, so the test
    # has to say that it expects one.
    spec = npm_adapter._npm_dependency_request({"package": "left-pad@1.3.0"})
    assert spec is not None
    assert spec.name == "left-pad"
    assert spec.version == "1.3.0"
    unversioned = npm_adapter._npm_dependency_request({"package": "left-pad"})
    assert unversioned is not None
    assert unversioned.version is None
    scoped = npm_adapter._npm_dependency_request({"package": "@scope/name@2.0.0"})
    assert scoped is not None
    assert scoped.name == "@scope/name"
    assert scoped.version == "2.0.0"
    local = npm_adapter._npm_dependency_request({"package": "/samples/x.tgz"})
    assert local is not None
    assert local.registry == "local-sample"


def test_build_npm_signal_bundle_reports_partial_on_install_timeout_with_fallback_evidence(
    monkeypatch, artifact_id, tmp_path
):
    """The core fix: an install that hits INSTALL_TIMEOUT_S used to abort run.sh via `set -e`
    before fs-diff/require-probe/signal extraction ever ran, so the adapter had nothing but a
    generic FAILED. run.sh now keeps going (collectors/stage-log.sh) -- summary.json still gets
    produced, with install marked timeout but require_probe (via a fallback file) still
    succeeded. That must surface as PARTIAL with real evidence, not FAILED."""
    npm_root = tmp_path / "npm"
    npm_root.mkdir()
    monkeypatch.setattr(npm_adapter, "stage_sample", lambda *a, **k: "/samples/x.tgz")
    monkeypatch.setattr(
        npm_adapter,
        "run_npm_analysis",
        lambda *a, **k: subprocess.CompletedProcess(
            args=[], returncode=0, stdout="[+] done: logs/run-1\n", stderr=""
        ),
    )
    monkeypatch.setattr(npm_adapter, "load_events", lambda *a, **k: [])
    monkeypatch.setattr(
        npm_adapter,
        "load_summary",
        lambda *a, **k: {
            "run_id": "run-1",
            "package": "evil-pkg",
            "counts": {},
            "highlights": [],
            "entry_point": "evil-pkg/lib/payload.js",
            "entry_point_kind": "fallback",
            "fallback_used": True,
            "fallback_loaded": ["lib/payload.js"],
            "install_succeeded": False,
            "require_or_import_succeeded": True,
            "observability_ok": True,
            "stages": [
                _stage("install", "timeout", 124),
                _stage("require_probe", "succeeded"),
                _stage("fs_diff", "succeeded"),
            ],
        },
    )

    bundle = npm_adapter.build_npm_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "evil-pkg.tgz",
        artifact_id=artifact_id,
        npm_root=npm_root,
    )
    assert bundle.outcome is StageOutcome.PARTIAL, bundle.error
    assert bundle.error
    assert bundle.execution is not None
    assert bundle.execution.fallback_used is True
    assert bundle.execution.fallback_loaded == ["lib/payload.js"]
    assert bundle.execution.evidence_preserved_on_timeout is True
    install_stage = next(s for s in bundle.execution.stages if s.name == "install")
    assert install_stage.reason_code is FailureReasonCode.INSTALL_TIMEOUT


def test_build_npm_signal_bundle_degrades_gracefully_on_observability_failure(
    monkeypatch, artifact_id, tmp_path
):
    """A required collector (netsim/dns/gvisor-trace/tcpdump) failing to start is a real
    reduction in what got watched -- ExecutionReport must say so -- but no longer fails the
    whole run closed: run.sh keeps running the package regardless (see its OBS_FLAG handling),
    same as PyPI's _pypi_observability_ok never gating a run."""
    npm_root = tmp_path / "npm"
    npm_root.mkdir()
    monkeypatch.setattr(npm_adapter, "stage_sample", lambda *a, **k: "/samples/x.tgz")
    monkeypatch.setattr(
        npm_adapter,
        "run_npm_analysis",
        lambda *a, **k: subprocess.CompletedProcess(
            args=[], returncode=0, stdout="[+] done: logs/run-1\n", stderr=""
        ),
    )
    monkeypatch.setattr(npm_adapter, "load_events", lambda *a, **k: [])
    monkeypatch.setattr(
        npm_adapter,
        "load_summary",
        lambda *a, **k: {
            "run_id": "run-1",
            "package": "some-pkg",
            "counts": {},
            "highlights": [],
            "install_succeeded": True,
            "require_or_import_succeeded": True,
            "observability_ok": False,
            "observability_failures": ["gvisor_trace_start"],
            "stages": [_stage("gvisor_trace_start", "failed", 1)],
        },
    )

    bundle = npm_adapter.build_npm_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "some-pkg.tgz",
        artifact_id=artifact_id,
        npm_root=npm_root,
    )
    assert bundle.outcome is StageOutcome.SUCCEEDED  # Observation degraded, but not fail-closed
    assert bundle.execution is not None
    assert bundle.execution.observability_ok is False


def test_build_npm_signal_bundle_fails_closed_when_resource_limits_unverified(
    monkeypatch, artifact_id, tmp_path
):
    """gVisor's forbidden --ignore-cgroups setting silently drops Docker's own
    --pids-limit/--memory enforcement without erroring: a --pids-limit=8 probe
    would spawn unlimited processes. run.sh's
    resource_limit_verify stage (collectors/verify-resource-limits.sh) catches this
    empirically and must fail the run closed, not just report degraded observability."""
    npm_root = tmp_path / "npm"
    npm_root.mkdir()
    monkeypatch.setattr(npm_adapter, "stage_sample", lambda *a, **k: "/samples/x.tgz")
    monkeypatch.setattr(
        npm_adapter,
        "run_npm_analysis",
        lambda *a, **k: subprocess.CompletedProcess(
            args=[], returncode=0, stdout="[+] done: logs/run-1\n", stderr=""
        ),
    )
    monkeypatch.setattr(npm_adapter, "load_events", lambda *a, **k: [])
    monkeypatch.setattr(
        npm_adapter,
        "load_summary",
        lambda *a, **k: {
            "run_id": "run-1",
            "package": "some-pkg",
            "counts": {},
            "highlights": [],
            "install_succeeded": False,
            "require_or_import_succeeded": False,
            "observability_ok": True,
            "resource_limits_ok": False,
            "resource_limit_failures": ["resource_limit_verify"],
            "stages": [_stage("resource_limit_verify", "failed", 1)],
        },
    )

    bundle = npm_adapter.build_npm_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "some-pkg.tgz",
        artifact_id=artifact_id,
        npm_root=npm_root,
    )
    assert bundle.outcome is StageOutcome.FAILED
    assert bundle.reason_code is FailureReasonCode.SANDBOX_START_FAILED
    assert bundle.execution is not None
    assert bundle.execution.resource_limits_verified is False


def test_build_npm_signal_bundle_fails_without_done_line(monkeypatch, artifact_id, tmp_path):
    npm_root = tmp_path / "npm"
    npm_root.mkdir()
    monkeypatch.setattr(npm_adapter, "stage_sample", lambda *a, **k: "/samples/x.tgz")
    monkeypatch.setattr(
        npm_adapter,
        "run_npm_analysis",
        lambda *a, **k: subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="docker: not found"
        ),
    )

    bundle = npm_adapter.build_npm_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "left-pad.tgz",
        artifact_id=artifact_id,
        npm_root=npm_root,
    )
    assert bundle.outcome is StageOutcome.FAILED
    assert bundle.error is not None
    assert "docker" in bundle.error


def test_build_npm_signal_bundle_names_the_wall_clock_cap(monkeypatch, artifact_id, tmp_path):
    """Exit 124 is the cap, not a broken runtime.

    Reported as an ordinary failure it would point the investigation at the sandbox
    instead of the timeout.
    """

    npm_root = tmp_path / "npm"
    npm_root.mkdir()
    monkeypatch.setattr(npm_adapter, "stage_sample", lambda *a, **k: "/samples/x.tgz")
    monkeypatch.setattr(
        npm_adapter,
        "run_npm_analysis",
        lambda *a, **k: subprocess.CompletedProcess(
            args=[], returncode=124, stdout="", stderr="Terminated"
        ),
    )

    bundle = npm_adapter.build_npm_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "left-pad.tgz",
        artifact_id=artifact_id,
        npm_root=npm_root,
    )
    assert bundle.outcome is StageOutcome.FAILED
    assert bundle.error is not None
    assert "wall-clock cap" in bundle.error
    assert "exit=124" in bundle.error
    assert bundle.reason_code is FailureReasonCode.RUNTIME_TIMEOUT

    # run.sh stopping before the run, e.g. on a stale sandbox image, still carries a code.
    monkeypatch.setattr(
        npm_adapter,
        "run_npm_analysis",
        lambda *a, **k: subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="[!] base image is older than its source"
        ),
    )
    stopped = npm_adapter.build_npm_signal_bundle(
        work_root=tmp_path / "data",
        artifact_path=tmp_path / "left-pad.tgz",
        artifact_id=artifact_id,
        npm_root=npm_root,
    )
    assert stopped.reason_code is FailureReasonCode.RUNNER_FAILED


def test_module_load_is_located_by_what_it_loaded_not_by_the_loader() -> None:
    """Every require reports the same internal loader as its caller.

    Locating the signal there makes a package that loads nothing look identical
    to one that pulls in an HTTP client -- the difference sits in `specifier`,
    which nothing downstream reads. Measuring delivery through a dependency needs
    exactly that difference, so the specifier wins whenever the caller is
    internal. A caller in the package's own code is still the better location and
    is kept.
    """

    producer = ProducerInfo(name="hyena-dast-npm", version="0.1.0")
    common = {"artifact_id": uuid4(), "run_id": uuid4(), "producer": producer}

    internal = npm_adapter.map_event_to_envelope(
        {
            "source": "code",
            "kind": "require",
            "detail": {
                "caller_file": "node:internal/modules/cjs/loader",
                "caller_internal": True,
                "specifier": "axios",
                "parent_module": "/app/node_modules/example-pkg-a/index.js",
            },
        },
        **common,
    )
    assert internal.evidence[0].location == "axios"
    # The excerpt still carries who asked for it, so attribution survives.
    assert "example-pkg-a" in (internal.evidence[0].excerpt or "")

    from_package = npm_adapter.map_event_to_envelope(
        {
            "source": "code",
            "kind": "require",
            "detail": {
                "caller_file": "/app/node_modules/example-pkg-b/big.js",
                "caller_internal": False,
                "specifier": "example-pkg-a",
            },
        },
        **common,
    )
    assert from_package.evidence[0].location == "/app/node_modules/example-pkg-b/big.js"


def test_events_are_labelled_with_the_run_step_that_produced_them() -> None:
    """Installing a package produces a near-fixed pile of activity that is npm's, not the package's.

    A package containing no code at all still produces a fixed pile of
    execve and module loads, and a dependency mirror adds roughly fourteen more
    per dependency -- most of everything a mirrored run added. Read as one
    undifferentiated total it hides what the package did when its own entry point
    ran. Nothing is dropped: the step name is recorded so the two can be told
    apart without subtracting a remembered constant by hand.
    """

    summary = {
        "stages": [
            {
                "stage": "install",
                "status": "succeeded",
                "started_at": "2026-09-02T06:10:56",
                "ended_at": "2026-09-02T06:10:57",
            },
            {
                "stage": "require_probe",
                "status": "succeeded",
                "started_at": "2026-09-02T06:10:58",
                "ended_at": "2026-09-02T06:10:59",
            },
        ]
    }
    windows = npm_adapter._stage_windows(summary)
    producer = ProducerInfo(name="hyena-dast-npm", version="0.1.0")
    common = {
        "artifact_id": uuid4(),
        "run_id": uuid4(),
        "producer": producer,
        "stage_windows": windows,
    }

    during_install = npm_adapter.map_event_to_envelope(
        {"source": "process", "kind": "execve", "time": "2026-09-02T06:10:56.500Z", "detail": {}},
        **common,
    )
    during_probe = npm_adapter.map_event_to_envelope(
        {
            "source": "code",
            "kind": "require",
            "time": "2026-09-02T06:10:58.500Z",
            "detail": {"caller_internal": True, "specifier": "axios"},
        },
        **common,
    )
    outside = npm_adapter.map_event_to_envelope(
        {"source": "process", "kind": "execve", "time": "2026-09-02T07:00:00Z", "detail": {}},
        **common,
    )

    assert during_install.payload["phase"] == "install"
    assert during_probe.payload["phase"] == "require_probe"
    # An event that falls in no known window is left unlabelled rather than
    # guessed at -- a wrong step name is worse than none.
    assert "phase" not in outside.payload


def test_mirror_install_is_separable_from_the_package_own_lifecycle(tmp_path: Path) -> None:
    """The host stage log calls all of it "install", and the dependencies are the larger half.

    A mirrored run installs its dependencies and then runs the target's own
    lifecycle hooks, both inside one host-side stage. Attributing the whole pile
    to the package would credit it with npm's work and with other packages'
    install scripts, so the sandbox marks the boundary from the inside.
    """

    run_dir = tmp_path / "run-1"
    run_dir.mkdir()
    (run_dir / "phases.jsonl").write_text(
        '{"phase":"mirror_install","edge":"start","time":"2026-09-02T06:10:56.100Z"}\n'
        '{"phase":"mirror_install","edge":"end","time":"2026-09-02T06:10:56.800Z"}\n'
        '{"phase":"target_lifecycle","edge":"start","time":"2026-09-02T06:10:56.900Z"}\n'
        '{"phase":"target_lifecycle","edge":"end","time":"2026-09-02T06:10:57.400Z"}\n',
        encoding="utf-8",
    )

    windows = npm_adapter.load_phase_marks(tmp_path, "run-1")
    assert {name for name, _, _ in windows} == {"mirror_install", "target_lifecycle"}

    producer = ProducerInfo(name="hyena-dast-npm", version="0.1.0")
    common = {
        "artifact_id": uuid4(),
        "run_id": uuid4(),
        "producer": producer,
        "stage_windows": windows,
    }
    dependency_work = npm_adapter.map_event_to_envelope(
        {"source": "process", "kind": "execve", "time": "2026-09-02T06:10:56.400Z", "detail": {}},
        **common,
    )
    package_work = npm_adapter.map_event_to_envelope(
        {"source": "process", "kind": "execve", "time": "2026-09-02T06:10:57.000Z", "detail": {}},
        **common,
    )

    assert dependency_work.payload["phase"] == "mirror_install"
    assert package_work.payload["phase"] == "target_lifecycle"


def test_a_runtime_without_phase_marks_still_labels_by_stage(tmp_path: Path) -> None:
    """An older runtime writes no marks; the coarse stage windows have to keep working."""

    assert npm_adapter.load_phase_marks(tmp_path, "missing-run") == []


def test_npm_execution_report_carries_call_coverage():
    summary = {
        "counts": {
            "modules_enumerated": 12,
            "modules_loaded": 10,
            "call_candidates": 40,
            "exported_functions_called": 25,
            "calls_exception": 12,
            "calls_type_error": 9,
            "calls_rejected": 2,
            "calls_timeout": 1,
        },
    }
    report = npm_adapter.build_npm_execution_report(summary, [])
    coverage = report.call_coverage
    assert coverage is not None
    assert coverage.call_candidates == 40
    assert coverage.calls_completed == 25
    # The TypeError share is the number that says argument synthesis would help.
    assert coverage.calls_type_error == 9
    assert coverage.calls_rejected == 2


def test_npm_execution_report_reports_no_coverage_rather_than_zeroes():
    """A run from before coverage counting must not read as a package whose
    every call failed. 'Not measured' and 'measured and found nothing' are
    different claims, and only the second is evidence."""
    report = npm_adapter.build_npm_execution_report({"counts": {"eval_calls": 1}}, [])
    assert report.call_coverage is None


def test_pypi_execution_report_carries_call_coverage():
    analysis = {
        "import_sweep_modules": ["pkg", "pkg.core"],
        "import_sweep": {"loaded": 2, "failed": 0},
        "call_coverage": {
            "total": 7,
            "outcomes": {"returned": 4, "exception": 2, "rejected": 1},
            "error_types": {"TypeError": 2},
        },
    }
    report = {"analysis": analysis, "sandbox": {}, "stages": [], "summary": {}, "signals": {}}
    coverage = pypi_adapter.build_pypi_execution_report(report, analysis, []).call_coverage
    assert coverage is not None
    assert coverage.call_candidates == 7
    assert coverage.calls_completed == 4
    assert coverage.calls_type_error == 2
    assert coverage.modules_enumerated == 2


def test_execution_report_without_call_coverage_still_validates():
    # ContractModel forbids extra fields, so an optional default is what keeps
    # an existing producer from breaking on the new field.
    assert ExecutionReport().call_coverage is None


def test_missing_dependency_is_an_observation_gap_with_its_reason(artifact_id):
    """A package can fail to load only because its declared dependency
    (coffee-script) never installed. That is what the sandbox could not see, so it
    travels as a reasoned observation gap -- not as a behavior -- and the
    PARTIAL reason says so."""
    summary = {
        "counts": {},
        "highlights": [],
        "install_succeeded": True,
        "require_or_import_succeeded": False,
        "require_probe_gaps": [
            {
                "name": "faces",
                "failure_kind": "dependency_unavailable",
                "missing_dependency": "coffee-script",
                "dependency_declared": True,
            }
        ],
        "stages": [_stage("install", "succeeded"), _stage("require_probe", "succeeded")],
    }
    envelope = _summary_envelope(artifact_id, summary)
    gaps = envelope.payload["severity_policy"]["observation_gaps"]
    assert "require_or_import_incomplete: dependency_unavailable(coffee-script)" in gaps

    outcome, _, reason = npm_adapter._decide_npm_outcome(summary)
    assert outcome is StageOutcome.PARTIAL
    assert reason is FailureReasonCode.DEPENDENCY_UNAVAILABLE


def test_requested_registry_front_failure_remains_partial_even_if_offline_install_succeeds(
    artifact_id,
):
    summary = {
        "counts": {},
        "install_succeeded": True,
        "require_or_import_succeeded": True,
        "observation_gaps": ["registry_front_unavailable"],
        "stages": [_stage("install", "succeeded"), _stage("require_probe", "succeeded")],
    }
    gaps = _summary_envelope(artifact_id, summary).payload["severity_policy"]["observation_gaps"]
    assert "registry_front_unavailable" in gaps
    outcome, _, reason = npm_adapter._decide_npm_outcome(summary)
    assert outcome is StageOutcome.PARTIAL
    assert reason is FailureReasonCode.DEPENDENCY_UNAVAILABLE


def test_install_failure_kind_separates_fetch_failure_from_own_hook(artifact_id):
    """An install npm could not finish because the registry had no copy is a gap;
    the package's own hook exiting 1 is the package acting and gets no sandbox
    reason code."""
    base = {
        "counts": {},
        "install_succeeded": False,
        "require_or_import_succeeded": True,
        "stages": [_stage("install", "succeeded"), _stage("require_probe", "succeeded")],
    }
    fetch = {**base, "install_failure": {"kind": "dependency_unavailable", "code": "ENOTCACHED"}}
    gaps = _summary_envelope(artifact_id, fetch).payload["severity_policy"]["observation_gaps"]
    assert "install_incomplete: dependency_unavailable(ENOTCACHED)" in gaps
    assert npm_adapter._decide_npm_outcome(fetch)[2] is FailureReasonCode.DEPENDENCY_UNAVAILABLE

    # A dependency (opencv) failed its node-gyp build.
    build = {
        **base,
        "install_failure": {
            "kind": "dependency_unavailable",
            "code": "1",
            "path": "/app/node_modules/opencv",
        },
    }
    gaps = _summary_envelope(artifact_id, build).payload["severity_policy"]["observation_gaps"]
    assert "install_incomplete: dependency_unavailable(opencv)" in gaps

    disk = {**base, "install_failure": {"kind": "sandbox_disk_full", "code": "ENOSPC"}}
    assert npm_adapter._decide_npm_outcome(disk)[2] is FailureReasonCode.RESOURCE_LIMIT_EXCEEDED

    hook = {**base, "install_failure": {"kind": "lifecycle_script_failed", "code": "1"}}
    assert npm_adapter._decide_npm_outcome(hook)[2] is None


def test_a_registry_install_that_fell_back_is_a_gap_even_when_the_package_installed(artifact_id):
    """npm rolls the whole tree back when one dependency cannot be fetched or built, and
    the entrypoint then installs the package alone. That install succeeds, so nothing
    else says the dependencies never ran."""
    base = {
        "counts": {},
        "install_succeeded": True,
        "require_or_import_succeeded": True,
        "stages": [_stage("install", "succeeded"), _stage("require_probe", "succeeded")],
    }

    def gaps(summary):
        return _summary_envelope(artifact_id, summary).payload["severity_policy"][
            "observation_gaps"
        ]

    fell_back = {
        **base,
        "install_mode": {
            "mode": "registry_fallback",
            "npm_error_code": "1",
            "npm_error_path": "/app/node_modules/opencv",
            "registry_front": {"requests": 12, "served": 11, "refused": 1},
        },
    }
    assert "dependencies_not_installed: 1(opencv)" in gaps(fell_back)
    assert "registry_requests_not_served: 1" in gaps(fell_back)

    refused = {**base, "install_mode": {"mode": "registry_fallback", "npm_error_code": "E403"}}
    assert "dependencies_not_installed: E403" in gaps(refused)

    no_front = {**base, "stages": [*base["stages"], _stage("registry_front_start", "failed")]}
    assert "dependencies_not_installed: front_unavailable" in gaps(no_front)

    installed = {
        **base,
        "install_mode": {
            "mode": "registry",
            "registry_front": {"requests": 40, "served": 40, "refused": 0},
        },
    }
    assert not [gap for gap in gaps(installed) if "dependencies" in gap or "registry" in gap]
    # A run from before the registry install says nothing about it.
    assert not [gap for gap in gaps(base) if "dependencies" in gap or "registry" in gap]


_INFRA = FailureReasonCode.SANDBOX_START_FAILED


@pytest.mark.parametrize(
    ("returncode", "stderr", "reason"),
    [
        (75, "[!] sandbox_disk_low: /tmp has 100MB free\n", _INFRA),
        (1, "docker: mkdir /tmp/x: no space left on device\n", _INFRA),
        (1, "some other breakage\n", FailureReasonCode.RUNNER_FAILED),
    ],
)
def test_disk_full_host_is_tagged_as_infrastructure(
    monkeypatch, artifact_id, tmp_path, returncode, stderr, reason
):
    """Failed runs can be the analysis VM out of disk, recorded as
    if the package had failed. run.sh exits 75 on a low-disk host; that, or ENOSPC
    anywhere in the output, must carry an infrastructure reason code -- after one
    cleanup and one retry, and only for that kind of failure."""
    npm_root = tmp_path / "npm"
    npm_root.mkdir()
    runs, cleanups = [], []
    monkeypatch.setattr(npm_adapter, "stage_sample", lambda *a, **k: "/samples/x.tgz")
    monkeypatch.setattr(npm_adapter, "_free_space_for_retry", lambda root: cleanups.append(root))

    def fake_run(*a, **k):
        runs.append(1)
        return subprocess.CompletedProcess(args=[], returncode=returncode, stdout="", stderr=stderr)

    monkeypatch.setattr(npm_adapter, "run_npm_analysis", fake_run)
    bundle = npm_adapter.build_npm_signal_bundle(
        artifact_path=tmp_path / "x.tgz",
        artifact_id=artifact_id,
        npm_root=npm_root,
        work_root=tmp_path / "work",
    )
    assert bundle.outcome is StageOutcome.FAILED
    assert bundle.reason_code is reason
    if reason is not _INFRA:
        assert (len(runs), cleanups) == (1, [])
    else:
        assert (len(runs), cleanups) == (2, [npm_root])
        assert "after one cleanup and retry" in (bundle.error or "")


def test_a_retry_after_cleanup_that_completes_is_used(monkeypatch, artifact_id, tmp_path):
    """The retry is a real second chance: if it completes, its run is the result."""
    npm_root = tmp_path / "npm"
    # The deployment keeps run logs under the per-analysis work root, not the checkout.
    run_dir = tmp_path / "work" / "logs" / "run-2" / "signals"
    run_dir.mkdir(parents=True)
    (run_dir / "summary.json").write_text(
        '{"counts": {}, "install_succeeded": true, "require_or_import_succeeded": true}',
        encoding="utf-8",
    )
    outputs = iter(
        [
            subprocess.CompletedProcess([], 75, "", "[!] sandbox_disk_low: /tmp has 10MB free\n"),
            subprocess.CompletedProcess([], 0, "[+] done: logs/run-2\n", ""),
        ]
    )
    monkeypatch.setattr(npm_adapter, "stage_sample", lambda *a, **k: "/samples/x.tgz")
    monkeypatch.setattr(npm_adapter, "_free_space_for_retry", lambda root: None)
    monkeypatch.setattr(npm_adapter, "run_npm_analysis", lambda *a, **k: next(outputs))
    bundle = npm_adapter.build_npm_signal_bundle(
        artifact_path=tmp_path / "x.tgz",
        artifact_id=artifact_id,
        npm_root=npm_root,
        work_root=tmp_path / "work",
    )
    assert bundle.outcome is StageOutcome.SUCCEEDED


def test_samples_root_follows_the_same_variable_run_sh_reads(monkeypatch, tmp_path):
    """A deployed copy keeps samples outside the checkout and
    points run.sh at them with HYENA_DAST_SAMPLES_ROOT. The adapter must stage
    the sample there too, or the container mounts a directory without it."""
    npm_root = tmp_path / "npm"
    monkeypatch.delenv("HYENA_DAST_SAMPLES_ROOT", raising=False)
    assert npm_adapter.samples_root(npm_root) == npm_root / "samples"

    outside = tmp_path / "data" / "samples"
    monkeypatch.setenv("HYENA_DAST_SAMPLES_ROOT", str(outside))
    assert npm_adapter.samples_root(npm_root) == outside


def test_host_info_then_quiet_is_a_weak_lead_not_a_finding(artifact_id):
    """Reading the hostname and then staying off the network is what a
    recon template that spotted the sandbox does -- and what a logger does. It must
    reach a reader, and must not raise the grade on its own."""
    envelope = _summary_envelope(
        artifact_id, {"counts": {"host_info_reads": 2, "host_info_then_quiet": 1}}
    )
    # LOW, like every other weak lead (CI/VM fingerprint checks), never promoted.
    assert envelope.severity is SignalSeverity.LOW
    assert envelope.payload["severity_policy"]["promoted_by"] == []
    assert envelope.payload["review_required"] is False


def test_dependency_code_and_env_are_not_scored_but_an_unplaced_actor_still_is():
    """Every code/env record whose owner is not the package is filed as non-package.
    Here only a dependency's own code and environment reads follow; an `unknown` actor may be the
    package, so it keeps its grade."""

    non_package = npm_adapter.event_policy(
        "code", "function_ctor", {"shipped_literal": False}, owner="runtime"
    )
    for source, kind in (
        ("code", "function_ctor"),
        ("env", "enumerate"),
        ("code", "base64_decode"),
    ):
        graded = npm_adapter.event_policy(source, kind, {}, owner="package")
        assert npm_adapter.event_policy(source, kind, {}, owner="dependency") == non_package
        for owner in ("unknown", None):
            assert npm_adapter.event_policy(source, kind, {}, owner=owner) == graded
    # Its network and process records are still graded as what they are.
    request = npm_adapter.event_policy("network", "sinkholed_request", {}, owner="package")
    assert (
        npm_adapter.event_policy("network", "sinkholed_request", {}, owner="dependency") == request
    )
