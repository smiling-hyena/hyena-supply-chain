"""The runtime's `network_iocs` rows and the PyPI analyzer's findings, in the contract."""

from __future__ import annotations

from uuid import uuid4

from hyena_contracts import ProducerInfo, SignalSeverity
from hyena_dast import npm_adapter, pypi_adapter
from hyena_dast.network_iocs import (
    ATTEMPTED_DESTINATION_SIGNAL_TYPE,
    network_ioc_signals,
    remote_payload_attempts,
)

PRODUCER = ProducerInfo(name="hyena-dast-test", version="0")

_REQUEST_IOC = {
    "type": "domain",
    "value": "collector.example",
    "ports": [443],
    "schemes": ["https"],
    "paths": ["/collect"],
    "methods": ["POST"],
    "observed_via": ["dns_query", "tls_sni", "sinkholed_request"],
    "attempts": 2,
    "first_seen": "2026-09-27T00:00:00Z",
    "sensitive_pattern_hits": ["aws_credentials"],
}
_BARE_IP_IOC = {"type": "ip", "value": "203.0.113.9", "ports": [8080], "observed_via": ["connect"]}


def test_remote_payload_attempts_one_row_per_destination() -> None:
    request, bare = remote_payload_attempts([_REQUEST_IOC, _BARE_IP_IOC, {"value": ""}, "junk"])

    assert request.url == "https://collector.example/collect"
    assert request.sni == "collector.example"
    assert (request.port, request.method, request.protocol) == (443, "POST", "https")
    assert request.sinkholed and request.responded and not request.blocked
    assert request.occurred_at is not None

    # A connect() alone: no SNI, no reply, the address in `ip`.
    assert (bare.ip, bare.url, bare.sni, bare.responded) == ("203.0.113.9", None, None, False)


def test_remote_payload_attempts_tolerate_a_missing_or_bad_list() -> None:
    assert remote_payload_attempts(None) == []
    assert remote_payload_attempts({"value": "x"}) == []
    assert (
        remote_payload_attempts([{"value": "a.example", "first_seen": "yesterday"}])[0].occurred_at
        is None
    )


def test_destination_signals_take_each_adapters_own_grade() -> None:
    for adapter, ecosystem in ((npm_adapter, "npm"), (pypi_adapter, "pypi")):
        pattern, bare = network_ioc_signals(
            [_REQUEST_IOC, _BARE_IP_IOC],
            ecosystem=ecosystem,
            artifact_id=uuid4(),
            run_id=uuid4(),
            producer=PRODUCER,
            grade=adapter.ioc_grade,
        )
        assert pattern.signal_type == bare.signal_type == ATTEMPTED_DESTINATION_SIGNAL_TYPE
        assert pattern.payload["ecosystem"] == ecosystem
        # The same grades the sinkholed-request events already carry.
        assert pattern.severity is SignalSeverity.MEDIUM
        assert pattern.payload["severity_policy"]["review_required"] is True
        assert bare.severity is SignalSeverity.INFO
        assert (
            bare.payload["title"]
            == "Direct connection attempt to 203.0.113.9:8080 without a DNS lookup"
        )
        assert pattern.evidence[0].location == "collector.example:443/collect"


def _event(event_type: str, stage: str = "install", **data) -> dict:
    category = event_type.split(".", 1)[0]
    return {
        "category": category,
        "type": event_type,
        "stage": stage,
        "source": "gvisor",
        "data": data,
    }


def test_legacy_findings_keep_the_rule_ids_the_verdict_policy_reads() -> None:
    findings = pypi_adapter.legacy_findings(
        [
            _event("process.exec", exe="/bin/sh", argv=["sh", "-c", "id"]),
            _event("process.exec", exe="/usr/bin/curl", argv=["curl", "x"]),
            _event("file.read", path="/root/.aws/credentials"),
            _event("network.connect", dst_ip="169.254.169.254"),
            _event("network.connect", dst_ip="203.0.113.9"),
            _event(
                "process.exec",
                stage="import:pkg",
                exe="/usr/local/bin/pip",
                argv=["pip", "install", "x"],
            ),
            _event("privilege.change", syscall="setuid"),
            _event("sandbox.escape_syscall", syscall="chroot"),
        ]
    )
    assert [finding.rule_id for finding in findings] == [
        "process.shell_or_downloader",
        "process.shell_or_downloader",
        "file.sensitive_read",
        "network.metadata_or_blocked",
        "python.runtime_install",
        "privilege.change_attempt",
        "sandbox.escape_syscall",
    ]
    assert findings[0].stage == "install"


def test_legacy_findings_skip_the_harness_and_its_own_pip() -> None:
    findings = pypi_adapter.legacy_findings(
        [
            # A stage launch the runtime marked as its own.
            _event("process.exec", exe="/bin/sh", argv=["sh"], harness=True),
            # The harness's pip, including a retried interpreter's install stage.
            _event("process.exec", exe="/usr/local/bin/python", argv="python -m pip install x"),
            _event(
                "process.exec",
                stage="py311:install",
                exe="/usr/local/bin/python",
                argv="python -m pip install x",
            ),
        ]
    )
    assert findings == []
