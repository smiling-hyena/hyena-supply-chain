"""v46: six items.

Each test pins one of them. Where a claim describes something the code did not actually
do, the test pins what was really wrong instead -- the docstring says which.

Items:

* DNS-free "bypass" connects are often `0:0:0:0:0:0:0:1`, and packages that reach nothing
  but loopback must not be confirmed as hardcoded-IP exfiltration.
* `DAST_OBSERVED_EXECUTION_OF_OBFUSCATED_NETWORK_CODE` needs an "observed execution" half
  that can fail: the sandbox's own baseline satisfies a naive check.
"""

from __future__ import annotations

from typing import Any

import pytest
from hyena_contracts import Evidence, SignalEnvelope, SignalSeverity, VerdictLabel
from hyena_llm import apply_verified_adjudication_with_records
from hyena_llm.semantic import _RULES, _instrument_host_pids, _is_a_loopback_host

from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict

NETWORK_SINK = next(pattern for name, pattern in _RULES if name == "NETWORK_SINK")


def _execve(value: Any, pid: int, ppid: int, argv: list[str]) -> SignalEnvelope:
    return _dast_signal(
        value,
        signal_type="dast.npm.process.execve",
        payload={"detail": {"pid": pid, "ppid": ppid, "argv": argv}},
    )


def _sast(value: Any, signal_type: str, location: str) -> SignalEnvelope:
    signal = SignalEnvelope(
        artifact_id=value.artifact.artifact_id,
        run_id=value.sast_signals.run_id,
        producer=value.sast_signals.producer,
        signal_type=signal_type,
        severity=SignalSeverity.MEDIUM,
        confidence=0.8,
        evidence=[Evidence(kind="static-source", location=location, excerpt="synthetic")],
        payload_schema="fixture/sast/v1",
        payload={"ecosystem": "npm", "tier": "context", "entry_point": "runtime"},
    )
    value.sast_signals.signals.append(signal)
    return signal


# ---------------------------------------------------------------- item 4: IPv6 loopback


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "127.0.0.53",
        "127.1.2.3",
        "::1",
        # The form the npm extractor actually writes. The old frozenset held only the
        # compressed spelling, so every one of these arrived as a real destination.
        "0:0:0:0:0:0:0:1",
        "localhost",
    ],
)
def test_every_spelling_of_loopback_is_loopback(host: str) -> None:
    assert _is_a_loopback_host(host) is True


@pytest.mark.parametrize(
    "host",
    ["8.8.8.8", "169.254.169.254", "198.51.100.140", "2001:4860:4860::8888", "", "nonsense"],
)
def test_a_real_destination_is_not_loopback(host: str) -> None:
    assert _is_a_loopback_host(host) is False


def test_a_dns_free_connect_to_ipv6_loopback_is_not_hardcoded_exfiltration() -> None:
    """Several confirmations of this rule looked exactly like this."""

    value, _ = make_input()
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.network.connect_bypass",
            payload={"detail": {"pid": 40, "ip": "0:0:0:0:0:0:0:1", "port": 4173}},
        )
    )
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.code.exec",
            payload={"detail": {"kind": "require"}},
        )
    )

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [])
    )

    assert not any(record.rule_id == "DAST_OBSERVED_HARDCODED_IP_EXFIL" for record in records)


def test_a_dns_free_connect_to_a_public_address_still_confirms() -> None:
    value, _ = make_input()
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.network.connect_bypass",
            payload={"detail": {"pid": 40, "ip": "198.51.100.140", "port": 443}},
        )
    )
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.code.exec",
            payload={"detail": {"kind": "require"}},
        )
    )

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [])
    )

    assert any(record.rule_id == "DAST_OBSERVED_HARDCODED_IP_EXFIL" for record in records)


# ------------------------------------------------- item 5: a socket that only gets opened


@pytest.mark.parametrize(
    "excerpt",
    ["socket.AF_INET", "socket.SOCK_STREAM", "socket.timeout", "socket.gethostname()"],
)
def test_naming_a_socket_constant_is_not_a_network_sink(excerpt: str) -> None:
    """`socket.` used to match the whole module, so importing it and naming a constant
    counted as a sink."""

    assert NETWORK_SINK.search(excerpt) is None


@pytest.mark.parametrize(
    "excerpt",
    [
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
        "socket.create_connection((host, port))",
        "s.sendall(payload)",
        "s.sendto(payload, addr)",
        "s.send(payload)",
        "requests.post(url, data=d)",
        "fetch(url)",
    ],
)
def test_moving_bytes_is_still_a_network_sink(excerpt: str) -> None:
    assert NETWORK_SINK.search(excerpt) is not None


# ------------------------------------------------- item 3: naming the instrument's host


def test_the_process_that_hosts_the_instrument_is_identified() -> None:
    """The host has no `execve` of its own and parents the call workers, which is why
    neither `harness_pids` (needs `ppid == 1`) nor `_call_worker_pids` (collects workers
    and their descendants) could ever name it."""

    value, _ = make_input()
    value.dast_signals.signals.append(_execve(value, pid=2, ppid=1, argv=["touch", "/tmp/x"]))
    value.dast_signals.signals.append(
        _execve(value, pid=443, ppid=67, argv=["node", "/instrument/call-worker.cjs", "b.json"])
    )
    value.dast_signals.signals.append(_execve(value, pid=500, ppid=443, argv=["sh", "-c", "id"]))

    assert _instrument_host_pids(value) == {67}


def test_a_process_with_its_own_execve_is_not_the_instrument_host() -> None:
    """If the parent ran something itself it is an ordinary process, harness or package,
    and the narrow test must not claim it."""

    value, _ = make_input()
    value.dast_signals.signals.append(_execve(value, pid=67, ppid=1, argv=["node", "server.js"]))
    value.dast_signals.signals.append(
        _execve(value, pid=443, ppid=67, argv=["node", "/instrument/call-worker.cjs", "b.json"])
    )

    assert _instrument_host_pids(value) == set()


def test_a_run_without_call_workers_has_no_instrument_host() -> None:
    value, _ = make_input()
    value.dast_signals.signals.append(_execve(value, pid=2, ppid=1, argv=["tar", "-xzf", "a.tgz"]))

    assert _instrument_host_pids(value) == set()


# ------------------- item 1: the execution half of the conjunction has to be able to fail


def test_obfuscation_and_a_sink_in_different_files_still_confirm() -> None:
    """Requiring one file to carry both was tried and **rejected**.

    It loses malicious confirmations and gains nothing on benign packages. The ones it
    releases are the reason: a trojanized library keeps its payload
    in one injected file and the network code in the library's own, so the two signals
    belong in different files, for example:

        injected.cjs  vs  dist/*.cjs.js
        lib/<nested>/_internal.js  vs  lib/Utils/*.js
        lib/<framework>.js vs lib/<other>.js

    This test exists so the idea is not retried without re-measuring.
    """

    value, _ = make_input()
    obf = _sast(value, "obfuscated-identifiers", "injected.cjs")
    _sast(value, "outbound-http-request", "dist/index.cjs.js")
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.code.exec",
            payload={"detail": {"kind": "require"}},
        )
    )

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [obf.signal_id])
    )

    assert any(
        record.rule_id == "DAST_OBSERVED_EXECUTION_OF_OBFUSCATED_NETWORK_CODE" for record in records
    )


def test_only_the_sandboxs_own_work_is_not_observed_execution() -> None:
    """`ran_code` counted every process signal in the run, and the harness's own
    `touch /tmp/.dast-start` is in all of them -- so the execution half of the
    conjunction could not fail. v39 fixed this for the self-propagation rule only.
    """

    value, _ = make_input()
    obf = _sast(value, "obfuscated-identifiers", "dist/bundle.js")
    _sast(value, "outbound-http-request", "dist/bundle.js")
    # The keepalive and the start marker: both are `is_sandbox_baseline`.
    value.dast_signals.signals.append(_execve(value, pid=1, ppid=1, argv=["sleep", "300"]))
    value.dast_signals.signals.append(
        _execve(value, pid=2, ppid=1, argv=["touch", "/tmp/.dast-start"])
    )

    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.MALICIOUS, [obf.signal_id])
    )

    assert not any(
        record.rule_id == "DAST_OBSERVED_EXECUTION_OF_OBFUSCATED_NETWORK_CODE" for record in records
    )
