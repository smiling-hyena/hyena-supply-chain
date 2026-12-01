"""v47: a loopback connect to a listener the run itself opened is not a destination.

v40 exempted loopback on ports >= 32768 on the grounds that no attacker can agree on a
port the kernel picks at random. Lowering that floor was rejected: the 16000-32767 range
holds fixed ports too. The right question was never the port number but "did this run open
that port itself", and the extractor can now answer it (`self_bound`, from session.json's
bind/listen points).
The port threshold stays: reports from before the field have no `self_bound`, and they
must adjudicate exactly as before.

v49 took loopback out of this rule entirely, so the tests that pinned a fixed loopback
port as still counting moved to `test_attempt_loopback_v49.py`, inverted.
"""

from __future__ import annotations

from hyena_contracts import VerdictLabel
from hyena_llm.semantic import apply_verified_adjudication_with_records

from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict, _summary_with

ATTEMPT = "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK_ATTEMPT"


def _attempt_rules(ip: str, port: int, **extra: object) -> list[str]:
    value, _ = make_input()
    _summary_with(value, shell_spawns=1, sensitive_requires=1)
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.process.execve",
            payload={"detail": {"pid": 74, "ppid": 67, "argv": ["/bin/sh", "-c", "node test.js"]}},
        )
    )
    detail: dict[str, object] = {"ip": ip, "port": port, "pid": 81, "dns_resolved": False}
    detail.update(extra)
    value.dast_signals.signals.append(
        _dast_signal(
            value, signal_type="dast.npm.network.connect_attempt", payload={"detail": detail}
        )
    )
    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [])
    )
    return [record.rule_id for record in records]


def test_a_connect_to_its_own_listener_below_the_port_floor_is_not_a_destination() -> None:
    """A package reached its own server on 16273 and 30867."""

    assert ATTEMPT not in _attempt_rules("127.0.0.1", 16273, self_bound=True)
    assert ATTEMPT not in _attempt_rules("0:0:0:0:0:0:0:1", 30867, self_bound=True)


def test_self_bound_never_exempts_a_real_destination() -> None:
    """Only loopback can be the run's own listener; a real address is left to the rule."""

    assert ATTEMPT in _attempt_rules("45.33.2.1", 4444, self_bound=True)
