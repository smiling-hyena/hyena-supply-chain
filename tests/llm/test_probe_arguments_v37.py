"""Policy v37: what the npm call probe hands a function is the probe's.

The call probe gives url-shaped parameters `http://127.0.0.1:8080/` and path-shaped ones
`/tmp/.dast-probe-<pid>` (npm/sandbox/instrument/argsynth.cjs). Connects to 127.0.0.1:8080 and
a shell running `unzip /tmp/.dast-probe-88 -d /tmp/.dast-probe-88` are the probe's own
arguments at work, not the package reaching out.
"""

from __future__ import annotations

import pytest
from hyena_llm.semantic import _only_touches_probe_paths

from tests.llm.test_chain_bounds_v19 import _rules
from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _summary_with

ATTEMPT = "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK_ATTEMPT"
HARDCODED = "DAST_OBSERVED_HARDCODED_IP_EXFIL"
UNZIP = "unzip /tmp/.dast-probe-88 -d /tmp/.dast-probe-88"


WORKER = 74


def _run(
    value,
    *,
    shells: list[str],
    connects: list[tuple[str, int]],
    kind: str,
    from_worker: bool = False,
) -> None:
    _summary_with(value, shell_spawns=len(shells), sensitive_requires=1)
    if from_worker:
        argv = ["/usr/local/bin/node", "/instrument/call-worker.cjs", "/tmp/dast-batch-0.json"]
        value.dast_signals.signals.append(
            _dast_signal(
                value,
                signal_type="dast.npm.process.execve",
                payload={"detail": {"pid": WORKER, "ppid": 67, "argv": argv}},
            )
        )
    for command in shells:
        argv = ["/bin/sh", "-c", command]
        value.dast_signals.signals.append(
            _dast_signal(
                value,
                signal_type="dast.npm.process.execve",
                payload={"detail": {"pathname": argv[0], "argv": argv, "ppid": 88}},
            )
        )
    for ip, port in connects:
        value.dast_signals.signals.append(
            _dast_signal(
                value,
                signal_type=f"dast.npm.network.{kind}",
                payload={
                    "detail": {
                        "ip": ip,
                        "port": port,
                        "dns_resolved": False,
                        "pid": WORKER if from_worker else None,
                    }
                },
            )
        )


def test_the_probe_run_is_not_a_chain() -> None:
    value, _ = make_input()
    _run(value, shells=[UNZIP], connects=[("127.0.0.1", 8080)] * 3, kind="connect_attempt")

    assert ATTEMPT not in _rules(value)


def test_the_probe_address_from_a_worker_is_not_a_network_attempt() -> None:
    value, _ = make_input()
    _run(
        value,
        shells=["hostname -f"],
        connects=[("127.0.0.1", 8080)],
        kind="connect_attempt",
        from_worker=True,
    )

    assert ATTEMPT not in _rules(value)


def test_the_probe_address_from_the_package_itself_no_longer_counts() -> None:
    """v38: a malicious package that dials 127.0.0.1:8080 from its
    own postinstall; v37 released it on the address alone. v49 releases it on purpose:
    loopback is no destination at any port, and its whole payload stays on 127.0.0.1
    (`test_attempt_loopback_v49.py`)."""

    value, _ = make_input()
    _run(
        value,
        shells=["node src/postinstall.js"],
        connects=[("127.0.0.1", 8080)],
        kind="connect_attempt",
    )

    assert ATTEMPT not in _rules(value)


@pytest.mark.parametrize(
    "address", [("10.0.0.5", 8080), ("169.254.169.254", 80), ("45.33.2.1", 4444)]
)
def test_any_other_address_still_counts(address: tuple[str, int]) -> None:
    value, _ = make_input()
    _run(value, shells=["hostname -f"], connects=[address], kind="connect_attempt")

    assert ATTEMPT in _rules(value)


def test_a_probe_path_shell_next_to_a_real_destination_is_not_the_package() -> None:
    value, _ = make_input()
    _run(value, shells=[UNZIP], connects=[("10.0.0.5", 443)], kind="connect_attempt")

    assert ATTEMPT not in _rules(value)


def test_a_probe_path_shell_does_not_cover_another_shell() -> None:
    value, _ = make_input()
    _run(value, shells=[UNZIP, "curl -s x"], connects=[("10.0.0.5", 443)], kind="connect_attempt")

    assert ATTEMPT in _rules(value)


def test_a_bypass_to_the_probe_address_is_not_a_hardcoded_address() -> None:
    value, _ = make_input()
    _run(
        value,
        shells=["node x.js"],
        connects=[("127.0.0.1", 8080)],
        kind="connect_bypass",
        from_worker=True,
    )

    assert HARDCODED not in _rules(value)


@pytest.mark.parametrize(
    ("command", "probe_only"),
    [
        (UNZIP, True),
        ("tar -xzf /tmp/.dast-probe-12 -C /tmp/.dast-probe-12", True),
        ("rm -rf /tmp/.dast-probe-7", True),
        ("unzip /tmp/.dast-probe-88 -d /tmp/x", False),
        ("unzip /tmp/.dast-probe-88 && sh /tmp/.dast-probe-88/run.sh", False),
        ("cat /tmp/.dast-probe-1 | sh", False),
        ("sh /tmp/.dast-probe-1", False),
        ("curl http://example.invalid -o /tmp/.dast-probe-1", False),
        ("cp ~/.ssh/id_rsa /tmp/.dast-probe-1", False),
        ("unzip", False),
    ],
)
def test_what_counts_as_touching_only_probe_paths(command: str, probe_only: bool) -> None:
    assert _only_touches_probe_paths(["/bin/sh", "-c", command]) is probe_only


def test_a_bypass_to_any_other_address_still_is() -> None:
    value, _ = make_input()
    _run(value, shells=["node x.js"], connects=[("45.33.2.1", 8089)], kind="connect_bypass")

    assert HARDCODED in _rules(value)
