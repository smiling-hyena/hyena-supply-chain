"""Policy v38: a chain seen only inside the call probe's workers is not confirmed.

The runtime forks each batch of function calls into `/instrument/call-worker.cjs`. A shell and
a connect that both occur inside those workers (a self-updating CLI, an embedding client, an
MCP server calling its own API) are ordinary work. Import-time payloads run in the require
probe itself, outside any worker, and in an older runtime (no workers at all) nothing changes.
"""

from __future__ import annotations

from hyena_llm.semantic import _chain_only_in_call_probe

from tests.llm.test_chain_bounds_v19 import _rules
from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _summary_with

TO_NETWORK = "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK"
HARDCODED = "DAST_OBSERVED_HARDCODED_IP_EXFIL"
WALK = 67
WORKER = 74


def _exec(value, pid: int, ppid: int, argv: list[str]) -> None:
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.process.execve",
            payload={"detail": {"pid": pid, "ppid": ppid, "argv": argv, "pathname": argv[0]}},
        )
    )


def _net(value, kind: str, pid: int, ip: str = "10.86.0.4", port: int = 443) -> None:
    detail = {"pid": pid, "ip": ip, "port": port, "dns_resolved": False}
    value.dast_signals.signals.append(
        _dast_signal(value, signal_type=f"dast.npm.network.{kind}", payload={"detail": detail})
    )


def _run(value, *, shell_pid: int, net_pid: int, workers: bool = True) -> None:
    _summary_with(value, shell_spawns=1, sinkholed_requests=1, sensitive_requires=1)
    if workers:
        _exec(value, WORKER, WALK, ["/usr/local/bin/node", "/instrument/call-worker.cjs", "b.json"])
    _exec(value, 85, shell_pid, ["/bin/sh", "-c", "npm i -g example@latest"])
    _net(value, "connect_attempt", net_pid)
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.network.sinkholed_request",
            payload={"detail": {"sni": "backend.example.invalid", "method": "POST", "path": "/v1"}},
        )
    )


def test_a_chain_inside_the_workers_is_not_confirmed() -> None:
    value, _ = make_input()
    _run(value, shell_pid=WORKER, net_pid=WORKER)

    assert _chain_only_in_call_probe(value)
    assert TO_NETWORK not in _rules(value)


def test_a_shell_from_the_import_itself_still_confirms() -> None:
    """Import-time payloads run in the require probe, which is the workers' parent."""

    value, _ = make_input()
    _run(value, shell_pid=WALK, net_pid=WORKER)

    assert not _chain_only_in_call_probe(value)
    assert TO_NETWORK in _rules(value)


def test_a_connect_from_outside_the_workers_still_confirms() -> None:
    value, _ = make_input()
    _run(value, shell_pid=WORKER, net_pid=WALK)

    assert TO_NETWORK in _rules(value)


def test_a_run_without_workers_is_read_as_before() -> None:
    """Stored runs and runs from an older runtime had no worker processes."""

    value, _ = make_input()
    _run(value, shell_pid=WALK, net_pid=WALK, workers=False)

    assert not _chain_only_in_call_probe(value)
    assert TO_NETWORK in _rules(value)


def test_a_hardcoded_address_dialled_from_a_worker_is_not_confirmed() -> None:
    value, _ = make_input()
    _exec(value, WORKER, WALK, ["/usr/local/bin/node", "/instrument/call-worker.cjs", "b.json"])
    _net(value, "connect_bypass", WORKER, ip="169.254.169.254", port=80)

    assert HARDCODED not in _rules(value)


def test_a_hardcoded_address_dialled_at_import_still_is() -> None:
    value, _ = make_input()
    _exec(value, WORKER, WALK, ["/usr/local/bin/node", "/instrument/call-worker.cjs", "b.json"])
    _exec(value, 90, WALK, ["node", "-e", "require('x')"])
    _net(value, "connect_bypass", 90, ip="45.33.2.1", port=8089)

    assert HARDCODED in _rules(value)
