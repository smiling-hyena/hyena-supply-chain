"""Policy v49: a loopback connect is not a network attempt, at any port.

A shell-spawn-to-network-attempt rule must not fire when the only destination is
127.0.0.1 -- a local model server, a package's own dev server or web UI, or port 0, which is
no destination at all. The earlier exemptions (ephemeral port, the run's own listener) did not
cover fixed local ports.

Accepted cost: a package whose whole payload sends the platform and CPU architecture to
127.0.0.1 only stays suspicious rather than malicious.
"""

from __future__ import annotations

import pytest

from tests.llm.test_self_bound_loopback_v47 import ATTEMPT, _attempt_rules


@pytest.mark.parametrize(
    ("ip", "port"),
    [
        ("127.0.0.1", 8080),
        ("127.0.0.1", 11434),
        ("127.0.0.1", 5555),
        ("127.0.0.1", 0),
        ("0:0:0:0:0:0:0:1", 3080),
    ],
)
def test_loopback_at_any_port_is_not_an_attempt(ip: str, port: int) -> None:
    assert ATTEMPT not in _attempt_rules(ip, port)
    assert ATTEMPT not in _attempt_rules(ip, port, self_bound=False)


def test_a_real_destination_still_counts() -> None:
    assert ATTEMPT in _attempt_rules("45.33.2.1", 4444)
    assert ATTEMPT in _attempt_rules("45.33.2.1", 8080, self_bound=False)
