"""Streaming summaries preserve observation and priority decisions, including late harness ids."""

import random

from hyena_contracts.observations import (
    _reaches_outward,
    compact_summary_dast,
    package_dast_observations,
)

from tests.contracts.test_observations import _bundle, _harness_run, _signal


def test_compaction_preserves_observation_and_outward_decisions_in_any_order():
    signals = [
        *_harness_run(),
        _signal("dast.npm.process.execve", {"pid": 40, "ppid": 1, "argv": ["mkdir", "/tmp/a"]}),
        _signal("dast.npm.process.execve", {"pid": 41, "ppid": 40, "argv": ["gzip", "-d"]}),
        _signal("dast.npm.process.execve", {"pid": 41, "ppid": 40, "argv": ["node", "fixture.js"]}),
        _signal("dast.npm.network.connect", {"pid": 42, "dst_ip": "10.0.0.1"}),
        _signal("dast.npm.network.connect", {"pid": 42, "dst_ip": "192.0.2.1"}),
        _signal("dast.npm.code.base64_decode", {"pid": 43, "caller_file": "node:buffer"}),
        _signal("dast.npm.code.base64_decode", {"pid": 43, "caller_file": "fixture.js"}),
        _signal("dast.pypi.file.read", {"pid": 50}),
        _signal(
            "dast.pypi.process.process.exec",
            {"pid": 50, "data": {"argv": ["python", "-m", "pip", "install", "fixture"]}},
        ),
    ]
    rng = random.Random(24)
    for _ in range(60):
        subset = [signal for signal in signals if rng.random() < 0.7]
        rng.shuffle(subset)
        full = package_dast_observations(_bundle(*subset))
        reduced = package_dast_observations(_bundle(*compact_summary_dast(iter(subset))))
        assert bool(full) == bool(reduced)
        assert any(_reaches_outward(s) for s in full) == any(_reaches_outward(s) for s in reduced)


def test_repeated_large_trace_has_a_bounded_number_of_summary_witnesses():
    signals = (
        _signal(
            "dast.npm.code.base64_decode", {"pid": 7, "caller_file": "fixture.js", "value": str(i)}
        )
        for i in range(10000)
    )
    compact = compact_summary_dast(signals)
    assert len(compact) == 1
    assert package_dast_observations(_bundle(*compact))


def test_compaction_keeps_installer_ancestry_for_dependency_classification():
    installer = _signal(
        "dast.npm.process.execve",
        {"pid": 20, "ppid": 19, "argv": ["npm", "install", "/samples/synthetic.tgz"]},
    )
    child = _signal(
        "dast.npm.process.execve",
        {"pid": 21, "ppid": 20, "argv": ["sh", "-c", "synthetic-install"]},
    )
    child.payload["owner"] = "dependency"
    nested = _signal(
        "dast.npm.process.execve", {"pid": 22, "ppid": 21, "argv": ["node", "synthetic.js"]}
    )
    network = _signal("dast.npm.network.connect", {"pid": 22, "dst_ip": "192.0.2.8"})
    signals = [network, nested, child, installer]
    reduced = compact_summary_dast(signals)
    assert {installer.signal_id, child.signal_id, nested.signal_id} <= {
        signal.signal_id for signal in reduced
    }
    assert bool(package_dast_observations(_bundle(*signals))) == bool(
        package_dast_observations(_bundle(*reduced))
    )
