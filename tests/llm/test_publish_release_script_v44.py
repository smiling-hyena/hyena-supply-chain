"""Policy v44: a release script shipped in the tarball is not a worm.

An `npm publish` call in the maintainer's own release script, packed into the tarball and
reached by nothing, is not evidence (`script/publish-to-<registry>.js`,
`scripts/doPublish.js`, `release.js`).

"Reached by nothing" alone is not the bound: a name-generating worm's publish code also
sits where the entry-point scan does not reach. The file also has to say in its own name
that releasing is what it is for.
"""

from __future__ import annotations

import pytest
from hyena_contracts import (
    Evidence,
    SignalEnvelope,
    SignalSeverity,
    VerdictLabel,
)
from hyena_llm.semantic import apply_verified_adjudication_with_records

from tests.llm.test_local import make_input
from tests.llm.test_observed_chains import _dast_signal, _raw_verdict

RULE = "DAST_OBSERVED_SELF_PROPAGATION"
PUBLISH = "execSync('npm publish --access public', { stdio: 'inherit' })"


def _rules(location: str, *, entry_point: str) -> list[str]:
    value, _ = make_input()
    value.sast_signals.signals.append(
        SignalEnvelope(
            artifact_id=value.artifact.artifact_id,
            run_id=value.sast_signals.run_id,
            producer=value.sast_signals.producer,
            signal_type="install-path-npm-publish",
            severity=SignalSeverity.LOW,
            confidence=0.8,
            evidence=[Evidence(kind="static-source", location=location, excerpt=PUBLISH)],
            payload_schema="fixture/sast/v1",
            payload={"ecosystem": "npm", "tier": "context", "entry_point": entry_point},
        )
    )
    # The package itself executing, which the rule needs since v39.
    value.dast_signals.signals.append(
        _dast_signal(
            value,
            signal_type="dast.npm.process.execve",
            payload={"detail": {"pid": 74, "ppid": 67, "argv": ["/bin/sh", "-c", "node index.js"]}},
        )
    )
    _, records = apply_verified_adjudication_with_records(
        value, _raw_verdict(value, VerdictLabel.SUSPICIOUS, [])
    )
    return [record.rule_id for record in records]


@pytest.mark.parametrize(
    "location",
    ["release.js", "scripts/doPublish.js", "script/publish-to-registry.js"],
)
def test_a_release_script_nothing_reaches_does_not_confirm(location: str) -> None:
    assert RULE not in _rules(location, entry_point="broad")


@pytest.mark.parametrize(
    "location",
    ["release.js", "scripts/doPublish.js", "script/publish-to-registry.js"],
)
def test_the_same_file_reached_from_an_entry_point_still_confirms(location: str) -> None:
    """If a hook or an entry point runs it, its name stops mattering."""

    assert RULE in _rules(location, entry_point="postinstall")


@pytest.mark.parametrize("location", ["dist/cli.js", "src/index.js", "lib/worm.js"])
def test_a_file_that_does_not_name_a_release_still_confirms(location: str) -> None:
    """The rejected variant: the worm campaign's publish code is also entry=broad."""

    assert RULE in _rules(location, entry_point="broad")
