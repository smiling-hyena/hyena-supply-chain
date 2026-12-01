from __future__ import annotations

import os
import subprocess
import sys

import pytest
from hyena_sast import analyzer as A


@pytest.mark.parametrize(
    "helper",
    [
        "evidence_score",
        "_confirmed_credential_exfiltration",
        "_tier_in_install_context",
        "covered_phases",
        "count_tiers",
    ],
)
def test_changing_a_verdict_helper_changes_the_fingerprint(monkeypatch, helper):
    before = A.verdict_config_hash()
    monkeypatch.setattr(A, helper, lambda *args, **kwargs: 0)
    assert A.verdict_config_hash() != before


def test_changing_a_constant_used_by_a_helper_changes_the_fingerprint(monkeypatch):
    before = A.verdict_config_hash()
    monkeypatch.setattr(A, "AGENT_CONFIG_FLAGS", frozenset({"something-else"}))
    assert A.verdict_config_hash() != before


def test_fingerprint_does_not_depend_on_hash_randomization():
    code = "from hyena_sast.analyzer import verdict_config_hash; print(verdict_config_hash())"
    seen = set()
    for seed in ("1", "2", "3"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        result = subprocess.run(
            [sys.executable, "-c", code],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        seen.add(result.stdout.strip())
    assert len(seen) == 1
