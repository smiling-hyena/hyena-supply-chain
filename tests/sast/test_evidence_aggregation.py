from __future__ import annotations

import itertools

from hyena_contracts import SignalSeverity
from hyena_sast import analyzer as A
from hyena_sast.npm_patterns import SignalTier as T

from tests.sast.test_analyzer import write_package


def finding(flag: str, tier: T, entry: str, **kw) -> A.NpmFinding:
    return A.NpmFinding(
        flag_id=flag,
        tier=tier,
        severity=SignalSeverity.LOW,
        confidence=0.8,
        description="",
        location="fixture.js",
        line=1,
        snippet="",
        entry_point=entry,
        **kw,
    )


def test_score_does_not_depend_on_finding_order():
    findings = [
        finding("env-dump", T.CONTEXT, "runtime", build_output=True),
        finding("env-dump", T.CREDENTIAL, "runtime"),
        finding("reads-env-vars", T.CONTEXT, "postinstall"),
        finding("webhook-bin", T.EXFIL, "broad"),
    ]
    scores = {A.evidence_score(list(p)) for p in itertools.permutations(findings)}
    verdicts = {A.decide_verdict(list(p), []) for p in itertools.permutations(findings)}
    assert len(scores) == 1
    assert len(verdicts) == 1


def test_same_rule_and_context_counts_its_strongest_finding():
    weak = finding("env-dump", T.CONTEXT, "runtime", build_output=True)
    strong = finding("env-dump", T.CREDENTIAL, "runtime")
    assert A.evidence_score([weak, strong]) == A.evidence_score([strong])


def test_same_rule_in_several_install_hooks_counts_once():
    one = [finding("base64-decode", T.CONTEXT, "install")]
    two = one + [finding("base64-decode", T.CONTEXT, "postinstall")]
    assert A.evidence_score(two) == A.evidence_score(one)


def test_install_hooks_do_not_merge_with_runtime_or_broad():
    install = finding("base64-decode", T.CONTEXT, "postinstall")
    runtime = finding("base64-decode", T.CONTEXT, "runtime")
    assert A.evidence_score([install, runtime]) > A.evidence_score([install])


def test_file_and_inline_forms_of_the_same_hooks_score_the_same(tmp_path):
    source = "Buffer.from('aGk=', 'base64');"
    as_file = A.analyze_package_dir(
        write_package(
            tmp_path / "file",
            scripts={"install": "node setup.js", "postinstall": "node setup.js"},
            files={"setup.js": source},
        )
    )
    command = 'node -e "' + source + '"'
    inline = A.analyze_package_dir(
        write_package(tmp_path / "inline", scripts={"install": command, "postinstall": command})
    )
    assert A.evidence_score(as_file.scored_findings) == A.evidence_score(inline.scored_findings)
    assert as_file.verdict == inline.verdict
