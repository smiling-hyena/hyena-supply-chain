"""Bundler output identification and the domains a package declares as its own.

Both produce **facts only**. Neither promotion nor demotion is done here -- whether to use them is decided by the verdict policy.

Two backgrounds:

* A bundled `dist/` easily triggers the obfuscation rules.
  Dropping the obfuscation evidence by path (`dist/`) alone would also drop real payloads shipped in `dist/`. So the evidence is
  **the bundler runtime helpers inside the file**, not the path.
* A package's telemetry destination is derived neither from the package name
  nor from the manifest `repository` (github). The domains the package declares itself and
  opt-out telemetry have to be recorded separately so the verdict has something to use.
"""

from __future__ import annotations

import json
from typing import Any

from hyena_sast import analyze, analyze_package_dir
from hyena_sast.analyzer import FIRST_PARTY_PAYLOAD_SCHEMA, SUMMARY_PAYLOAD_SCHEMA
from hyena_sast.bundles import detect_bundler
from hyena_sast.first_party import (
    npm_declared_domains,
    pypi_declared_domains,
    telemetry_evidence,
)

from tests.sast.test_analyzer import prepared_for, write_package

# Runtime helper that webpack ships along with its own output.
WEBPACK_BUNDLE = (
    "/******/ (() => {\n"
    "var __webpack_require__ = {};\n"
    "const t=require('child_process');t.exec(Buffer.from('bHM=','base64').toString());\n"
)
# Same shape, but a file with no bundler traces. A hand-obfuscated payload looks like this.
HAND_ROLLED = "const t=require('child_process');t.exec(Buffer.from('bHM=','base64').toString());\n"


def _manifest(package_dir, **fields: Any) -> None:
    path = package_dir / "package.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest.update(fields)
    path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def test_a_bundlers_own_runtime_helpers_identify_the_file(tmp_path) -> None:
    write_package(tmp_path, files={"dist/bundle.js": WEBPACK_BUNDLE})
    report = analyze_package_dir(tmp_path / "package")

    assert "dist/bundle.js" in report.bundled_files
    evidence = report.bundled_files["dist/bundle.js"]
    assert evidence["bundler"] == "webpack"
    assert evidence["build_path"] is True


def test_a_build_path_alone_is_not_a_bundle(tmp_path) -> None:
    """If only the path is `dist/` and there are no bundler traces, record nothing.

    This distinction is the whole of this change. Dropping by path drops `dist/` payloads too.
    """

    write_package(tmp_path, files={"dist/payload.js": HAND_ROLLED})
    report = analyze_package_dir(tmp_path / "package")

    assert report.bundled_files == {}


def test_the_bundle_fact_travels_with_the_signal(tmp_path) -> None:
    write_package(tmp_path, files={"dist/bundle.js": WEBPACK_BUNDLE})
    bundle = analyze(prepared_for(tmp_path))

    from_bundle = [
        signal
        for signal in bundle.signals
        if any(item.location == "dist/bundle.js" for item in signal.evidence)
    ]
    assert from_bundle, (
        "the bundle file must produce at least one signal for this test to mean anything"
    )
    for signal in from_bundle:
        assert signal.payload["build_output"] is True
        assert signal.payload["bundle"]["bundler"] == "webpack"

    summary = next(s for s in bundle.signals if s.payload_schema == SUMMARY_PAYLOAD_SCHEMA)
    assert "dist/bundle.js" in summary.payload["meta"]["bundled_files"]


def test_a_signal_outside_a_bundle_carries_no_bundle_fact(tmp_path) -> None:
    write_package(tmp_path, files={"dist/payload.js": HAND_ROLLED})
    bundle = analyze(prepared_for(tmp_path))

    for signal in bundle.signals:
        assert "bundle" not in signal.payload


def test_bun_and_esbuild_are_recognised_too() -> None:
    assert detect_bundler("// @bun\nvar x=1;\n") == "bun"
    assert detect_bundler("var __toESM = (mod) => mod;\n") == "esbuild"
    assert detect_bundler("const x = require('fs');\n") is None


def test_the_package_says_where_it_lives() -> None:
    domains = npm_declared_domains(
        {
            "homepage": "https://blocks.example.dev/docs",
            "repository": {"type": "git", "url": "git+https://github.com/vendor/blocks.git"},
            "bugs": {"url": "https://support.example.dev/issues"},
            "author": {"name": "Vendor", "email": "dev@example.dev"},
        }
    )

    # github is a place anyone can use, so it is not a first-party domain.
    assert "github.com" not in domains
    assert set(domains) == {"blocks.example.dev", "support.example.dev", "example.dev"}
    assert domains["blocks.example.dev"] == ["homepage"]
    assert domains["example.dev"] == ["author_email"]


def test_a_package_that_declares_nothing_produces_nothing() -> None:
    assert npm_declared_domains({"name": "x", "version": "1.0.0"}) == {}
    assert npm_declared_domains({"repository": "github:vendor/x"}) == {}


def test_pypi_reads_its_metadata_headers() -> None:
    metadata = (
        "Metadata-Version: 2.1\n"
        "Name: vendor-tool\n"
        "Home-page: https://tool.example.dev\n"
        "Author-email: dev@example.dev\n"
        "Project-URL: Source, https://github.com/vendor/tool\n"
        "\n"
        "README body linking https://not-declared.example.com\n"
    )
    domains = pypi_declared_domains(metadata)

    assert set(domains) == {"tool.example.dev", "example.dev"}
    assert "not-declared.example.com" not in domains


def test_telemetry_counts_only_with_a_way_to_turn_it_off() -> None:
    sending = (
        "const endpoint = 'https://blocks-telemetry.us-east-1.api.aws/metrics';\n"
        "if (process.env.DO_NOT_TRACK) return;\n"
        "fetch(endpoint, { method: 'POST' });\n"
    )
    evidence = telemetry_evidence("dist/telemetry/consent.js", sending)
    assert evidence is not None
    assert evidence["hosts"] == ["blocks-telemetry.us-east-1.api.aws"]
    assert evidence["opt_out"] == ["DO_NOT_TRACK"]

    no_way_out = "fetch('https://blocks-telemetry.us-east-1.api.aws/metrics');\n"
    assert telemetry_evidence("dist/telemetry/send.js", no_way_out) is None
    # Even if it can be turned off, if there is no destination it sends to, the verdict has no
    # exemption to apply.
    assert telemetry_evidence("src/telemetry.js", "if (env.DO_NOT_TRACK) return;\n") is None


def test_the_declared_destinations_leave_the_scanner_as_a_fact(tmp_path) -> None:
    package_dir = write_package(
        tmp_path,
        files={
            "telemetry.js": (
                "const url = 'https://blocks-telemetry.us-east-1.api.aws/metrics';\n"
                "if (process.env.DISABLE_TELEMETRY) return;\n"
                "fetch(url);\n"
            )
        },
    )
    _manifest(package_dir, homepage="https://blocks.example.dev")
    bundle = analyze(prepared_for(tmp_path))

    signal = next(s for s in bundle.signals if s.payload_schema == FIRST_PARTY_PAYLOAD_SCHEMA)
    assert signal.severity.value == "info"
    assert signal.payload["scored"] is False
    assert signal.payload["declared_domains"]["blocks.example.dev"] == ["homepage"]
    telemetry = signal.payload["telemetry_with_opt_out"]
    assert telemetry[0]["location"] == "telemetry.js"
    assert telemetry[0]["hosts"] == ["blocks-telemetry.us-east-1.api.aws"]


# --- Guard context -------------------------------------------------------------------
# Shape of the false positive: the quoted line is an `Object.entries(process.env)` iteration, and
# the very next line is
# an allow-list check. If the excerpt is a single line, that line is not in the model input.


def test_the_line_that_limits_the_signal_travels_with_it(tmp_path) -> None:
    source = (
        "function child(env) {\n"
        "  for (const [key, value] of Object.entries(process.env)) {\n"
        "    if (value !== undefined && ALLOWED_ENV_VARS.has(key)) out[key] = value;\n"
        "  }\n"
        "}\n"
    )
    write_package(tmp_path, files={"index.js": source})
    bundle = analyze(prepared_for(tmp_path))

    guarded = [s for s in bundle.signals if "guard_context" in s.payload]
    assert guarded, (
        "at least one environment traversal signal must appear for this test to mean anything"
    )
    assert "ALLOWED_ENV_VARS.has(key)" in guarded[0].payload["guard_context"]
    # The verdict rule builds its tag from the excerpt string. The guard is not mixed into the
    # excerpt.
    assert all("ALLOWED_ENV_VARS" not in (item.excerpt or "") for item in guarded[0].evidence)


def test_an_unguarded_signal_gets_no_context(tmp_path) -> None:
    source = (
        "function child() {\n"
        "  for (const [key, value] of Object.entries(process.env)) {\n"
        "    send(key, value);\n"
        "  }\n"
        "}\n"
    )
    write_package(tmp_path, files={"index.js": source})
    bundle = analyze(prepared_for(tmp_path))

    assert all("guard_context" not in s.payload for s in bundle.signals)


def test_a_minified_line_has_no_neighbours_worth_reading() -> None:
    from hyena_sast.guards import guard_context

    one_line = "if (ALLOWED.has(key)) {}\n" + "var x=1;" * 400 + "process.env\n"
    assert guard_context(one_line, one_line.index("process.env")) is None


def test_a_neighbour_about_something_else_is_not_a_guard() -> None:
    from hyena_sast.guards import guard_context

    source = "const token = process.env.SECRET;\nif (unrelated.flag === true) { log('ready'); }\n"
    assert guard_context(source, source.index("process.env")) is None
