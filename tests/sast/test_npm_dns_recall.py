"""DNS syntax/range regressions using inert source, never network execution."""

import json

import pytest
from hyena_sast.analyzer import analyze_package_dir
from hyena_sast.npm_patterns import SignalTier, scan_content_for_patterns


def dns_hits(source):
    return [
        hit
        for hit in scan_content_for_patterns(source, javascript=True)
        if hit.pattern.id == "dns-tunneling"
    ]


@pytest.mark.parametrize(
    "binding",
    [
        "const dns = require('dns');",
        "const dns = require( 'dns' );",
        "const dns = require('node:dns');",
        "import * as dns from 'node:dns';",
        "const dns = require('node:dns/promises');",
    ],
)
def test_dns_module_syntax_and_intervening_setup_are_not_a_blind_spot(binding):
    source = binding + "\n//" + "padding" * 80 + "\ndns.resolve('example.invalid', () => {});"
    assert len(dns_hits(source)) == 1


@pytest.mark.parametrize("call", ["Promise.resolve('example.invalid')", "path.resolve('fixture')"])
def test_non_dns_resolve_calls_remain_excluded(call):
    assert not dns_hits("const dns = require('node:dns');\n" + call)


def test_unrelated_distant_call_is_still_outside_the_bounded_window():
    source = "const dns = require('dns');\n//" + "x" * 2100 + "\ndns.lookup('example.invalid');"
    assert not dns_hits(source)


def test_runtime_dns_retains_context_tier_and_does_not_escalate_alone(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "inert-dns-fixture",
                "version": "1.0.0",
                "main": "index.js",
            }
        )
    )
    (tmp_path / "index.js").write_text(
        "const dns = require('node:dns');\n//"
        + "x" * 500
        + "\ndns.lookup('example.invalid', () => {});"
    )
    report = analyze_package_dir(tmp_path)
    findings = [f for f in report.findings if f.flag_id == "dns-tunneling"]
    assert len(findings) == 1
    assert findings[0].tier == SignalTier.CONTEXT
    assert findings[0].entry_point == "runtime"
    assert report.verdict == "benign"


@pytest.mark.parametrize(
    "source",
    [
        "const dns = require('dns'); const store = {lookup() {}}; store.lookup('fixture');",
        "const dns = require('dns'); const other = {resolve() {}}; other.resolve('fixture');",
        "const dns = require('dns'); dns = other; dns.lookup('fixture');",
        "const dns = require('dns'); function f(dns) { dns.lookup('fixture'); }",
        "function f() { const dns = require('dns'); } dns.lookup('fixture');",
        "const path = 'dns/promises'; const store = {lookup() {}}; store.lookup('fixture');",
        "let dns = require('dns'); for (dns of others) { dns.lookup('fixture'); }",
        "let dns = require('dns'); ({dns} = other); dns.lookup('fixture');",
        "const dns = require('dns'); const D = class dns { static query() { dns.lookup('fixture'); "
        "} };",
    ],
)
def test_unrelated_or_unproven_receiver_does_not_become_dns_usage(source):
    assert not dns_hits(source)


@pytest.mark.parametrize(
    "source",
    [
        "const resolver = require('node:dns'); resolver.lookup('example.invalid');",
        "const resolver = require('dns').promises; resolver.resolve('example.invalid');",
        "const resolver = require('dns'); resolver.promises.lookup('example.invalid');",
        "require('dns').lookup('example.invalid');",
        "import resolver from 'node:dns/promises'; resolver.lookup('example.invalid');",
        "import {promises as resolver} from 'node:dns'; resolver.lookup('example.invalid');",
        "import {default as resolver} from 'dns'; resolver.lookup('example.invalid');",
        "async function f() { const resolver = await import('dns/promises'); "
        "resolver.lookup('example.invalid'); }",
    ],
)
def test_connected_dns_receivers_are_retained(source):
    assert dns_hits(source)


def test_unused_first_binding_does_not_hide_later_connected_binding():
    assert dns_hits(
        "const unused = require('dns'); const live = require('dns'); "
        "live.lookup('example.invalid');"
    )


def test_existing_window_includes_the_module_expression_width():
    binding = "const dns = require('dns');"
    padding = binding.index("require") + 2001 - len(binding)
    assert dns_hits(binding + " " * padding + "dns.lookup('example.invalid');")
