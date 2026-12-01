"""A send call whose destination cannot be known from the code."""

from __future__ import annotations

import pytest
from hyena_sast import npm_jsast as jsast
from hyena_sast.analyzer import analyze

from tests.sast.test_analyzer import prepared_for, write_package


@pytest.mark.parametrize(
    "source",
    [
        # Uses a property of a config object as the destination
        'await fetch(this["webhookUrl"], {method: "POST", body: JSON.stringify(d)});',
        # String table obfuscation: the destination is a table lookup result
        "var _0x1 = ['https://x.example/z'];\n"
        "function _0x2(i) { return _0x1[i]; }\n"
        "const _0x4aa583 = _0x2(0);\n"
        "fetch(_0x4aa583, {'method': 'GET'});",
        "const axios = require('axios'); axios.post(cfg.endpoint, data);",
        "require('https').request(opts.target, cb);",
    ],
)
def test_unresolved_destination_is_reported(source) -> None:
    calls = jsast.dynamic_destination_calls(source)
    assert calls
    assert all(call.destination_origin == "unknown" for call in calls)


@pytest.mark.parametrize(
    "source",
    [
        'fetch("https://api.example.com/v1");',
        'fetch("/login", {method: "POST"});',
        "fetch(`https://api.example.com/v1/${id}`);",
        "fetch(process.env.API_URL);",
        "function get(url) { return fetch(url); }",
        'const u = "https://a.example/c";\nfetch(u);',
        "cache.get(this.key);",
        "axios({url: target});",
    ],
)
def test_explained_destination_is_not_reported(source) -> None:
    assert jsast.dynamic_destination_calls(source) == []


def test_dynamic_destination_reaches_the_bundle_unscored(tmp_path) -> None:
    write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={"setup.js": 'fetch(this["webhookUrl"], {method: "POST"});\n'},
    )
    bundle = analyze(prepared_for(tmp_path))
    signals = [s for s in bundle.signals if s.signal_type == "network-call-dynamic-destination"]
    assert len(signals) == 1
    assert signals[0].payload["scored"] is False
    assert signals[0].payload["flow"] == {
        "destination": "dynamic",
        "destination_origin": "unknown",
    }
