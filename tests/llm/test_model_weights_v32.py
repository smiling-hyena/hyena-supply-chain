"""Policy v32: a postinstall that downloads published model weights is not a shell-to-network chain.

The shell is npm's `sh -c node scripts/download-model.mjs || true`, and the one request the
sinkhole captures is that script fetching a public embedding model from a model hub.
"""

from __future__ import annotations

from typing import Any

from tests.llm.test_installer_and_probe_bounds_v23 import _labels, _shell_to_network

RULE = "DAST_OBSERVED_SHELL_SPAWN_TO_NETWORK"
MODEL_FETCH_REQUEST = {
    "method": "GET",
    "sni": "huggingface.co",
    "headers": {"Host": "huggingface.co", "accept": "*/*"},
    "path": "/Xenova/bge-small-en-v1.5/resolve/main/onnx/model_quantized.onnx",
}


def _request(**changes: Any) -> dict[str, Any]:
    request = dict(MODEL_FETCH_REQUEST)
    request.update(changes)
    return request


def test_the_live_model_download_is_not_a_chain() -> None:
    value, signal = _shell_to_network([MODEL_FETCH_REQUEST])

    assert not [rule for rule in _labels(value, signal) if rule.startswith("DAST_OBSERVED_SHELL_")]


def test_a_script_from_the_hub_is_still_a_chain() -> None:
    value, signal = _shell_to_network([_request(path="/someone/repo/resolve/main/stage2.js")])

    assert RULE in _labels(value, signal)


def test_sending_to_the_hub_is_still_a_chain() -> None:
    value, signal = _shell_to_network([_request(method="POST")])

    assert RULE in _labels(value, signal)


def test_weights_from_an_unknown_host_are_still_a_chain() -> None:
    value, signal = _shell_to_network(
        [_request(sni="models.invalid", headers={"Host": "models.invalid"})]
    )

    assert RULE in _labels(value, signal)


def test_a_model_download_plus_a_beacon_elsewhere_is_still_a_chain() -> None:
    value, signal = _shell_to_network(
        [MODEL_FETCH_REQUEST, {"method": "GET", "headers": {"Host": "ipinfo.io"}, "path": "/json"}]
    )

    assert RULE in _labels(value, signal)
