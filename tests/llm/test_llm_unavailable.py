"""A model server that is not there is not a wrong answer.

When the model host loses its network, the server's proxy answers 404. Spending all attempts
on that dead-letters the analysis. The client now names that failure, without spending its
seed retries on it.
"""

from __future__ import annotations

import urllib.error
from io import BytesIO
from typing import Any

import pytest
from hyena_llm import LocalLlmClient, LocalLlmConfig, LocalLlmError, LocalLlmUnavailableError

from tests.llm.test_local import FakeResponse, make_input

URL = "http://127.0.0.1:8080/v1/chat/completions"


def _client(
    monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> tuple[LocalLlmClient, list[int]]:
    calls: list[int] = []

    def fake_urlopen(request: Any, timeout: float) -> FakeResponse:
        del request, timeout
        calls.append(1)
        raise failure

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    config = LocalLlmConfig(base_url="http://127.0.0.1:8080", model="fixture-model", max_attempts=3)
    return LocalLlmClient(config), calls


@pytest.mark.parametrize("status", [404, 502, 503, 504])
def test_a_server_that_is_not_serving_is_unavailable_and_not_retried(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    error = urllib.error.HTTPError(URL, status, "x", {}, BytesIO(b"not found"))  # type: ignore[arg-type]
    client, calls = _client(monkeypatch, error)
    value, _ = make_input()

    with pytest.raises(LocalLlmUnavailableError):
        client.decide(value)
    assert len(calls) == 1


def test_a_server_that_cannot_be_reached_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    client, calls = _client(monkeypatch, urllib.error.URLError("connection refused"))
    value, _ = make_input()

    with pytest.raises(LocalLlmUnavailableError):
        client.decide(value)
    assert len(calls) == 1


def test_a_bad_request_is_still_an_ordinary_failure_with_its_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    error = urllib.error.HTTPError(URL, 400, "x", {}, BytesIO(b"bad schema"))  # type: ignore[arg-type]
    client, calls = _client(monkeypatch, error)
    value, _ = make_input()

    with pytest.raises(LocalLlmError) as raised:
        client.decide(value)
    assert not isinstance(raised.value, LocalLlmUnavailableError)
    assert len(calls) == 3
