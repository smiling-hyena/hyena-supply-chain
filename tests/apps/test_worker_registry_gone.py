"""A package the registry no longer has must not stop discovery.

One unpublished npm name made `read_metadata` raise `urllib.error.HTTPError` (404) instead
of the `CollectorSafetyError` the discovery pass skips, so every pass failed
and the npm checkpoint never moved. Nothing here reaches a registry.
"""

from __future__ import annotations

import io
import urllib.error
from email.message import Message

import pytest
from hyena_collector import CollectorSafetyError, registry
from hyena_worker import registry_adapter

from tests.apps.test_worker_registry_adapter import _feeds, _npm_metadata


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "https://registry.npmjs.org/gone", code, "status", Message(), io.BytesIO(b"")
    )


@pytest.mark.parametrize("code", [404, 410])
def test_a_missing_package_is_a_skippable_error(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    def urlopen(*_args, **_kwargs):
        raise _http_error(code)

    monkeypatch.setattr(registry.urllib.request, "urlopen", urlopen)

    with pytest.raises(CollectorSafetyError, match=str(code)):
        registry.read_metadata("https://registry.npmjs.org/gone")


@pytest.mark.parametrize("code", [429, 500, 503])
def test_a_failing_registry_still_fails_the_call(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    def urlopen(*_args, **_kwargs):
        raise _http_error(code)

    monkeypatch.setattr(registry.urllib.request, "urlopen", urlopen)

    with pytest.raises(urllib.error.HTTPError):
        registry.read_metadata("https://registry.npmjs.org/any")


def test_the_pass_keeps_the_other_packages_and_moves_the_checkpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def urlopen(request, *_args, **_kwargs):
        raise _http_error(404)

    def metadata(url: str):
        if url.endswith("/gone"):
            return registry.read_metadata(url)
        return _npm_metadata(url.rsplit("/", 1)[-1])

    monkeypatch.setattr(registry.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(registry_adapter, "read_feed", _feeds(["gone", "left-pad"], []))
    monkeypatch.setattr(registry_adapter, "read_metadata", metadata)

    source = registry_adapter.RegistryDiscoverySource(npm_limit=5, pypi_limit=0)
    found = list(source.poll())

    assert [target.name for target in found] == ["left-pad"]
    assert [name for name, _ in source.unresolved] == ["gone"]
    assert source.checkpoints.read("npm") is not None
