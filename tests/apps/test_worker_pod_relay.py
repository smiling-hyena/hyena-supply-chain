"""The Pod starts the PyPI relay next to DAST-enabled analysis workers."""

from __future__ import annotations

import io
from pathlib import Path

from hyena_dast import pypi_relay
from hyena_worker import pod

from tests.apps.test_worker_pod import _GCP, _config

_DAST = {
    **_GCP,
    "HYENA_POD_ATTESTATION": "/workspace/attestations/gcp.json",
    "HYENA_POD_DAST_MAX_RUNS": "10",
}


def test_relay_runs_only_with_dast_enabled_analysis_workers() -> None:
    assert pod.relay_wanted(_config(**_DAST), {}) is True
    assert pod.relay_wanted(_config(**_DAST), {pod.RELAY_VARIABLE: "0"}) is False
    assert pod.relay_wanted(_config(HYENA_POD_ROLES="analyze"), {}) is False
    assert pod.relay_wanted(_config(**_DAST, HYENA_POD_ROLES="reap"), {}) is False


def test_prepare_relay_writes_a_private_token_and_points_the_workers_at_it(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(pod, "SECRETS_DIR", tmp_path / "run")
    config = _config(**_DAST, **{pod.WORKSPACE_VARIABLE: str(tmp_path / "workspace")})
    env: dict[str, str] = {}

    assert pod.prepare_relay(config, env, None, "10.20.30.6") is True

    token = (tmp_path / "run" / "pypi-relay.token").read_text(encoding="utf-8").strip()
    assert len(token) >= 40
    assert env[pypi_relay.URL_VARIABLE] == "http://10.20.30.6:8765"
    assert env[pypi_relay.TOKEN_FILE_VARIABLE] == str(tmp_path / "run" / "pypi-relay.token")
    assert env[pypi_relay.DIR_VARIABLE] == str(tmp_path / "workspace" / "data" / "pypi-relay")
    # A new token every start.
    pod.prepare_relay(config, env, None, "10.20.30.6")
    assert (tmp_path / "run" / "pypi-relay.token").read_text(encoding="utf-8").strip() != token


def test_no_relay_without_the_machine_address(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(pod, "SECRETS_DIR", tmp_path / "run")
    env: dict[str, str] = {}
    assert pod.prepare_relay(_config(**_DAST), env, None, None) is False
    assert env == {}


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def test_internal_address_comes_from_the_metadata_server() -> None:
    assert pod.own_internal_address(lambda *_a, **_k: _Response(b"10.20.30.6")) == "10.20.30.6"
    assert pod.own_internal_address(lambda *_a, **_k: _Response(b"not-an-address")) is None

    def unreachable(*_a: object, **_k: object) -> object:
        raise OSError("no metadata server")

    assert pod.own_internal_address(unreachable) is None
