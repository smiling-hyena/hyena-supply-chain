"""Reports survive the machine stopping right after they are written."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from hyena_contracts import Ecosystem, PackageRef
from hyena_contracts.io import dump_model, load_model


def test_dump_model_flushes_the_data_before_the_rename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sudden stop can leave reports empty or zero-filled."""

    order: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(descriptor: int) -> None:
        order.append("fsync")
        real_fsync(descriptor)

    def replace(source: str | Path, destination: str | Path) -> None:
        order.append("replace")
        real_replace(source, destination)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    target = tmp_path / "reports" / "one.json"

    dump_model(target, PackageRef(ecosystem=Ecosystem.NPM, name="left-pad", version="1.0.0"))

    assert order[:2] == ["fsync", "replace"]
    if os.name == "posix":
        assert order == ["fsync", "replace", "fsync"]  # the directory entry as well
    assert load_model(target, PackageRef).name == "left-pad"
    assert not list(target.parent.glob(".*.tmp"))
