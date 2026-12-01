"""Small JSON helpers used by one-shot module CLIs."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel


def load_model[ModelT: BaseModel](path: Path, model: type[ModelT]) -> ModelT:
    return model.model_validate_json(path.read_text(encoding="utf-8"))


def dump_model(path: Path, value: BaseModel) -> None:
    """Write atomically and durably: a reader sees the old file or the whole new one.

    The rename alone is atomic but not durable. On ext4 the rename can reach the journal
    before the file's data does, and a machine that stops in between comes back with the
    new name pointing at an empty or zero-filled file. An abruptly stopped machine can leave
    reports in that state. So the data is flushed before the rename and
    the directory entry after it.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        handle.write(value.model_dump_json(indent=2) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    _fsync_directory(path.parent)


def _fsync_directory(directory: Path) -> None:
    # Windows cannot open a directory for fsync; there the rename is as durable as it gets.
    if os.name != "posix":
        return
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
