"""Synthetic regression tests for the PyPI recall improvement."""

from __future__ import annotations

import zipfile
from pathlib import Path

from hyena_sast.pypi import Finding, scan_pypi

DANGEROUS_PICKLE = b"cbuiltins\nexec\n(S'print(1)'\ntR."
SAFE_PICKLE = b"}."


def write_torch_archive(path: Path, payload: bytes) -> None:
    """Build only a minimal PyTorch ZIP structure without running any package code."""

    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/data.pkl", payload)


def scan_model_fixture(
    tmp_path: Path,
    source: str,
    *,
    payload: bytes = DANGEROUS_PICKLE,
) -> list[Finding]:
    source_path = tmp_path / "fixture_pkg" / "__init__.py"
    source_path.parent.mkdir(parents=True, exist_ok=True)
    source_path.write_text(source, encoding="utf-8")
    write_torch_archive(tmp_path / "fixture_pkg" / "payload.pt", payload)
    findings, skipped = scan_pypi(
        tmp_path,
        ["fixture_pkg/__init__.py", "fixture_pkg/payload.pt"],
    )
    assert skipped == []
    return findings


def model_findings(findings: list[Finding]) -> list[Finding]:
    return [finding for finding in findings if finding.rule_id == "py-unsafe-bundled-model-load"]


def test_import_time_dangerous_torch_model_is_high_confidence(tmp_path: Path) -> None:
    findings = scan_model_fixture(
        tmp_path,
        "from pathlib import Path\n"
        "import torch\n"
        "torch.load(Path(__file__).parent / 'payload.pt', weights_only=False)\n",
    )

    [finding] = model_findings(findings)
    assert finding.tier == "high_confidence"
    assert finding.entry_point == "import"
    assert finding.details == {
        "call": "torch.load",
        "model": "fixture_pkg/payload.pt",
        "reducers": ["builtins.exec"],
        "auto_reachable": True,
        "weights_only": False,
        "source_span": {"line": 3, "column": 0, "end_line": 3, "end_column": 68},
    }


def test_dormant_dangerous_model_loader_is_sent_to_dast(tmp_path: Path) -> None:
    findings = scan_model_fixture(
        tmp_path,
        "from pathlib import Path\n"
        "import torch\n"
        "def load_model():\n"
        "    return torch.load(\n"
        "        Path(__file__).parent / 'payload.pt', weights_only=False\n"
        "    )\n",
    )

    [finding] = model_findings(findings)
    assert finding.tier == "evasion"
    assert finding.entry_point == "runtime"
    assert finding.details["auto_reachable"] is False


def test_safe_torch_state_dict_is_not_reported(tmp_path: Path) -> None:
    findings = scan_model_fixture(
        tmp_path,
        "from pathlib import Path\n"
        "import torch\n"
        "torch.load(Path(__file__).parent / 'payload.pt', weights_only=False)\n",
        payload=SAFE_PICKLE,
    )

    assert model_findings(findings) == []


def test_weights_only_load_is_not_reported(tmp_path: Path) -> None:
    findings = scan_model_fixture(
        tmp_path,
        "from pathlib import Path\n"
        "import torch\n"
        "torch.load(Path(__file__).parent / 'payload.pt', weights_only=True)\n",
    )

    assert model_findings(findings) == []


def test_type_checking_model_load_is_not_reported(tmp_path: Path) -> None:
    findings = scan_model_fixture(
        tmp_path,
        "from pathlib import Path\n"
        "from typing import TYPE_CHECKING\n"
        "import torch\n"
        "if TYPE_CHECKING:\n"
        "    torch.load(\n"
        "        Path(__file__).parent / 'payload.pt', weights_only=False\n"
        "    )\n",
    )

    assert model_findings(findings) == []
