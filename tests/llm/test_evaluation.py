from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_ROOT = REPOSITORY_ROOT / "modules" / "llm" / "evaluation" / "scripts"


def load_script(name: str) -> Any:
    path = SCRIPT_ROOT / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"hyena_evaluation_{name}", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load evaluation script: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(SCRIPT_ROOT))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(SCRIPT_ROOT))
    return module


def test_model_visible_record_removes_join_key_and_rejects_labels() -> None:
    run_eval = load_script("run_eval")

    visible = run_eval.model_visible_record(
        {"sample_id": "benign_npm_001", "ecosystem": "npm", "files": []},
        "synthetic fixture",
    )

    assert visible == {"ecosystem": "npm", "files": []}
    with pytest.raises(ValueError, match="ground_truth"):
        run_eval.model_visible_record(
            {"sample_id": "fixture", "ground_truth": "BENIGN"},
            "synthetic fixture",
        )
    with pytest.raises(ValueError, match="campaign_id"):
        run_eval.model_visible_record(
            {"sample_id": "fixture", "files": [{"metadata": {"campaign_id": "hidden"}}]},
            "synthetic fixture",
        )


def test_semantic_rule_requires_grounded_lifecycle_chain() -> None:
    rules = load_script("apply_verified_semantic_rules")
    record = {
        "ecosystem": "npm",
        "files": [
            {
                "path": "package.json",
                "evidence_segments": [
                    {
                        "id": "E0001",
                        "text": '"postinstall": "node install.js"',
                        "tags": ["LIFECYCLE_TRIGGER"],
                    }
                ],
            },
            {
                "path": "install.js",
                "evidence_segments": [
                    {
                        "id": "E0002",
                        "text": "const token = process.env.SYNTHETIC_TOKEN;",
                        "tags": ["SENSITIVE_SOURCE"],
                    },
                    {
                        "id": "E0003",
                        "text": "syntheticRequest.end(token);",
                        "tags": ["NETWORK_SINK"],
                    },
                ],
            },
        ],
    }

    decision = rules.adjudicate(record)

    assert decision["override_applied"] is True
    assert decision["rule"] == "NPM_INSTALL_TO_SENSITIVE_NETWORK_SINK"
    assert decision["evidence_ids"] == ["E0001", "E0002", "E0003"]

    record["files"][1]["evidence_segments"] = record["files"][1]["evidence_segments"][:1]
    assert rules.adjudicate(record)["override_applied"] is False


def test_evidence_transform_preserves_synthetic_identity_and_removes_content() -> None:
    builder = load_script("build_evidence_id_dataset")
    record = {
        "sample_id": "synthetic_npm_001",
        "ecosystem": "npm",
        "package_name": "synthetic-package",
        "version": "1.0.0",
        "analysis_mode": "STATIC_ONLY",
        "files": [
            {
                "path": "index.js",
                "content": "const fixture = 'safe';\n",
                "size_bytes": 24,
                "sha256": "0" * 64,
            }
        ],
        "limitations": [],
    }

    transformed = builder.transform(record, 500, 120, 240)

    assert transformed["sample_id"] == "synthetic_npm_001"
    assert transformed["package_name"] == "synthetic-package"
    assert "content" not in transformed["files"][0]
    assert transformed["files"][0]["evidence_segments"][0]["id"] == "E0001"


def test_semantic_candidate_builder_keeps_tagged_local_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    builder = load_script("build_semantic_candidate_dataset")
    source = tmp_path / "source.jsonl"
    output = tmp_path / "output.jsonl"
    record = {
        "sample_id": "synthetic_npm_002",
        "ecosystem": "npm",
        "package_name": "synthetic-package",
        "version": "1.0.0",
        "files": [
            {
                "path": "src/index.js",
                "evidence_segments": [
                    {"id": "E0001", "line": 1, "text": "safe context"},
                    {
                        "id": "E0002",
                        "line": 2,
                        "text": "synthetic tagged line",
                        "tags": ["PROCESS_EXECUTION"],
                    },
                    {"id": "E0003", "line": 3, "text": "safe context"},
                    {"id": "E0004", "line": 20, "text": "unrelated"},
                ],
            }
        ],
        "limitations": [],
    }
    source.write_text(json.dumps(record) + "\n", encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "build_semantic_candidate_dataset.py",
            "--input",
            str(source),
            "--output",
            str(output),
            "--neighbor-lines",
            "1",
        ],
    )

    assert builder.main() == 0

    transformed = json.loads(output.read_text(encoding="utf-8"))
    ids = [item["id"] for item in transformed["files"][0]["evidence_segments"]]
    assert ids == ["E0001", "E0002", "E0003"]
    assert transformed["semantic_candidate_mode"] == "TAGGED_AND_LOCAL_CONTEXT"


def test_chain_candidate_builder_links_only_literal_npm_target() -> None:
    builder = load_script("build_chain_candidate_dataset")
    record = {
        "sample_id": "synthetic_npm_003",
        "ecosystem": "npm",
        "package_name": "synthetic-package",
        "version": "1.0.0",
        "files": [
            {
                "path": "package.json",
                "evidence_segments": [
                    {
                        "id": "E0001",
                        "line": 2,
                        "text": '"postinstall": "node scripts/install.js"',
                        "tags": ["LIFECYCLE_TRIGGER"],
                    }
                ],
            },
            {
                "path": "scripts/install.js",
                "evidence_segments": [
                    {
                        "id": "E0002",
                        "line": 1,
                        "text": "const value = process.env.SYNTHETIC_TOKEN;",
                        "tags": ["SENSITIVE_SOURCE"],
                    },
                    {
                        "id": "E0003",
                        "line": 2,
                        "text": "syntheticRequest.end(value);",
                        "tags": ["NETWORK_SINK"],
                    },
                ],
            },
            {
                "path": "src/unrelated.js",
                "evidence_segments": [
                    {
                        "id": "E0004",
                        "line": 1,
                        "text": "process.env.UNRELATED",
                        "tags": ["SENSITIVE_SOURCE"],
                    }
                ],
            },
        ],
        "limitations": [],
    }

    transformed = builder.transform(record, neighbor_lines=2, manifest_prefix=12, max_segments=160)

    assert transformed["candidate_chains"] == [
        {
            "chain_id": "C001",
            "trigger_evidence_ids": ["E0001"],
            "target_path": "scripts/install.js",
            "source_evidence_ids": ["E0002"],
            "action_evidence_ids": [],
            "sink_evidence_ids": ["E0003"],
            "url_evidence_ids": [],
            "supporting_evidence_ids": ["E0002", "E0003"],
            "link_method": "NPM_LIFECYCLE_LITERAL_TARGET",
            "complete": True,
        }
    ]


def test_chain_candidate_builder_links_static_pypi_import() -> None:
    builder = load_script("build_chain_candidate_dataset")
    record = {
        "sample_id": "synthetic_pypi_001",
        "ecosystem": "pypi",
        "package_name": "synthetic-package",
        "version": "1.0.0",
        "files": [
            {
                "path": "setup.py",
                "evidence_segments": [
                    {
                        "id": "E0001",
                        "line": 1,
                        "text": "from synthetic_payload import main",
                    },
                    {
                        "id": "E0002",
                        "line": 2,
                        "text": "class InstallFixture(install):",
                        "tags": ["PYPI_INSTALL_HOOK"],
                    },
                    {
                        "id": "E0003",
                        "line": 3,
                        "text": "main()",
                        "tags": ["ENTRYPOINT_CALL"],
                    },
                ],
            },
            {
                "path": "synthetic_payload.py",
                "evidence_segments": [
                    {
                        "id": "E0004",
                        "line": 1,
                        "text": "value = os.environ.get('SYNTHETIC_TOKEN')",
                        "tags": ["SENSITIVE_SOURCE"],
                    },
                    {
                        "id": "E0005",
                        "line": 2,
                        "text": "synthetic_request.send(value)",
                        "tags": ["NETWORK_SINK"],
                    },
                ],
            },
        ],
        "limitations": [],
    }

    transformed = builder.transform(record, neighbor_lines=2, manifest_prefix=12, max_segments=160)

    chain = transformed["candidate_chains"][0]
    assert chain["link_method"] == "PYPI_HOOK_STATIC_IMPORT_TARGET"
    assert chain["target_path"] == "synthetic_payload.py"
    assert chain["trigger_evidence_ids"] == ["E0002", "E0003"]
    assert chain["complete"] is True


def test_observability_distinguishes_selected_complete_chain() -> None:
    analyzer = load_script("analyze_chain_observability")
    full = {
        "files": [
            {
                "path": "package.json",
                "evidence_segments": [{"id": "E0001", "tags": ["LIFECYCLE_TRIGGER"]}],
            },
            {
                "path": "install.js",
                "evidence_segments": [
                    {"id": "E0002", "tags": ["SENSITIVE_SOURCE"]},
                    {"id": "E0003", "tags": ["NETWORK_SINK"]},
                ],
            },
        ],
        "limitations": [],
    }
    chain_record = {
        **full,
        "candidate_chains": [
            {
                "complete": True,
                "trigger_evidence_ids": ["E0001"],
                "source_evidence_ids": ["E0002"],
                "action_evidence_ids": [],
                "sink_evidence_ids": ["E0003"],
                "url_evidence_ids": [],
            }
        ],
    }
    baseline = {
        **full,
        "files": [
            full["files"][0],
            {**full["files"][1], "evidence_segments": [full["files"][1]["evidence_segments"][0]]},
        ],
    }

    assert (
        analyzer.observability_status(full, baseline, chain_record)
        == "DECISIVE_EVIDENCE_NOT_SELECTED"
    )
    assert (
        analyzer.observability_status(full, chain_record, chain_record) == "COMPLETE_CHAIN_VISIBLE"
    )
