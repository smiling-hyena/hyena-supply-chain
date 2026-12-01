"""Shared repository-relative paths for local LLM evaluation tools."""

from __future__ import annotations

import os
from pathlib import Path

EVALUATION_ROOT = Path(__file__).resolve().parents[1]
LLM_MODULE_ROOT = EVALUATION_ROOT.parent
REPOSITORY_ROOT = LLM_MODULE_ROOT.parents[1]
DATA_ROOT = Path(os.environ.get("HYENA_LLM_DATA_DIR", REPOSITORY_ROOT / "data" / "llm")).resolve()
CONFIG_ROOT = EVALUATION_ROOT / "config"
PROMPT_ROOT = EVALUATION_ROOT / "prompts"
DATASET_ROOT = DATA_ROOT / "datasets"
RESULT_ROOT = DATA_ROOT / "results"
RUNTIME_ROOT = DATA_ROOT / "runtime"
MODEL_ROOT = DATA_ROOT / "models"
