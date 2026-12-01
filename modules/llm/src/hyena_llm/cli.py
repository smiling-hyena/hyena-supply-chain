from __future__ import annotations

import argparse
from pathlib import Path

from hyena_contracts import LlmInput
from hyena_contracts.io import dump_model, load_model

from hyena_llm.local import LocalLlmConfig
from hyena_llm.verdict import decide


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a verdict from SAST and DAST signals")
    parser.add_argument("run", choices=("run",))
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--base-url", help="Loopback OpenAI-compatible server URL")
    parser.add_argument("--model", default="cybersec-assistant-3b-q8_0")
    parser.add_argument("--model-revision")
    parser.add_argument("--api-key-file", type=Path)
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--max-tokens", type=int, default=700)
    args = parser.parse_args()
    config = None
    if args.base_url:
        api_key = (
            args.api_key_file.read_text(encoding="utf-8").strip() if args.api_key_file else None
        )
        config = LocalLlmConfig(
            base_url=args.base_url,
            model=args.model,
            model_revision=args.model_revision,
            api_key=api_key,
            timeout_seconds=args.timeout,
            max_tokens=args.max_tokens,
        )
    elif args.api_key_file:
        parser.error("--api-key-file requires --base-url")
    dump_model(args.output, decide(load_model(args.input, LlmInput), config=config))


if __name__ == "__main__":
    main()
