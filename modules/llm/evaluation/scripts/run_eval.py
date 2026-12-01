#!/usr/bin/env python3
"""Send prepared static evidence to a loopback-only llama.cpp server."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from evaluation_paths import PROMPT_ROOT, RUNTIME_ROOT
from hyena_llm.probability import score_verdict_logprobs

JSON_RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "schema_version": {"type": "string"},
        "analysis_mode": {"type": "string", "enum": ["STATIC_ONLY"]},
        "package": {
            "type": "object",
            "properties": {
                "ecosystem": {"type": "string", "enum": ["npm", "pypi", "unknown"]},
                "name": {"type": ["string", "null"]},
                "version": {"type": ["string", "null"]},
            },
            "required": ["ecosystem", "name", "version"],
            "additionalProperties": False,
        },
        "verdict": {
            "type": "string",
            "enum": ["BENIGN", "SUSPICIOUS", "MALICIOUS", "INSUFFICIENT_EVIDENCE"],
        },
        "confidence": {"type": "integer", "minimum": 0, "maximum": 100},
        "summary": {"type": "string"},
        "automatic_triggers": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "type": {"type": "string"},
                    "file": {"type": "string"},
                    "evidence": {"type": "string"},
                },
                "required": ["type", "file", "evidence"],
                "additionalProperties": False,
            },
        },
        "behavior_chains": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "trigger": {"type": ["string", "null"]},
                    "source": {"type": "string"},
                    "action": {"type": "string"},
                    "sink": {"type": "string"},
                    "assessment": {"type": "string"},
                    "evidence_files": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["trigger", "source", "action", "sink", "assessment", "evidence_files"],
                "additionalProperties": False,
            },
        },
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "severity": {
                        "type": "string",
                        "enum": ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    },
                    "category": {"type": "string"},
                    "file": {"type": "string"},
                    "evidence": {"type": "string"},
                    "interpretation": {"type": "string"},
                    "evidence_type": {"type": "string", "enum": ["DIRECT", "INFERENCE"]},
                },
                "required": [
                    "severity",
                    "category",
                    "file",
                    "evidence",
                    "interpretation",
                    "evidence_type",
                ],
                "additionalProperties": False,
            },
        },
        "network_indicators": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                    "file": {"type": "string"},
                    "purpose": {"type": "string"},
                },
                "required": ["value", "file", "purpose"],
                "additionalProperties": False,
            },
        },
        "credential_or_sensitive_sources": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "source": {"type": "string"},
                    "file": {"type": "string"},
                    "usage": {"type": "string"},
                },
                "required": ["source", "file", "usage"],
                "additionalProperties": False,
            },
        },
        "obfuscation": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "technique": {"type": "string"},
                    "file": {"type": "string"},
                    "evidence": {"type": "string"},
                },
                "required": ["technique", "file", "evidence"],
                "additionalProperties": False,
            },
        },
        "declared_vs_observed": {
            "type": "object",
            "properties": {
                "declared_purpose": {"type": "string"},
                "observed_behavior": {"type": "string"},
                "mismatch": {"type": "boolean"},
                "explanation": {"type": "string"},
            },
            "required": ["declared_purpose", "observed_behavior", "mismatch", "explanation"],
            "additionalProperties": False,
        },
        "limitations": {"type": "array", "items": {"type": "string"}},
        "recommended_next_step": {"type": "string"},
    },
    "required": [
        "schema_version",
        "analysis_mode",
        "package",
        "verdict",
        "confidence",
        "summary",
        "automatic_triggers",
        "behavior_chains",
        "findings",
        "network_indicators",
        "credential_or_sensitive_sources",
        "obfuscation",
        "declared_vs_observed",
        "limitations",
        "recommended_next_step",
    ],
    "additionalProperties": False,
}


def evidence_ids_schema() -> dict:
    return {
        "type": "array",
        "items": {"type": "string"},
        "minItems": 1,
        "maxItems": 3,
    }


def v3_response_schema() -> dict:
    evidence_ids = evidence_ids_schema()

    def object_array(properties: dict, required: list[str]) -> dict:
        return {
            "type": "array",
            "items": {
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": False,
            },
        }

    properties = {
        "schema_version": {"type": "string", "enum": ["3.0"]},
        "analysis_mode": {"type": "string", "enum": ["STATIC_ONLY"]},
        "package": {
            "type": "object",
            "properties": {
                "ecosystem": {"type": "string", "enum": ["npm", "pypi", "unknown"]},
                "name": {"type": ["string", "null"]},
                "version": {"type": ["string", "null"]},
            },
            "required": ["ecosystem", "name", "version"],
            "additionalProperties": False,
        },
        "verdict": {
            "type": "string",
            "enum": ["BENIGN", "SUSPICIOUS", "MALICIOUS", "INSUFFICIENT_EVIDENCE"],
        },
        "confidence": {"type": "integer", "minimum": 0, "maximum": 100},
        "summary": {"type": "string"},
        "automatic_triggers": object_array(
            {"type": {"type": "string"}, "evidence_ids": copy.deepcopy(evidence_ids)},
            ["type", "evidence_ids"],
        ),
        "behavior_chains": object_array(
            {
                "trigger": {"type": ["string", "null"]},
                "source": {"type": "string"},
                "action": {"type": "string"},
                "sink": {"type": "string"},
                "assessment": {"type": "string"},
                "evidence_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "maxItems": 6,
                },
            },
            ["trigger", "source", "action", "sink", "assessment", "evidence_ids"],
        ),
        "findings": object_array(
            {
                "severity": {
                    "type": "string",
                    "enum": ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
                },
                "category": {"type": "string"},
                "evidence_ids": copy.deepcopy(evidence_ids),
                "interpretation": {"type": "string"},
                "evidence_type": {"type": "string", "enum": ["DIRECT", "INFERENCE"]},
            },
            ["severity", "category", "evidence_ids", "interpretation", "evidence_type"],
        ),
        "network_indicators": object_array(
            {
                "value": {"type": "string"},
                "evidence_ids": copy.deepcopy(evidence_ids),
                "purpose": {"type": "string"},
            },
            ["value", "evidence_ids", "purpose"],
        ),
        "credential_or_sensitive_sources": object_array(
            {
                "source": {"type": "string"},
                "evidence_ids": copy.deepcopy(evidence_ids),
                "usage": {"type": "string"},
            },
            ["source", "evidence_ids", "usage"],
        ),
        "obfuscation": object_array(
            {"technique": {"type": "string"}, "evidence_ids": copy.deepcopy(evidence_ids)},
            ["technique", "evidence_ids"],
        ),
        "declared_vs_observed": {
            "type": "object",
            "properties": {
                "declared_purpose": {"type": "string"},
                "observed_behavior": {"type": "string"},
                "mismatch": {"type": "boolean"},
                "explanation": {"type": "string"},
            },
            "required": ["declared_purpose", "observed_behavior", "mismatch", "explanation"],
            "additionalProperties": False,
        },
        "limitations": {"type": "array", "items": {"type": "string"}},
        "recommended_next_step": {"type": "string"},
    }
    required = [
        "schema_version",
        "analysis_mode",
        "package",
        "verdict",
        "confidence",
        "summary",
        "automatic_triggers",
        "behavior_chains",
        "findings",
        "network_indicators",
        "credential_or_sensitive_sources",
        "obfuscation",
        "declared_vs_observed",
        "limitations",
        "recommended_next_step",
    ]
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


def response_schema_for_record(record: dict, schema_mode: str = "v2") -> dict:
    """Constrain identity and paths to exact values visible in this input."""
    if schema_mode not in {"v2", "v3-evidence-id"}:
        raise ValueError(f"unsupported schema mode: {schema_mode}")
    schema = (
        v3_response_schema()
        if schema_mode == "v3-evidence-id"
        else copy.deepcopy(JSON_RESPONSE_SCHEMA)
    )
    properties = schema["properties"]
    package_properties = properties["package"]["properties"]
    package_properties["ecosystem"]["enum"] = [record.get("ecosystem", "unknown")]
    package_properties["name"]["enum"] = [record.get("package_name")]
    package_properties["version"]["enum"] = [record.get("version")]
    allowed_paths = [
        item["path"]
        for item in record.get("files", [])
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    ]
    if not allowed_paths:
        raise ValueError(f"input has no allowed evidence paths: {record.get('sample_id')}")
    if schema_mode == "v2":
        for field in (
            "automatic_triggers",
            "findings",
            "network_indicators",
            "credential_or_sensitive_sources",
            "obfuscation",
        ):
            properties[field]["items"]["properties"]["file"]["enum"] = allowed_paths
        properties["behavior_chains"]["items"]["properties"]["evidence_files"]["items"]["enum"] = (
            allowed_paths
        )
    if schema_mode == "v3-evidence-id":
        allowed_ids = [
            segment["id"]
            for item in record.get("files", [])
            if isinstance(item, dict)
            for segment in item.get("evidence_segments", [])
            if isinstance(segment, dict)
            if isinstance(segment.get("id"), str)
        ]
        if not allowed_ids or len(allowed_ids) != len(set(allowed_ids)):
            raise ValueError(f"input has no unique evidence IDs: {record.get('sample_id')}")
        for field in (
            "automatic_triggers",
            "behavior_chains",
            "findings",
            "network_indicators",
            "credential_or_sensitive_sources",
            "obfuscation",
        ):
            properties[field]["items"]["properties"]["evidence_ids"]["items"]["enum"] = allowed_ids
    return schema


def read_text_with_retry(path: Path, attempts: int = 3) -> str:
    last_error: OSError | None = None
    for attempt in range(attempts):
        try:
            with path.open("r", encoding="utf-8") as stream:
                return stream.read()
        except OSError as exc:
            last_error = exc
            if attempt + 1 < attempts:
                time.sleep(0.5)
    assert last_error is not None
    raise last_error


def require_loopback(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("model server must be an HTTP loopback address")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("unexpected components in model server URL")
    return base_url.rstrip("/")


def post_json(url: str, payload: dict, timeout: int, api_key: str | None) -> tuple[dict, float]:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    request = urllib.request.Request(
        url,
        data=encoded,
        method="POST",
        headers=headers,
    )
    started = time.perf_counter()
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    return data, time.perf_counter() - started


def parse_json_object(text: str) -> tuple[dict | None, str | None]:
    stripped = text.strip()
    try:
        value = json.loads(stripped)
        return (value, None) if isinstance(value, dict) else (None, "response is not a JSON object")
    except json.JSONDecodeError as first_error:
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start >= 0 and end > start:
            try:
                value = json.loads(stripped[start : end + 1])
                return (
                    (value, "removed non-JSON wrapper text")
                    if isinstance(value, dict)
                    else (None, str(first_error))
                )
            except json.JSONDecodeError:
                pass
        return None, str(first_error)


EVALUATOR_ONLY_FIELDS = {
    "sample_id",
    "ground_truth",
    "malware_type",
    "malice_type",
    "dataset_category",
    "repository_path",
    "source_path",
    "source_tree_sha256",
    "campaign_id",
    "split",
    "published_at",
    "dataset_source",
    "negative_type",
    "zip_password",
    "datadog_path",
}


def model_visible_record(record: dict, location: str) -> dict:
    """Remove evaluator-only fields and reject labels that would leak into the prompt."""

    def find_leaks(value: object, path: str) -> list[str]:
        if isinstance(value, dict):
            found = [f"{path}.{key}" for key in value if key in EVALUATOR_ONLY_FIELDS]
            return found + [
                leak for key, child in value.items() for leak in find_leaks(child, f"{path}.{key}")
            ]
        if isinstance(value, list):
            return [
                leak
                for index, child in enumerate(value)
                for leak in find_leaks(child, f"{path}[{index}]")
            ]
        return []

    leaks = find_leaks(record, location)
    allowed_join_key = f"{location}.sample_id"
    leaks = [leak for leak in leaks if leak != allowed_join_key]
    if leaks:
        raise ValueError(f"model-visible metadata leakage: {sorted(leaks)}")
    return {key: value for key, value in record.items() if key != "sample_id"}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate prepared package evidence with a local model."
    )
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prompt", type=Path, default=PROMPT_ROOT / "static_analysis_v2.txt")
    parser.add_argument(
        "--policy",
        type=Path,
        action="append",
        help="Repeatable trusted policy text prepended to the prompt.",
    )
    parser.add_argument("--base-url", default="http://127.0.0.1:8080")
    parser.add_argument("--model", default="cybersec-assistant-3b-q8_0")
    parser.add_argument("--api-key-file", type=Path, default=RUNTIME_ROOT / "llama-api-key.txt")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-tokens", type=int, default=1000)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--schema-mode", choices=("v2", "v3-evidence-id"), default="v2")
    parser.add_argument("--top-logprobs", type=int, default=8)
    parser.add_argument("--disable-logprobs", action="store_true")
    parser.add_argument(
        "--sample-id",
        action="append",
        dest="sample_ids",
        help="Evaluate only this sample ID; repeat for multiple samples.",
    )
    args = parser.parse_args()
    base_url = require_loopback(args.base_url)
    api_key = (
        read_text_with_retry(args.api_key_file).strip() if args.api_key_file.is_file() else None
    )
    template = read_text_with_retry(args.prompt)
    if args.policy:
        policy_text = "\n\n".join(read_text_with_retry(path).rstrip() for path in args.policy)
        template = policy_text + "\n\n" + template
    placeholder = "{{PACKAGE_EVIDENCE}}"
    if template.count(placeholder) != 1:
        raise SystemExit("prompt must contain exactly one {{PACKAGE_EVIDENCE}} placeholder")
    if not 3 <= args.top_logprobs <= 20:
        raise SystemExit("--top-logprobs must be between 3 and 20")
    if args.output.exists():
        raise SystemExit(f"refusing to overwrite existing output: {args.output}")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    prompt_sha256 = hashlib.sha256(template.encode("utf-8")).hexdigest()
    completed = 0
    requested_ids = set(args.sample_ids or [])
    seen_ids = set()
    source_text = read_text_with_retry(args.input)
    with args.output.open("x", encoding="utf-8", newline="\n") as destination:
        for line_number, line in enumerate(source_text.splitlines(), 1):
            if not line.strip():
                continue
            record = json.loads(line)
            sample_id = record.get("sample_id")
            if requested_ids and sample_id not in requested_ids:
                continue
            seen_ids.add(sample_id)
            # sample_id is an evaluator-only join key. Pilot IDs can contain
            # corpus hints such as "benign" or "datadog", so never expose it
            # to the model as package evidence.
            visible_record = model_visible_record(record, f"input line {line_number}")
            evidence = (
                json.dumps(visible_record, ensure_ascii=False, separators=(",", ":"))
                if args.schema_mode == "v3-evidence-id"
                else json.dumps(visible_record, ensure_ascii=False, indent=2)
            )
            trusted_prompt = template.replace(
                placeholder, "<UNTRUSTED_EVIDENCE_IS_PROVIDED_IN_THE_USER_MESSAGE>"
            )
            user_prompt = (
                "<UNTRUSTED_PACKAGE_EVIDENCE>\n" + evidence + "\n</UNTRUSTED_PACKAGE_EVIDENCE>"
            )
            payload = {
                "model": args.model,
                "messages": [
                    {"role": "system", "content": trusted_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": args.temperature,
                "seed": args.seed,
                "max_tokens": args.max_tokens,
                "stream": False,
                "response_format": {
                    "type": "json_object",
                    "schema": response_schema_for_record(record, args.schema_mode),
                },
            }
            if not args.disable_logprobs:
                payload.update({"logprobs": True, "top_logprobs": args.top_logprobs})
            result = {
                "schema_version": "1.0",
                "sample_id": record.get("sample_id"),
                "model": args.model,
                "prompt_sha256": prompt_sha256,
                "input_characters": len(trusted_prompt) + len(user_prompt),
                "fixed_prompt_characters": len(trusted_prompt),
                "dynamic_input_characters": len(user_prompt),
                "settings": {
                    "temperature": args.temperature,
                    "seed": args.seed,
                    "max_tokens": args.max_tokens,
                    "schema_mode": args.schema_mode,
                    "logprobs_requested": not args.disable_logprobs,
                    "top_logprobs": args.top_logprobs,
                    "prompt_cache_layout": "fixed_system_then_dynamic_user",
                },
            }
            try:
                response, elapsed = post_json(
                    base_url + "/v1/chat/completions", payload, args.timeout, api_key
                )
                choice = response["choices"][0]
                content = choice["message"]["content"]
                parsed, parse_note = parse_json_object(content)
                probability = score_verdict_logprobs(
                    (choice.get("logprobs") or {}).get("content")
                    if isinstance(choice.get("logprobs"), dict)
                    else None
                )
                result.update(
                    {
                        "elapsed_seconds": round(elapsed, 6),
                        "usage": response.get("usage"),
                        "raw_response": content,
                        "parsed_response": parsed,
                        "parse_note": parse_note,
                        "finish_reason": choice.get("finish_reason"),
                        "probability_score": probability.model_dump(),
                        "error": None,
                    }
                )
            except (
                urllib.error.URLError,
                TimeoutError,
                KeyError,
                IndexError,
                TypeError,
                ValueError,
            ) as exc:
                result.update({"elapsed_seconds": None, "parsed_response": None, "error": str(exc)})
            destination.write(json.dumps(result, ensure_ascii=False) + "\n")
            destination.flush()
            completed += 1
    missing_ids = sorted(requested_ids - seen_ids)
    if missing_ids:
        raise ValueError(f"requested sample IDs were not found: {missing_ids}")
    print(
        json.dumps(
            {
                "completed": completed,
                "requested_sample_ids": sorted(requested_ids),
                "output": str(args.output),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
