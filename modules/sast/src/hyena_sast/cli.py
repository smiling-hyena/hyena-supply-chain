from __future__ import annotations

import argparse
import json
from pathlib import Path

from hyena_contracts import PreparedArtifact
from hyena_contracts.io import dump_model, load_model

from hyena_sast.analyzer import analyze
from hyena_sast.pypi_rules import RULES
from hyena_sast.rule_source import export_rule_source


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SAST once against a PreparedArtifact")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="Analyze a prepared artifact")
    run.add_argument("--input", required=True, type=Path)
    run.add_argument("--output", required=True, type=Path)
    run.add_argument(
        "--include-rule-source-data",
        action="store_true",
        help="Embed analyzer source in the summary instead of only its digest",
    )
    source = commands.add_parser("rule-source", help="Export analyzer source once per digest")
    source.add_argument("--out", required=True, type=Path)
    catalog = commands.add_parser("rules", help="List registered PyPI detection rules")
    catalog.add_argument("--category", choices=sorted({rule.category for rule in RULES.values()}))
    args = parser.parse_args()
    if args.command == "rule-source":
        print(export_rule_source(args.out))
        return
    if args.command == "rules":
        print(
            json.dumps(
                [
                    {
                        "rule_id": rule.rule_id,
                        "category": rule.category,
                        "description": rule.description,
                        "version": rule.version,
                        "payload_schema": rule.payload_schema,
                        "required_evidence": sorted(rule.required_evidence),
                    }
                    for rule in sorted(RULES.values(), key=lambda rule: rule.rule_id)
                    if args.category is None or rule.category == args.category
                ],
                ensure_ascii=False,
                indent=2,
            )
        )
        return
    dump_model(
        args.output,
        analyze(
            load_model(args.input, PreparedArtifact),
            include_rule_source_data=args.include_rule_source_data,
        ),
    )


if __name__ == "__main__":
    main()
