"""Build the public SAST catalog from repository ASTs without importing analyzers."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "modules/sast/src/hyena_sast"
OUTPUT = ROOT / "apps/dashboard/assets/sast-catalog-data.js"
# The SAST layout: npm rules in npm_patterns/analyzer, PyPI rules in pypi and its
# pypi_* helpers (install hooks, file payloads, interprocedural flows).
FILES = (
    "npm_patterns.py",
    "analyzer.py",
    "npm_bundles.py",
    "pypi.py",
    "pypi_agent_hooks.py",
    "pypi_install_hooks.py",
    "pypi_file_payloads.py",
    "pypi_interprocedural_files.py",
    "pypi_function_bindings.py",
    "pypi_build_scripts.py",
    "registry_history.py",
)
# PyPI `Finding(rule_id, tier, severity, ...)` is also built positionally.
_POSITIONAL_FINDING = ("rule_id", "tier", "severity")
# Helpers that take the flag id first and always build the same tier and severity.
_FIXED_MAKERS = {("npm_bundles.py", "_make"): {"tier": "exfil", "severity": "high"}}
ID_PATTERN = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)+\Z")


def literals(node: ast.AST | None, constants: dict[str, ast.AST]) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.Attribute):
        return [node.attr.lower()]
    if isinstance(node, ast.IfExp):
        return literals(node.body, constants) + literals(node.orelse, constants)
    if isinstance(node, ast.Name) and node.id in constants:
        return literals(constants[node.id], {})
    return []


def build_catalog() -> dict:
    rules: dict[str, dict] = {}
    digest = hashlib.sha256()
    for filename in FILES:
        path = SOURCE / filename
        source = path.read_text(encoding="utf-8")
        digest.update(filename.encode() + b"\0" + source.encode())
        tree = ast.parse(source)
        constants: dict[str, ast.AST] = {
            node.targets[0].id: node.value
            for node in tree.body
            if isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Constant)
        }

        def record(
            ids: list[str],
            node: ast.Call | ast.Assign,
            fields: dict[str, ast.AST],
            filename: str = filename,
            constants: dict[str, ast.AST] = constants,
        ) -> None:
            for rule_id in ids:
                if not ID_PATTERN.fullmatch(rule_id):
                    continue
                if rule_id == "sast-summary":
                    continue  # A bundle total is not a detection or coverage rule.
                ecosystem = "pypi" if filename.startswith("pypi") else "npm"
                ecosystems = (
                    ["npm", "pypi"]
                    if rule_id in {"typosquat-name", "registry-history", "sast-scan-skipped"}
                    else [ecosystem]
                )
                entry = rules.setdefault(
                    rule_id,
                    {
                        "id": rule_id,
                        "ecosystems": [],
                        "severities": [],
                        "tiers": [],
                        "descriptions": [],
                        "sources": [],
                    },
                )
                for key, values in (
                    ("ecosystems", ecosystems),
                    ("severities", literals(fields.get("severity"), constants)),
                    ("tiers", literals(fields.get("tier"), constants)),
                    ("descriptions", literals(fields.get("description"), constants)),
                ):
                    entry[key] = sorted(set(entry[key]) | set(values))
                origin = {"file": filename, "line": node.lineno}
                if origin not in entry["sources"]:
                    entry["sources"].append(origin)

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fields: dict[str, ast.AST] = {
                    kw.arg: kw.value for kw in node.keywords if kw.arg is not None
                }
                name = node.func.id if isinstance(node.func, ast.Name) else ""
                if name == "Finding" and filename.startswith("pypi"):
                    for field, value in zip(_POSITIONAL_FINDING, node.args, strict=False):
                        fields.setdefault(field, value)
                maker = _FIXED_MAKERS.get((filename, name))
                if maker is not None and node.args:
                    fields.setdefault("flag_id", node.args[0])
                    for field, value in maker.items():
                        fields.setdefault(field, ast.Constant(value))
                key = (
                    "id"
                    if name == "Pattern"
                    else next(
                        (key for key in ("rule_id", "flag_id", "signal_type") if key in fields), ""
                    )
                )
                if key:
                    record(literals(fields.get(key), constants), node, fields)
            # URL rules choose their IDs before constructing a Finding. Keep both branches.
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple):
                        for target_item, value in zip(target.elts, node.value.elts, strict=False):
                            if isinstance(target_item, ast.Name) and target_item.id == "rule_id":
                                record(literals(value, constants), node, {})
                    elif isinstance(target, ast.Name) and target.id == "rule_id":
                        record(literals(node.value, constants), node, {})
    return {
        "sourceDigest": digest.hexdigest(),
        "rules": sorted(rules.values(), key=lambda r: r["id"]),
    }


def render_catalog() -> str:
    data = json.dumps(build_catalog(), ensure_ascii=False, indent=2)
    return (
        "// Generated by scripts/build_sast_catalog.py; do not edit.\n"
        "window.HyenaSastCatalogData = " + data + ";\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="Fail if the checked-in catalog is stale"
    )
    args = parser.parse_args()
    generated = render_catalog()
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text(encoding="utf-8") != generated:
            raise SystemExit(
                "SAST catalog is stale: run uv run python scripts/build_sast_catalog.py"
            )
    else:
        OUTPUT.write_text(generated, encoding="utf-8")
        print(f"Wrote {len(build_catalog()['rules'])} rules to {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
