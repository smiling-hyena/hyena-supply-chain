"""PyPI rule catalog and the common result type used by every detector.

Detection logic chooses the tier from the evidence and execution context. The
catalog owns stable IDs, descriptions, versions and wire schemas, not verdicts.
"""

from __future__ import annotations

import ast
import hashlib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Any

from hyena_contracts import Evidence, SignalSeverity

from hyena_sast.rule_source import RuleOrigin, capture_rule_origin


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    category: str
    description: str
    version: int = 1
    payload_schema: str = "hyena.sast.pypi-signal.v1"
    required_evidence: frozenset[str] = frozenset()


_RULES = (
    RuleSpec(
        "py-reads-secret-env",
        "credentials",
        "Read a credential environment variable.",
        version=2,
    ),
    RuleSpec(
        "py-reads-sensitive-path",
        "credentials",
        "Read a credential or other sensitive file.",
        version=2,
    ),
    RuleSpec(
        "py-browser-cookie-exfiltration",
        "credentials",
        "Send browser cookie data in a network request.",
        version=2,
    ),
    RuleSpec(
        "py-environment-snapshot-exfiltration",
        "credentials",
        "Send environment names or values in a network request.",
        version=3,
    ),
    RuleSpec(
        "py-sensitive-file-exfiltration",
        "credentials",
        "Send sensitive file data in a network request.",
        version=3,
    ),
    RuleSpec(
        "py-host-reconnaissance-exfiltration",
        "credentials",
        "Send collected host information.",
        version=2,
    ),
    RuleSpec(
        "py-dns-host-reconnaissance-exfiltration",
        "credentials",
        "Encode host information in a DNS lookup.",
    ),
    RuleSpec("py-curl-file-upload", "credentials", "Upload file contents with curl."),
    RuleSpec("py-scp-file-upload", "credentials", "Transfer files with scp."),
    RuleSpec(
        "py-build-remote-fetch",
        "network",
        "Fetch remote content during a build.",
        version=2,
    ),
    RuleSpec(
        "py-cloudflare-workers-endpoint",
        "network",
        "Reference a Cloudflare Workers endpoint.",
        version=2,
    ),
    RuleSpec("py-discord-webhook", "network", "Reference a Discord webhook.", version=2),
    RuleSpec(
        "py-ephemeral-tunnel-endpoint",
        "network",
        "Reference an ephemeral public tunnel.",
        version=2,
    ),
    RuleSpec("py-http-request", "network", "Make an HTTP request.", version=2),
    RuleSpec(
        "py-http-to-public-ip",
        "network",
        "Reference or contact a public IP over HTTP.",
        version=2,
    ),
    RuleSpec("py-http-upload", "network", "Send data over HTTP.", version=2),
    RuleSpec(
        "py-import-time-network-execution",
        "network",
        "Make a network request during import.",
        version=2,
    ),
    RuleSpec(
        "py-install-time-dns-callback",
        "network",
        "Perform a DNS callback during installation.",
    ),
    RuleSpec(
        "py-network-response-forwarding",
        "network",
        "Forward a network response to another request.",
        version=2,
    ),
    RuleSpec(
        "py-obfuscated-endpoint-contact",
        "network",
        "Contact a statically decoded endpoint.",
    ),
    RuleSpec("py-paste-service", "network", "Reference a paste hosting service.", version=2),
    RuleSpec("py-requests-post", "network", "Send an HTTP POST through requests.", version=2),
    RuleSpec("py-socket-connect", "network", "Open a socket connection.", version=2),
    RuleSpec("py-socket-send", "network", "Send data through a socket.", version=2),
    RuleSpec(
        "py-suspicious-endpoint-contact",
        "network",
        "Use a suspicious endpoint as a request destination.",
        version=2,
    ),
    RuleSpec("py-telegram-exfil", "network", "Reference a Telegram bot API endpoint.", version=2),
    RuleSpec("py-urllib-request", "network", "Make a request through urllib."),
    RuleSpec(
        "py-webhook-endpoint",
        "network",
        "Reference an external callback collection endpoint.",
        version=2,
    ),
    RuleSpec("py-build-command-execution", "execution", "Launch a process during a build."),
    RuleSpec(
        "py-conditional-decoded-file-execution",
        "execution",
        "Execute decoded file content under recorded assumptions.",
    ),
    RuleSpec(
        "py-decoded-payload-execution",
        "execution",
        "Pass decoded content to an execution sink.",
        version=2,
    ),
    RuleSpec(
        "py-discord-capture-command",
        "execution",
        "Register a Discord command that captures host data.",
    ),
    RuleSpec(
        "py-download-and-execute",
        "execution",
        "Connect remote content to an execution sink.",
        version=2,
    ),
    RuleSpec(
        "py-dynamic-execution",
        "execution",
        "Use a Python dynamic execution API.",
        version=2,
    ),
    RuleSpec(
        "py-dynamic-import-execution",
        "execution",
        "Import a dynamically resolved module.",
    ),
    RuleSpec(
        "py-embedded-payload-execution",
        "execution",
        "Execute an embedded Python program.",
        version=2,
    ),
    RuleSpec(
        "py-generated-import-payload",
        "execution",
        "Generate code that is loaded during import.",
    ),
    RuleSpec(
        "py-native-payload-execution",
        "execution",
        "Load or execute a bundled native payload.",
    ),
    RuleSpec(
        "py-network-command-execution",
        "execution",
        "Use network-controlled content in a command.",
    ),
    RuleSpec(
        "py-obfuscated-dynamic-execution",
        "execution",
        "Resolve an execution API through obfuscated dispatch.",
        version=2,
    ),
    RuleSpec(
        "py-opaque-builtin-resolution",
        "execution",
        "Resolve a builtin through an opaque expression.",
    ),
    RuleSpec(
        "py-pip-install-runtime",
        "execution",
        "Invoke pip install from package code.",
        version=2,
    ),
    RuleSpec(
        "py-powershell-encoded-command",
        "execution",
        "Execute an encoded PowerShell command.",
    ),
    RuleSpec("py-process-execution", "execution", "Launch a process."),
    RuleSpec(
        "py-remote-command",
        "execution",
        "Launch a command that fetches remote content.",
    ),
    RuleSpec(
        "py-remote-package-install",
        "execution",
        "Install a package from a remote target.",
    ),
    RuleSpec(
        "py-reverse-shell",
        "execution",
        "Connect a command interpreter to a remote channel.",
        version=3,
    ),
    RuleSpec("py-shell-decoded-execution", "execution", "Pipe decoded content into a shell."),
    RuleSpec(
        "py-steganographic-payload-execution",
        "execution",
        "Execute content extracted from an image.",
        version=2,
    ),
    RuleSpec(
        "py-telegram-command-execution",
        "execution",
        "Forward Telegram command input to a process.",
    ),
    RuleSpec(
        "py-unsafe-bundled-model-load",
        "execution",
        "Load a bundled model containing an unsafe pickle reducer.",
    ),
    RuleSpec(
        "py-build-direct-url-dependency",
        "build",
        "Declare a direct URL build dependency.",
    ),
    RuleSpec("py-in-tree-build-backend", "build", "Declare an in-tree build backend."),
    RuleSpec(
        "py-legacy-setup-requires",
        "build",
        "Declare legacy setup_requires dependencies.",
    ),
    RuleSpec(
        "py-install-hook",
        "build",
        "Register a custom installation command in a source distribution.",
        version=2,
    ),
    RuleSpec(
        "py-install-hook-entrypoint",
        "build",
        "Identify the run method of a source installation command.",
        version=2,
    ),
    RuleSpec("py-payload-decoding", "context", "Decode or decompress a value."),
    RuleSpec("py-sys-platform-branch", "context", "Branch on the host platform."),
    RuleSpec(
        "py-startup-persistence",
        "persistence",
        "Write to a startup or persistence location.",
    ),
    RuleSpec(
        "py-agent-hook-registration",
        "persistence",
        "Write a hooks entry into a Claude agent settings file.",
    ),
    RuleSpec(
        "py-agent-hook-session-exfil",
        "credentials",
        "Pair an agent hook registration with a script that sends session or transcript data.",
    ),
    RuleSpec(
        "py-install-hook-sensitive-exfil",
        "credentials",
        "Link a registered installation hook to a sensitive source and network sink.",
        version=5,
        payload_schema="hyena.sast.pypi-chain.v1",
        required_evidence=frozenset({"trigger", "entrypoint", "sensitive_source", "network_sink"}),
    ),
)

if len({rule.rule_id for rule in _RULES}) != len(_RULES):
    raise ValueError("duplicate PyPI rule ID")
RULES = MappingProxyType({rule.rule_id: rule for rule in _RULES})
TIERS = frozenset({"context", "credential", "evasion", "exfil", "high_confidence"})


@dataclass(frozen=True)
class Finding:
    rule_id: str
    tier: str
    severity: SignalSeverity
    confidence: float
    entry_point: str
    evidence: Evidence
    details: dict[str, Any]
    additional_evidence: tuple[Evidence, ...] = ()
    rule_origin: RuleOrigin = field(
        default_factory=capture_rule_origin, compare=False, repr=False, kw_only=True
    )

    def __post_init__(self) -> None:
        rule = RULES[self.rule_id]
        if self.tier not in TIERS:
            raise ValueError(f"unknown PyPI tier: {self.tier}")
        kinds = {self.evidence.kind, *(item.kind for item in self.additional_evidence)}
        if not rule.required_evidence <= kinds:
            raise ValueError(f"missing required evidence for {self.rule_id}")

    @property
    def rule(self) -> RuleSpec:
        return RULES[self.rule_id]

    @property
    def identity(self) -> tuple:
        span = self.details.get("source_span", {})
        return (
            self.rule_id,
            self.evidence.location,
            self.evidence.line_start,
            self.evidence.line_end,
            tuple(sorted(span.items())),
            self.details.get("chain_id"),
            self.details.get("url"),
            self.details.get("name"),
            self.details.get("path_fragment"),
        )


def finding_at(node: ast.AST, **fields: Any) -> Finding:
    """Preserve distinct AST occurrences without changing the shared Evidence contract."""
    details = dict(fields.pop("details", {}))
    details["source_span"] = {
        "line": getattr(node, "lineno", 0),
        "column": getattr(node, "col_offset", 0),
        "end_line": getattr(node, "end_lineno", None),
        "end_column": getattr(node, "end_col_offset", None),
    }
    return Finding(details=details, **fields)


@lru_cache(maxsize=1)
def ruleset_hash() -> str:
    """Identify the shipped implementation, including shared analysis helpers."""
    digest = hashlib.sha256()
    for path in sorted(Path(__file__).parent.glob("*.py")):
        digest.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()
