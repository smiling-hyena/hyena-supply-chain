"""SAST ecosystem dispatcher and npm install script analyzer.

``analyze`` looks at the ecosystem of the ``PreparedArtifact`` and routes it -- PyPI to ``pypi.py``,
npm to this file. Either way it emits a common ``SignalBundle``.

The npm side does not confirm a verdict; it only assigns a "priority for passing to the next stage" -- even clearly malicious code
stays at a mid-range score under static heuristics, and the final verdict comes from the LLM.
"""

from __future__ import annotations

import codecs
import hashlib
import ipaddress
import json
import math
import os
import posixpath
import re
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from enum import Enum, StrEnum
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname
from uuid import UUID, uuid4

from hyena_contracts import (
    Ecosystem,
    Evidence,
    PreparedArtifact,
    ProducerInfo,
    SignalBundle,
    SignalEnvelope,
    SignalSeverity,
    StageOutcome,
)

from hyena_sast import npm_runtime, npm_vocabulary
from hyena_sast.bundles import bundle_evidence
from hyena_sast.code_context import add_code_context
from hyena_sast.first_party import (
    npm_declared_domains,
    pypi_declared_domains,
    read_pypi_metadata,
    telemetry_evidence,
)
from hyena_sast.guards import guard_context
from hyena_sast.npm_attack_phases import CHAIN_PHASE_THRESHOLD, phases_for, sort_phases
from hyena_sast.npm_build_resolver import (
    BuildFile,
    blank_gyp_comments,
    has_implicit_node_gyp,
    normalize_static_escapes,
    resolve_build_script_targets,
    resolve_node_gyp_files,
)
from hyena_sast.npm_bundles import (
    BUNDLE_FLAG_IDS,
    BUNDLE_RULES_VERSION,
    bundle_findings,
    command_bundle_finding,
)
from hyena_sast.npm_entry_resolver import (
    DEFAULT_ENTRY_DEPTH,
    EntryFile,
    ResolutionState,
    resolve_entry_files,
    resolve_from_files,
)
from hyena_sast.npm_jsast import Flow
from hyena_sast.npm_lexer import (
    eval_payload_spans,
    mask_message_args,
    mask_ranges,
    mask_spans,
)
from hyena_sast.npm_manifest import (
    CALVER_MAJOR_RANGE,
    GYP_SCRIPT_KEY,
    VERSION_OUTLIER_MAJOR,
    ManifestError,
    bundled_binary_hooks,
    extract_gyp_commands,
    extract_install_scripts,
    load_package_json,
    missing_hook_targets,
    version_is_outlier,
)
from hyena_sast.npm_observations import (
    OBSERVATION_DESCRIPTIONS,
    may_observe,
    observations,
)
from hyena_sast.npm_patterns import (
    BroadCandidate,
    PatternHit,
    SignalTier,
    collector_command_grade,
    obfuscation_extent,
    patterns_config_hash,
    scan_content_for_candidates,
    scan_content_for_patterns,
    select_pattern_hits,
)
from hyena_sast.npm_script_resolver import (
    SCRIPT_EXTENSIONS,
    extract_file_refs_from_code,
    resolve_script_targets,
)
from hyena_sast.pypi import Finding as PypiFinding
from hyena_sast.pypi import scan_pypi
from hyena_sast.pypi_rules import ruleset_hash
from hyena_sast.registry_history import registry_history_signal
from hyena_sast.rule_source import (
    RuleOrigin,
    attach_rule_source,
    capture_rule_origin,
    capture_rule_source,
    origin_payload,
)
from hyena_sast.source_text import (
    decode_source,
    decodes_as_utf8,
    nul_is_dense,
    source_encoding,
)
from hyena_sast.source_text import utf16_encoding as _utf16_encoding
from hyena_sast.typosquat import TyposquatMatch, typosquat_match

# Pin source bytes when the analyzer module is loaded, before processing packages.
_RULE_SOURCE_SNAPSHOT = capture_rule_source()

ANALYZER_VERSION = "0.3.0"
PRODUCER_NAME = "hyena-sast"

# The producer used by the PyPI analyzer. On the npm side `_producer()` builds it by adding
# `config_hash` to this. Having a separate producer per ecosystem is something to clean
# up (a follow-up item for the PR).
PRODUCER = ProducerInfo(name=PRODUCER_NAME, version="0.1.0")

# The payload_schema notation follows the PyPI analyzer (`hyena.sast.pypi-signal.v1`):
# dot separated, ecosystem-specific payloads carry an ecosystem prefix, and
# ecosystem-shared ones are written without a prefix.
PATTERN_PAYLOAD_SCHEMA = "hyena.sast.npm-pattern-hit.v1"
FLOW_PAYLOAD_SCHEMA = "hyena.sast.npm-data-flow.v1"
LIFECYCLE_PAYLOAD_SCHEMA = "hyena.sast.npm-lifecycle-trigger.v1"
# A **fact taken from the manifest**, not a code match. The version anomaly is the first case.
# If it were emitted as a lifecycle trigger, the next stage would misread it as "a hook exists".
MANIFEST_PAYLOAD_SCHEMA = "hyena.sast.npm-manifest-anomaly.v1"
SUMMARY_PAYLOAD_SCHEMA = "hyena.sast.npm-summary.v1"
# Shared across ecosystems. Uses the same string as the PyPI side, so DAST can handle both the
# same way.
SKIPPED_PAYLOAD_SCHEMA = "hyena.sast.scan-skipped.v1"
# Shared across ecosystems: the package's own declared domains and opt-out telemetry.
FIRST_PARTY_PAYLOAD_SCHEMA = "hyena.sast.first-party.v1"
FIRST_PARTY_SIGNAL_TYPE = "declared-first-party"
ECOSYSTEM = "npm"

# Flag ids that come from a **path other than a pattern**. They are not in `PATTERNS`, so
# building the rule list from patterns alone would drop them -- asking "did this scan
# have that rule?" would get the answer no (for example `ip-dependency-spec`).
NON_PATTERN_FLAG_IDS = (
    "ip-dependency-spec",
    "dependency-nonregistry-url",
    "file-native-binary-mislabeled",
    "manifest-bundles-npmrc",
    "manifest-bundles-pm-config",
    "install-lifecycle-trigger",
    "manifest-version-outlier",
    "manifest-shell-package",
    "manifest-missing-hook-target",
    "manifest-hook-runs-bundled-binary",
    "credential-flows-to-network",
    "sensitive-file-flows-to-network",
    "decoded-payload-flows-to-exec",
    "network-call-dynamic-destination",
    "network-call-relative-destination",
    "reads-document-cookie",
    "browser-form-access",
    "browser-form-exfil",
    "self-modifying-module",
    "writes-other-package-file",
    "byte-array-string-assembly",
    "runtime-silent-package-install",
    "remote-fetch-to-hidden-file",
    "hardcoded-key-decrypt-to-file",
    "request-credential-fields-to-network",
    # The three below are monorepo-specific signals produced from the manifest alone.
    "implausible-version",
    "typosquat-name",
    "dependency-only-delivery",
    # Dependency provenance shape: manifest facts (scored=False).
    "dependency-git-unpinned",
    "dependency-self-name-nonregistry",
    "dependency-known-name-other-owner",
    # Signals that bundle ingredient signals (`npm_bundles`). They only appear in
    # post-processing.
    *BUNDLE_FLAG_IDS,
)

# Paths of bundled or compiled output. These are **a mixture with dependencies, not the
# package's own code**. A bundle inlines dependency code wholesale, so
# its behavior ends up attributed to the package, and minification structurally triggers the
# obfuscation rules.
# GuardDog attaches `path_exclude="dist/*,build/*,vendor/*,node_modules/*"` to each rule.
_BUILD_PATH = re.compile(r"(^|/)(dist|build|lib|out|bundle|bundled|vendor|node_modules)/")


def is_build_output(rel_path: str) -> bool:
    return bool(_BUILD_PATH.search(rel_path.replace("\\", "/")))


# How to treat build output. **The default is the existing behavior (keep)**, so verdicts are not
# changed arbitrarily.
# keep      same as before
# downgrade lower the signals from build output to context (the evidence stays but cannot promote
# on its own)
# skip      do not read build output at all if there is even one non-build source
BUILD_POLICIES = ("keep", "downgrade", "skip")

MANIFEST_LOCATION = "package.json"
# The entry_point of code reached from a package entry (main/bin/exports), not from an install
# hook.
# It goes in the same slot as the hook name, so downstream must be able to tell the two apart.
RUNTIME_ENTRY_POINT = "runtime"

# The weight a tier carries in a decision. It is a structural value that comes from the tier
# design, not a value taken from external statistics.
TIER_PRIORITY: dict[SignalTier, float] = {
    SignalTier.HIGH_CONFIDENCE: 1.0,
    SignalTier.EXFIL: 0.9,
    SignalTier.CREDENTIAL: 0.6,
    SignalTier.EVASION: 0.5,
    SignalTier.CONTEXT: 0.15,
}

# Evidence snippets are capped to reduce the tokens passed to the LLM stage.
SNIPPET_MAX = 160
# Only lifecycle triggers get a larger cap. The next stage reads "which file does the hook
# call" from this string, so if the target file name is cut off, the chain breaks.
TRIGGER_SNIPPET_MAX = 320

# Read limit. A file over it is not read and is recorded in `skipped`, and when anything is
# skipped the package is not cut off as benign (decide_verdict). In other words, what was "not
# looked at" is passed on to the next stage.
#
# This value is a policy decision. Few packages hit the limit, so the value is
# headroom, not a measured gain.
DEFAULT_MAX_FILE_BYTES = 100 * 1024 * 1024
# If it is smaller than the per-file limit, the total is hit first and the per-file limit loses
# its meaning.
# Keep it at the same value as the expansion guard DD_MAX_PKG.
DEFAULT_MAX_TOTAL_BYTES = 512 * 1024 * 1024

# A package-wide first pass so that files not reachable from the entry point are not missed.
# Instead of running tree-sitter on every file, only executable text formats are skimmed with
# a lexer/regex, and only small JS files with a hit go up to AST/flow verification.
DEFAULT_BROAD_SCAN = True
# Follows `require` from the files the install hook points at. Even if the broad scan
# reads the same file, its entry_point is 'broad', so the install-context weighting is lost there.
DEFAULT_HOOK_BFS = True

# Files whose content is binary are not read as text. The split is made by **content**, not by
# extension --
# an extension list becomes a hard-coded list that keeps leaking as ecosystems grow.
# ── Shell packages ───────────────────────────────────────────────────────────
# Packages with effectively no code. Dependency confusion and name squatting **need no payload**
# --
# the attacker publishes to the public registry under a name that imitates an internal scope and
# receives installs that were misdirected, so there is no code to look at. Such packages are very
# small overall.
#
# **Content alone cannot tell them apart from legitimate name reservations.** Real npm also has
# legitimate packages whose published output is small. What separates them is the **registry
# history** -- a malicious shell
# mostly has only one version or a creation date equal to the last-modified date, whereas a
# legitimate package that looks
# equally empty by content has several versions and is actively maintained.
#
# Using only content conditions would catch many legitimate packages too. A condition on the
# number of registry versions is added to separate them.
SHELL_MAX_TOTAL_BYTES = 2048
SHELL_MAX_REGISTRY_VERSIONS = 2

DEFAULT_BINARY_SKIP = True
# Type declarations such as `.d.ts` are not executed. They are left out of the package-wide
# targets.
DEFAULT_BROAD_SKIP_TYPE_DECLS = True

_TYPE_DECL_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")
# Binary check: if there is a NUL near the start or the share of non-printable bytes is high, it
# is not code.
_BINARY_SNIFF_BYTES = 8192
_BINARY_NONPRINT_RATIO = 0.30
_PRINTABLE = bytes(range(0x20, 0x7F)) + b"\t\n\r\f\v\b\x1b"


def looks_shell_package(package_dir: Path) -> bool:
    """Whether the package has no real content. Looks only at total size and whether a README exists.

    Raising a verdict on this alone, without registry history, would also catch squatted
    benign names. The verdict uses it only when the caller also passes
    `registry_version_count`.
    """

    total = 0
    has_readme = False
    for path in package_dir.rglob("*"):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            total += path.stat().st_size
        except OSError:
            continue
        if path.name.lower().startswith("readme"):
            has_readme = True
        if total > SHELL_MAX_TOTAL_BYTES:
            return False
    return not has_readme


def native_magic(path: Path) -> str | None:
    """Whether the first 4 bytes are a native executable magic number. Returns which one."""
    try:
        with path.open("rb") as handle:
            head = handle.read(4)
    except OSError:
        return None
    for magic, kind in _NATIVE_MAGIC.items():
        if head.startswith(magic):
            return kind
    return None


def looks_binary(path: Path) -> bool:
    """Looks at the first 8 KiB to decide whether the content is binary. If it cannot read the file, it answers no (fail-open)."""

    try:
        with path.open("rb") as handle:
            head = handle.read(_BINARY_SNIFF_BYTES)
    except OSError:
        return False
    if not head:
        return False
    if _utf16_encoding(head) or source_encoding(head) == "utf-32":
        return False
    if b"\x00" in head:
        return True
    if decodes_as_utf8(head):
        controls = sum(byte < 128 and byte not in _PRINTABLE for byte in head)
        return controls / len(head) > _BINARY_NONPRINT_RATIO
    nonprint = sum(1 for byte in head if byte not in _PRINTABLE)
    return nonprint / len(head) > _BINARY_NONPRINT_RATIO


DEFAULT_BROAD_CHUNK_BYTES = 2 * 1024 * 1024
# The largest `within` of any pattern is 2,000 characters. Overlapping by 16KiB, which covers
# UTF-8
# multibyte characters and long tokens, keeps most compound rules from being cut at a chunk
# boundary.
DEFAULT_BROAD_OVERLAP_CHARS = 16 * 1024
BROAD_SCAN_ENTRY_POINT = "broad"
# Test files not reachable from an entry point or install hook. The verdict context is the same as
# broad; rule signals are lowered.
DEVELOPMENT_ENTRY_POINT = "development"
_PACKAGE_WIDE_ENTRY_POINTS = (BROAD_SCAN_ENTRY_POINT, DEVELOPMENT_ENTRY_POINT)
_OUTSIDE_INSTALL_ENTRY_POINTS = (RUNTIME_ENTRY_POINT, *_PACKAGE_WIDE_ENTRY_POINTS)
# Documentation, examples and fixtures are not run by a hook or an entry either. A shell
# example in `docs/` or a fixture under `fixtures/` can carry the exfiltration shapes
# (`$(...)` next to curl, `nslookup`) without being run.
_TEST_DIRECTORIES = frozenset(
    {
        "test", "tests", "__tests__", "spec", "specs", "__mocks__",
        "docs", "doc", "documentation", "example", "examples", "fixtures", "__fixtures__",
        "testdata",
    }
)  # fmt: skip
_TEST_FILE_NAME = re.compile(
    r"^test_|\.(?:test|spec)\.[^.]+$|^(?:readme|changelog|history|contributing)(?:\.[^.]+)?$",
    re.IGNORECASE,
)


# Documents and JSON data are read, not run. Reached from an entry or the package-wide
# scan, the install lines and webhook examples they carry would grade benign packages
# malicious. A file a hook names (`node setup.json`) is scanned
# with the hook's entry and is untouched;
# so is package.json, which the manifest rules read.
_READ_NOT_RUN_SUFFIXES = (".md", ".markdown", ".mdx", ".rst", ".txt")


def _file_name(rel_path: str) -> str:
    return rel_path.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _is_read_not_run(rel_path: str) -> bool:
    return _file_name(rel_path).endswith(_READ_NOT_RUN_SUFFIXES)


def _is_json_data(rel_path: str) -> bool:
    name = _file_name(rel_path)
    return name.endswith(".json") and name != "package.json"


def is_test_path(rel_path: str) -> bool:
    """Whether this is a test file path: under `test/`, `tests/`, `__tests__/` or `spec/`, `test_*`, `*.test.*` or `*.spec.*`."""

    parts = rel_path.replace("\\", "/").split("/")
    return bool(set(parts[:-1]) & _TEST_DIRECTORIES) or bool(_TEST_FILE_NAME.search(parts[-1]))


_BROAD_TEXT_SUFFIXES = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".jsx",
        ".ts",
        ".mts",
        ".cts",
        ".tsx",
        ".sh",
        ".bash",
        ".zsh",
        ".fish",
        ".ps1",
        ".bat",
        ".cmd",
        ".py",
        ".json",
        ".gyp",
        ".html",
        ".htm",
        ".coffee",
        ".vue",
        ".svelte",
    }
)


class FindingContext(StrEnum):
    """The context the signal came from. The verdict is split by this value, not by the entry point name."""

    # Code reachable from hooks that run at registry install time (preinstall, install,
    # postinstall, binding.gyp)
    INSTALL = "install"
    # Code reachable from the `prepare` hook: counts as install context for promotion, not for
    # confirmation
    PREPARE = "prepare"
    # Signals that come from package.json or the file list, not from code
    MANIFEST = "manifest"
    # Code reachable from a package entry (main, bin, exports)
    RUNTIME = "runtime"
    # Code not reachable from any entry point (package-wide)
    BROAD = "broad"


# Package entry kinds. The `via` of a file reached from an entry starts with one of these names.
_ENTRY_KINDS = ("main", "bin", "exports")


def finding_context(entry_point: str | None) -> FindingContext:
    if entry_point == RUNTIME_ENTRY_POINT:
        return FindingContext.RUNTIME
    if entry_point in _PACKAGE_WIDE_ENTRY_POINTS:
        return FindingContext.BROAD
    if entry_point in _NON_CONFIRMING_HOOKS:
        return FindingContext.PREPARE
    if entry_point is None or entry_point in _DEPENDENCY_FIELDS:
        return FindingContext.MANIFEST
    return FindingContext.INSTALL


@dataclass(frozen=True, slots=True)
class NpmFinding:
    flag_id: str
    tier: SignalTier
    severity: SignalSeverity
    confidence: float
    description: str
    location: str
    line: int
    snippet: str
    entry_point: str | None = None
    via: str | None = None
    column: int | None = None
    ioc: dict[str, str] | None = None
    mitre: tuple[str, ...] = ()
    # Explicitly declares which direction a signal is evidence for. "suspicion" is a signal
    # whose very existence
    # is grounds for suspicion (name squatting, nonsensical version, dependency with no code).
    # None means
    # no direction declared. The post-processing benign-confirmation rule refuses to
    # confirm if even one suspicion signal is cited -- this is meant to block, at the
    # signal-definition level, the
    # mistake of misreading the CONTEXT grade as "normal development context" and confirming
    # harmlessness (it happened repeatedly).
    polarity: str | None = None
    # Items that are "facts" rather than "matches", such as lifecycle triggers, are left out
    # of
    # score and tier aggregation. Otherwise every package score would be pushed up just
    # because
    # an install script exists.
    scored: bool = True
    # The value the next stage reads for payload meaning. If left empty it is chosen as
    # `scored`.
    # That only worked when the lifecycle trigger was the only unscored kind.
    payload_schema: str | None = None
    # Is this signal from bundle or compiled output? A mark that attribution is uncertain.
    build_output: bool = False
    # Neighbor lines that limit the line the signal fired on (`hyena_sast.guards`). It came
    # from a
    # false positive where the excerpt was one line, so the allow-list check on the next line
    # was
    # not visible and the signal read as "dumps the whole environment".
    # **It goes out as payload, not as the excerpt** -- because verdict rules build tags from
    # the excerpt string.
    guard_context: str | None = None
    rule_origin: RuleOrigin = field(
        default_factory=capture_rule_origin, compare=False, repr=False, kw_only=True
    )
    flow: dict[str, object] | None = None
    linked_sink: str | None = None
    linked_to: tuple[tuple[str, int], ...] = ()
    source_spans: tuple[tuple[int, int, int, int], ...] = ()
    destination: str | None = None
    arguments: str | None = None
    # View only (not model input -- `hyena_llm.semantic.VIEW_ONLY_PAYLOAD_FIELDS`): whether
    # flow analysis
    # was run on this file, and the line of the destination expression (only when known).
    flow_evaluated: bool | None = None
    destination_line: int | None = None
    # The tier the rule defined. It stays as is even on signals whose `tier` was lowered
    # because they sit outside install context.
    # Filled only for signals from regex rules. If empty, `tier` is the rule's tier.
    rule_tier: SignalTier | None = None
    # Classification of the string a word-list rule matched (`npm_vocabulary.py`): which
    # service it belongs to,
    # whether it is an environment variable name, a file path or a value embedded in code, and
    # its notation. For values embedded in code, only the prefix shape is kept.
    provider: str | None = None
    artifact_kind: str | None = None
    artifact: str | None = None
    # Whether the code at this location runs when the file is loaded (`npm_runtime.ExecAt`).
    # Filled only for signals in JS files.
    exec_at: str | None = None
    # The first and last line of the identifiers used for the obfuscation decision
    # (`obfuscated-identifiers`), and the lines
    # of network-call signals in the same file that fall inside that range. A later stage
    # combines the two.
    line_range: tuple[int, int] | None = None
    network_lines: tuple[int, ...] | None = None
    # The ingredient signals a bundle signal (`npm_bundles`) points to: (flag id, location,
    # line). Excerpts are not copied.
    bundle_of: tuple[tuple[str, str, int], ...] = ()

    @property
    def context(self) -> FindingContext:
        return finding_context(self.entry_point)

    @property
    def entry_kind(self) -> str:
        """How this signal's file was reached: main, exports, bin, hook, manifest, broad."""
        context = self.context
        if context is FindingContext.RUNTIME:
            first = (self.via or "").split(" → ", 1)[0]
            return first if first in _ENTRY_KINDS else FindingContext.RUNTIME.value
        if context in (FindingContext.INSTALL, FindingContext.PREPARE):
            return "hook"
        return context.value


@dataclass(slots=True)
class SastReport:
    package_id: str
    name: str
    version: str
    findings: list[NpmFinding] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)
    scanned_files: set[str] = field(default_factory=set)
    # coverage is kept separate from `scanned_files`. The existing set also contains virtual
    # locations such as `<inline:postinstall>`, so a ratio against all package files cannot be
    # computed.
    inventory_files: set[str] = field(default_factory=set)
    eligible_files: set[str] = field(default_factory=set)
    broad_scanned_files: set[str] = field(default_factory=set)
    deep_scanned_files: set[str] = field(default_factory=set)
    chunk_scanned_files: set[str] = field(default_factory=set)
    # Binary assets are not source. A binary file with a code extension is also
    # recorded in skipped, since its claimed source could not be analyzed.
    binary_files: set[str] = field(default_factory=set)
    text_extension_binary_files: set[str] = field(default_factory=set)
    # A file confirmed as bundler output, and the evidence for it
    # (`hyena_sast.bundles.bundle_evidence`).
    # The fact that the path is `dist/` differs from the fact that **the file contains a
    # bundler runtime helper** --
    # if the verdict side drops obfuscation evidence by looking at the path alone, real
    # payloads shipped in `dist/` get dropped along with it.
    bundled_files: dict[str, dict[str, object]] = field(default_factory=dict)
    # The package's own domains declared in its manifest, and the files that send opt-out-able
    # telemetry. Both are facts and neither promotes nor demotes -- the verdict policy decides
    # whether to use them as an exemption.
    declared_domains: dict[str, list[str]] = field(default_factory=dict)
    telemetry_files: list[dict[str, object]] = field(default_factory=list)
    scanned_bytes: int = 0
    has_install_script: bool = False
    # preinstall runs before the other hooks and unconditionally. The verdict looks at it
    # separately.
    has_preinstall: bool = False
    # The version major is abnormally large -- a trace of dependency confusion. It is a fact
    # that comes from
    # the manifest, not from code, so it sits in the same place as `has_preinstall`.
    version_outlier: bool = False
    missing_hook_target: bool = False
    # The install hook runs a bundled executable binary directly. Its contents cannot be seen
    # as text.
    hook_runs_bundled_binary: bool = False
    # Practically no code and a shallow registry history. True only when the collector passed
    # the history on.
    shell_package: bool = False
    # Whether the install context has a place where a credential source **reaches** a network
    # sink.
    # Flow signals are `scored=False`, so they are not in `scored_findings`. They are stored
    # separately as a fact.
    # `analyze_package_dir` fills this in after the scan finishes.
    credential_flow_in_install: bool = False
    # Whether any of those flows has a destination decoded from a value written in the code (a
    # hidden address). Filled in the same place.
    decoded_destination_flow_in_install: bool = False
    # Observations stay outside scored findings, but are exported in SignalBundle.
    decoded_exec_flows: list[NpmFinding] = field(default_factory=list)
    # Observations not yet emitted as bundles (computed module loads, executing file
    # contents). We decide whether to emit them after measuring how often they occur.
    unemitted_observations: list[NpmFinding] = field(default_factory=list)
    dependency_count: int = 0
    # Files not read because they hit the time cap (`time_budget_seconds`). **Kept distinct**
    # from `skipped` --
    # `skipped` is grounds for promotion, but these were not read because the package is
    # large, so they do not raise the verdict.
    time_budget_seconds: float | None = None
    deadline: float | None = None
    time_budget_unscanned: list[str] = field(default_factory=list)

    # Resolver diagnostics are local report data, not verdict inputs or a new
    # SignalBundle schema. One state bounds reads across all hooks and entries.
    resolution: ResolutionState = field(default_factory=ResolutionState, kw_only=True)
    # Index of files that import a file in the same package. Used to follow one hop when a
    # data-position value is exported. Not a verdict input.
    module_importers: ModuleImporterIndex | None = field(
        default=None, kw_only=True, repr=False, compare=False
    )

    @property
    def scored_findings(self) -> list[NpmFinding]:
        return [finding for finding in self.findings if finding.scored]

    @property
    def weak_evidence(self) -> bool:
        """Could not hand over a verdict, but **are there signals still worth looking at?**

        A good share of false negatives are "a signal fired but fell short of the threshold". Lowering the threshold broadly makes
        benign false positives jump. Instead, **without changing the verdict, only a marker** is added
        to create a channel that hands the package to the second-stage decision (LLM or AST).

        ⚠️ This property **does not affect** `verdict`. That keeps verdict results
        comparable with earlier ones. It also does not go out in the contract (`verdict_hint`).

        ## Why the condition is this narrow

        If it were "any signal at all", a good share of benign npm packages would be caught.
        The second-stage decision is made by a local LLM, so the constraint is not cost but **throughput**, and if many benign
        packages are caught the pipeline clogs. The narrower the condition, the lower the benign occurrence rate:
        signal ≥1 → signal ≥2 → non-context ≥2 → **install hook + signal ≥2**.

        The last combination has the lowest benign occurrence rate. Benign packages almost never use install hooks,
        so the hook itself works as a strong prefilter.

        ⚠️ The gain is **the upper bound if the second-stage decision gets everything right**. The actual gain is
        reduced by its accuracy.
        """
        return (
            self.verdict == "benign"
            and self.has_install_script
            and len({finding.flag_id for finding in self.scored_findings}) >= 2
        )

    @property
    def verdict(self) -> str:
        """The verdict of this report. **When you ask for a verdict, ask here.**

        Calling `decide_verdict` directly can leave out arguments the verdict uses. For example, when a
        new argument is added and the caller does not pass it, the old verdict logic keeps deciding.
        Callers of this property do not need to follow when arguments are added.
        """
        return decide_verdict(
            self.scored_findings,
            self.skipped,
            has_preinstall=self.has_preinstall,
            version_outlier=self.version_outlier,
            shell_package=self.shell_package,
            missing_hook_target=self.missing_hook_target,
            hook_runs_bundled_binary=self.hook_runs_bundled_binary,
            credential_flow_in_install=self.credential_flow_in_install,
            decoded_destination_flow_in_install=self.decoded_destination_flow_in_install,
        )

    @property
    def verdict_reasons(self) -> list[str]:
        """Names of all rules that support this verdict (in rule table order). Empty if benign."""
        return verdict_reasons(
            self.scored_findings,
            self.skipped,
            has_preinstall=self.has_preinstall,
            version_outlier=self.version_outlier,
            shell_package=self.shell_package,
            missing_hook_target=self.missing_hook_target,
            hook_runs_bundled_binary=self.hook_runs_bundled_binary,
            credential_flow_in_install=self.credential_flow_in_install,
            decoded_destination_flow_in_install=self.decoded_destination_flow_in_install,
        )


def _format_size(size: int) -> str:
    if size >= 1024 * 1024:
        return f"{size / 1024 / 1024:.1f}MB"
    if size >= 1024:
        return f"{size / 1024:.1f}KB"
    return f"{size}B"


def covered_phases(findings: list[NpmFinding]) -> list[str]:
    """Attack stages the signals span together.

    It looks at **how far the chain continued**, not at individual behaviors. A benign package does not touch several stages at once
    through code reachable from a hook (mostly 0 stages).
    """

    phases: set[str] = set()
    for finding in findings:
        # Signals from outside install (phase 2) are not put into a chain. A chain means
        # "this much
        # followed in sequence during install", and if it is widened to the whole package,
        # ordinary library code
        # routinely spans the three stages of reconnaissance, execution and C2.
        if finding.entry_point in _OUTSIDE_INSTALL_ENTRY_POINTS:
            continue
        phases |= phases_for(finding.mitre)
    return sort_phases(phases)


def count_tiers(findings: list[NpmFinding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.tier.value] = counts.get(finding.tier.value, 0) + 1
    return counts


_FINGERPRINT_CONSTANT_TYPES = (
    set,
    frozenset,
    dict,
    tuple,
    list,
    str,
    int,
    float,
    bool,
    re.Pattern,
)


def verdict_config_hash() -> str:
    """Fingerprint of the **verdict logic**. `patterns_config_hash` covers only the rule list.

    Two are needed because changing only `decide_verdict`, without touching any rule, changes
    the result (for example, adding a version-anomaly promotion). If only the pattern hash
    were recorded, such a change would carry the same fingerprint in the measurements, and
    results from different verdict logic could be mixed in one file without being caught.

    The code bytes go into it, so the fingerprint also changes when the Python version
    changes. A mismatch in that direction shows up as "different", which is the safe direction.
    """

    def canonical(value: Any) -> str:
        # The repr of a set changes element order with hash randomization, so it is
        # printed sorted.
        if isinstance(value, (set, frozenset)):
            return "{" + ",".join(sorted(canonical(v) for v in value)) + "}"
        if isinstance(value, dict):
            items = sorted(f"{canonical(k)}:{canonical(v)}" for k, v in value.items())
            return "{" + ",".join(items) + "}"
        if isinstance(value, (tuple, list)):
            return "(" + ",".join(canonical(v) for v in value) + ")"
        if isinstance(value, re.Pattern):
            return f"re({value.pattern!r},{value.flags})"
        if isinstance(value, VerdictGate):
            return f"gate({value.name!r},{value.verdict!r},{value.fires.__qualname__})"
        return repr(value)

    def fingerprint(code: Any) -> tuple:
        # If a nested code object (generator, comprehension) is printed with repr, a
        # memory address gets in
        # and **the fingerprint differs on every call.** Descend into the code bytes
        # instead.
        return (
            code.co_code,
            tuple(
                fingerprint(const) if hasattr(const, "co_code") else canonical(const)
                for const in code.co_consts
            ),
            code.co_names,
        )

    def names_used(code: Any) -> set[str]:
        names = set(code.co_names)
        for const in code.co_consts:
            if hasattr(const, "co_code"):
                names |= names_used(const)
        return names

    # Follows the functions that the verdict function calls and includes all of them, because
    # changing only a helper
    # changes the verdict. Module constants that those functions reference are included too.
    # If an attribute name
    # happens to match a global and pulls in extra items, the error falls on the "different"
    # side, which is safe.
    weak_evidence_getter = SastReport.weak_evidence.fget
    if (
        weak_evidence_getter is None
    ):  # Cannot happen given how the property is constructed, but the type contract declares it Optional.
        raise RuntimeError("SastReport.weak_evidence has no getter")
    # `weak_evidence` does not change the verdict but is **a value recorded in the result
    # file**. If it is
    # left out of the hash, a change to the condition still passes the resume guard and two
    # conditions get mixed in one file.
    pending: list[Any] = [
        decide_verdict,
        verdict_reasons,
        weak_evidence_getter,
        *(gate.fires for gate in VERDICT_GATES),
    ]
    functions: dict[str, Any] = {}
    constants: dict[str, str] = {}
    while pending:
        function = pending.pop()
        key = f"{function.__module__}.{function.__qualname__}"
        if key in functions:
            continue
        functions[key] = function
        scope = function.__globals__
        for name in sorted(names_used(function.__code__)):
            if name not in scope:
                continue
            value = scope[name]
            label = f"{function.__module__}.{name}"
            if isinstance(value, type(function)):
                pending.append(value)
            elif isinstance(value, type) and issubclass(value, Enum):
                constants[label] = canonical([member.value for member in value])
            elif isinstance(value, _FINGERPRINT_CONSTANT_TYPES):
                constants[label] = canonical(value)

    digest = hashlib.sha256()
    for key in sorted(functions):
        digest.update(key.encode())
        digest.update(repr(fingerprint(functions[key].__code__)).encode())
    for key in sorted(constants):
        digest.update(f"{key}={constants[key]}".encode())
    digest.update(
        repr(
            (
                CHAIN_PHASE_THRESHOLD,
                sorted((tier.value, weight) for tier, weight in TIER_PRIORITY.items()),
                VERSION_OUTLIER_MAJOR,
                CALVER_MAJOR_RANGE,
                sorted(sorted(c) for c in ESCALATING_COMBOS),
                sorted(SOLO_ESCALATING_CONTEXT),
                (SHELL_MAX_TOTAL_BYTES, SHELL_MAX_REGISTRY_VERSIONS),
                ESCALATION_SCORE_THRESHOLD,
                CREDENTIAL_FLOW_FLAG,
                (
                    _EVIDENCE_TIER_WEIGHT,
                    _EVIDENCE_CONTEXT_WEIGHT,
                    _EVIDENCE_BROAD_FACTOR,
                    _EVIDENCE_OUTSIDE_CONTEXT_FACTOR,
                ),
                sorted(_EVIDENCE_WEIGHT_OVERRIDES.items()),
                ANALYZER_VERSION,
            )
        ).encode()
    )
    return digest.hexdigest()[:16]


# ── Combination promotion ──────────────────────────────────────────────────
# Even `context` signals that cannot promote on their own are almost never seen in benign packages
# in **certain combinations**.
# Lowering the bar broadly (relaxing the chain threshold) makes benign false positives jump, so it
# is not used.
# So only "narrow combinations that are common in malicious packages and rare in benign ones" are
# chosen.
#
# ⚠️ When you add combinations, re-measure the cost over **the whole adopted set**. Raising
# several rules
# that each have a low benign occurrence rate together can greatly increase false positives in sum
# -- they hit different packages.
ESCALATING_COMBOS: tuple[frozenset[str], ...] = (
    # Dynamic execution + host recon. Benign packages rarely do both together.
    frozenset({"eval-dynamic", "reads-system-info"}),
)

# A `context` rule that promotes on its own. A dependency pointing at a **raw IP** is rare in the
# benign
# ecosystem.
SOLO_ESCALATING_CONTEXT = frozenset(
    {
        "ip-dependency-spec",
        # The occurrence rate on the benign side is extremely low and much higher on the
        # malicious side.
        "dependency-nonregistry-url",
        # The occurrence rate on the benign side is extremely low. Prepares for the npm 12
        # bypass.
        "manifest-bundles-npmrc",
        # A mismatch between extension and content has no reason to exist in a legitimate
        # distribution.
        "file-native-binary-mislabeled",
    }
)

# ── Evidence-volume gate ────────────────────────────────────────────────────
# Before **discarding** a package that passed none of the tier gates above, look at it once more
# by evidence volume.
#
# ## Why this is needed
# The pipeline is `SAST → promotion → DAST·LLM`. A promoted false positive is removed by the next
# stage, but
# **a malicious package cut off as benign is never looked at again.** So the threshold here is set
# not by
# "how much does it reduce false positives" but by **"how much does it raise recall within the LLM
# budget"**.
#
# The lower the threshold, the higher both the promotion rate and recall, and past a certain point
# the gain gets small.
#
# It uses no rule names -- it looks only at the **nature of the signal (tier)** and **whether that
# code actually runs (context)**.
# It holds as is even when rules are added.
# ⚠️ This gate **deliberately reverses** the design principle that "`context` never raises a
# verdict on its own"
# (the original design principle). That principle was right when false positives and false
# negatives were weighed symmetrically. When the pipeline is
# `SAST → promotion → DAST·LLM`, a promoted false positive is removed by the next stage, but
# **a malicious package cut off as benign is never looked at again** -- an asymmetry.
# The lower the threshold, the higher both false positives and recall, and from some point the
# marginal exchange ratio collapses.
# The values below are used on the decision that a false negative costs more than a false
# positive.
# Setting it to `None` turns the gate off and restores the old behavior.
ESCALATION_SCORE_THRESHOLD: float | None = 2.0

# The discriminating tiers all get the same weight. Which tier is heavier is already expressed
# by the gate above, and ranking them again here would make the same judgment in two places.
_EVIDENCE_TIER_WEIGHT = 2.0
_EVIDENCE_CONTEXT_WEIGHT = 1.0
# Evidence from package-wide is counted as half. Code not reachable from the entry point is not
# guaranteed to actually run when the package is installed or imported.
_EVIDENCE_BROAD_FACTOR = 0.5

# How heavily to count `context` signals **outside the install context** (entry-point reach and
# package-wide = library body). 1.0 carries the same weight as one from an install hook.
#
# ⚠️ This value governs the promotion rate. Raising it raises the promotion rate a lot while the
# recall gain is small
# (the marginal exchange ratio is low). The rules that contribute most to promotion are behaviors
# that benign packages
# routinely do, such as `reads-env-vars`, `base64-decode` and `child-process-spawn`.
# **Choosing the value is a policy decision that depends on first fixing the volume the next stage
# (DAST·LLM) can handle.**
# The existing behavior is kept (1.0).
_EVIDENCE_OUTSIDE_CONTEXT_FACTOR = 1.0

# Per-rule evidence weight override. If absent, the tier default is used.
# **0.0 = keep it as evidence but do not count it at the gate.** The rule is not deleted --
# it still goes out to the next stage (DAST·LLM) and only stays out of the promotion decision.
#
# A tier is a role classification of "what role does it play in the decision", so it does not fit
# as a weight. Discriminating power is
# independent of role and differs greatly from rule to rule.
#
# This table must be re-measured **as a whole set**. Removing several individually harmless rules
# together can cut
# recall in sum (same reason as the ESCALATING_COMBOS comment).
_EVIDENCE_WEIGHT_OVERRIDES: dict[str, float] = {
    "fs-recursive-read": 0.0,
    "long-hex-literal": 0.0,
    "reads-ai-api-keys": 0.0,
    "public-github-push": 0.0,
    "reads-shell-history": 0.0,
    "long-base64-literal": 0.0,
    "eval-dynamic": 0.0,
    "reads-system-info": 0.0,
    "clipboard-access": 0.0,
    "dest-via-hostname-var": 0.0,
    "hex-decode": 0.0,
    "function-constructor": 0.0,
}


_INSTALL_CONTEXT_KEY = "<install>"


def _evidence_weight(finding: NpmFinding) -> float:
    override = _EVIDENCE_WEIGHT_OVERRIDES.get(finding.flag_id)
    if override is not None:
        weight = override
    else:
        weight = (
            _EVIDENCE_CONTEXT_WEIGHT
            if finding.tier is SignalTier.CONTEXT
            else _EVIDENCE_TIER_WEIGHT
        )
        if finding.tier is SignalTier.CONTEXT and not _is_install_context(finding):
            weight *= _EVIDENCE_OUTSIDE_CONTEXT_FACTOR
    if finding.entry_point in _PACKAGE_WIDE_ENTRY_POINTS:
        weight *= _EVIDENCE_BROAD_FACTOR
    return weight


def evidence_score(findings: list[NpmFinding]) -> float:
    """Amount of evidence. The same rule counts once per context, using its **heaviest** finding.

    There are three contexts: install stage, entry point (runtime), and package-wide (broad).
    Install hooks are not split from each other. A file is read once per path and only the
    first hook context is kept, so counting per hook would make the score depend on whether
    the same code is inline or in a file.
    The maximum is the representative value so that the score does not depend on input order.
    """

    best: dict[tuple[str, str], float] = {}
    for finding in findings:
        context = (
            _INSTALL_CONTEXT_KEY if _is_install_context(finding) else finding.entry_point or ""
        )
        key = (finding.flag_id, context)
        best[key] = max(best.get(key, 0.0), _evidence_weight(finding))
    return sum(best.values())


def _is_install_context(finding: NpmFinding) -> bool:
    """Whether this signal came from an install hook context.

    Looks at **which context** it is, not at whether `entry_point` is filled in. The entry
    point (runtime) and package-wide (broad) contexts are library bodies, where reading
    credentials is everyday behavior for benign packages such as the AWS SDK.
    """

    return finding.context not in (FindingContext.RUNTIME, FindingContext.BROAD)


# Agent hook to upload. A script in the package, pointed to by the file that registers the hook,
# reads the session input and
# makes a network call (`_agent_hook_upload_findings`).
AGENT_HOOK_UPLOAD_FLAG = "agent-hook-session-exfil"

# The family that touches agent configuration. **Legitimate tools do the act itself too** -- it is
# common in recent npm for
# MCP servers and agent integration tools to register hooks at install time.
# Example: a legitimate MCP server may register a `~/.claude` setting and a `UserPromptSubmit`
# hook in
# `postinstall` (legitimate tools with a consent step do so as well).
#
# **Promotion is left as it is; only confirmation is blocked.** Changing settings is different
# from taking data --
# this family is not grounds for confirmation by itself. If reading credentials and sending them
# out is also confirmed,
# that path (`_confirmed_credential_exfiltration`) confirms.
AGENT_CONFIG_FLAGS = frozenset(
    {
        "claude-agent-config-injection",
        "session-start-hook",
        # The hook-to-upload check does not look at whether the value read ends up in the
        # request either. A notification hook has the same shape.
        AGENT_HOOK_UPLOAD_FLAG,
    }
)


def _confirmed_high_confidence(findings: list[NpmFinding]) -> bool:
    """Whether a high-confidence signal outside the agent-config family runs during install **on its own**."""

    return any(
        finding.tier is SignalTier.HIGH_CONFIDENCE
        and finding.flag_id not in AGENT_CONFIG_FLAGS
        and _is_confirming_context(finding)
        for finding in findings
    )


def _confirmed_credential_exfiltration(
    findings: list[NpmFinding], *, credential_flow_in_install: bool
) -> bool:
    """Whether credential reading and exfiltration each run during install and are connected by a flow."""

    return (
        _tier_in_install_context(findings, SignalTier.CREDENTIAL)
        and _tier_in_install_context(findings, SignalTier.EXFIL)
        and credential_flow_in_install
    )


# `prepare` **does not run when a registry tarball is installed.** It runs only for git
# dependencies and
# for `npm install` in the package directory. Confirmation requires that it runs when a victim
# does `npm install <package>`,
# so a confirming verdict does not count it as install context.
#
# Examples: cookie import in the `prepare` hook of a browser-automation CLI (the tool's purpose)
# and the example URL in a scaffold
# template do not run at install.
#
# Promotion still treats it as install context -- if it is used as a git dependency it does run,
# so it is
# grounds for suspicion. What is blocked here is only **confirmation**.
_NON_CONFIRMING_HOOKS = ("prepare",)


def _is_confirming_context(finding: NpmFinding) -> bool:
    return finding.context in (FindingContext.INSTALL, FindingContext.MANIFEST)


def _tier_in_install_context(findings: list[NpmFinding], tier: SignalTier) -> bool:
    """**Did this tier's signal itself** arise in install context?

    Code not reached from an entry point has no guarantee of actually running when the package is installed or imported.
    **It is grounds for suspicion but not for confirmation** -- it is handed to the
    second-stage decision via `escalate_to_dast`. Detection itself is not lost, and only the precision of the fast-track goes up.

    ⚠️ It was first implemented as "is there **any** install-context signal", but then an unrelated
    `context` signal could raise a decisive signal from someone else's bundled code to a confirmation.
    Example: the release guard `process.env.AUTHORIZED` in a `prepare` hook is caught as
    `reads-env-vars`, and on that alone the `env-dump` in the bundled `debug` library and a connectivity-check
    `fetch("http://1.1.1.1")` could produce a confirming verdict.
    What has to be checked is **whether the signal that grounds the confirmation executes during install**.
    """

    return any(finding.tier is tier and _is_confirming_context(finding) for finding in findings)


@dataclass(frozen=True, slots=True)
class VerdictInputs:
    """The set of inputs the verdict rules look at. `findings` receives only signals that go into the score."""

    findings: list[NpmFinding]
    skipped: list[dict[str, str]]
    has_preinstall: bool = False
    version_outlier: bool = False
    shell_package: bool = False
    missing_hook_target: bool = False
    hook_runs_bundled_binary: bool = False
    # Whether, in install context, there is a flow where a credential source actually reaches
    # a network sink.
    # The caller computes it from flow signals with `scored=False` and passes it in.
    credential_flow_in_install: bool = False
    # Whether the destination of that flow is decoded from a value written in the code
    # (`destination_origin == "decoded"`).
    decoded_destination_flow_in_install: bool = False


@dataclass(frozen=True, slots=True)
class VerdictGate:
    """One row of the verdict rules: its name, the verdict it gives when it fires, and its condition."""

    name: str
    verdict: str
    fires: Callable[[VerdictInputs], bool]


def _gate_confirmed_high_confidence(inputs: VerdictInputs) -> bool:
    # Signals that are close to confirmation when they appear: worm self-propagation, reverse
    # shell, curl|bash and so on. They stand
    # alone even without a destination. The agent-config family is excluded here (see
    # `AGENT_CONFIG_FLAGS`).
    return _confirmed_high_confidence(inputs.findings)


def _gate_confirmed_credential_exfiltration(inputs: VerdictInputs) -> bool:
    # "Reads credentials + sends them somewhere" -- the classic exfiltration signature.
    # It is confirmed only if **both ends of the chain run during install**. If only one end
    # is in a hook and the other is bundled
    # code, there is no evidence the two are connected.
    # What this path claims is a single goal: **"read the credentials and send them out"**.
    # So the evidence must be an invariant of that goal as well -- **connection, not
    # coexistence.**
    # If it confirmed whenever two tiers were each merely in install context, it could confirm
    # even on "somewhere in the bundle
    # there is code that reads credentials, and somewhere else there is a destination".
    #
    # Requiring flow cuts false positives and leaves recall unchanged
    # (even when a confirmation is cancelled it drops to escalate and the detection is kept).
    #
    # The benign occurrence rate of install-context flow signals is low.
    return _confirmed_credential_exfiltration(
        inputs.findings, credential_flow_in_install=inputs.credential_flow_in_install
    )


def _gate_confirmed_credential_flow_to_decoded_destination(
    inputs: VerdictInputs,
) -> bool:
    # During install, a credential source goes to an **address hidden in the code**: the
    # receiving address is written as a hex or
    # base64 literal and decoded at run time. A normal install script has no reason to hide an
    # address so that it cannot
    # be read as text. So even when the domain-list rule (exfil tier) and the credential rule
    # (credential tier) cannot
    # match on the text, a single flow is enough to confirm.
    return inputs.decoded_destination_flow_in_install


# If the confirming evidence is outside the install context or there is no flow, it goes on to the
# second-stage decision.
def _gate_tier_high_confidence(inputs: VerdictInputs) -> bool:
    return bool(count_tiers(inputs.findings).get(SignalTier.HIGH_CONFIDENCE.value))


def _gate_tier_exfil(inputs: VerdictInputs) -> bool:
    return bool(count_tiers(inputs.findings).get(SignalTier.EXFIL.value))


def _gate_tier_evasion(inputs: VerdictInputs) -> bool:
    return bool(count_tiers(inputs.findings).get(SignalTier.EVASION.value))


def _gate_credential_in_install(inputs: VerdictInputs) -> bool:
    # If credential access happens in an install script context, that alone is worth passing
    # on.
    return any(
        finding.tier is SignalTier.CREDENTIAL and _is_install_context(finding)
        for finding in inputs.findings
    )


def _gate_attack_phase_chain(inputs: VerdictInputs) -> bool:
    # When different attack stages are seen together, it is a chain, not a sum of individual
    # behaviors.
    # A single `context` cannot promote, but it is a different story when reconnaissance,
    # execution and exfiltration appear together.
    # This is the axis evaluated by cutting by attack stage.
    #
    # If `preinstall` is present, the required number of stages is lowered by one. It is a
    # place that runs before the other hooks and
    # unconditionally, and the share of malicious packages with this hook is much higher than
    # benign.
    # But **it does not promote on mere presence** -- that would make the verdict a prior
    # rather than evidence,
    # and greatly increase the volume passed downstream (DAST·LLM).
    # Requiring even one piece of stage evidence makes the increase far smaller.
    threshold = CHAIN_PHASE_THRESHOLD - 1 if inputs.has_preinstall else CHAIN_PHASE_THRESHOLD
    return len(covered_phases(inputs.findings)) >= max(threshold, 1)


# Narrow combinations and single-rule promotion. Instead of raising `context` wholesale, only
# those with a low benign
# occurrence rate are named and raised.
def _gate_solo_context_flag(inputs: VerdictInputs) -> bool:
    return bool({finding.flag_id for finding in inputs.findings} & SOLO_ESCALATING_CONTEXT)


def _gate_shell_tcp_connect_in_install(inputs: VerdictInputs) -> bool:
    return any(
        finding.flag_id == "shell-tcp-connect" and _is_install_context(finding)
        for finding in inputs.findings
    )


def _gate_context_combo(inputs: VerdictInputs) -> bool:
    flags = {finding.flag_id for finding in inputs.findings}
    return any(combo <= flags for combo in ESCALATING_COMBOS)


def _gate_missing_hook_target(inputs: VerdictInputs) -> bool:
    # An install hook tries to run a file that is not in the package. As declared, the install
    # would fail,
    # so that hook is not explained by code inside the tarball -- there is a hook but no code
    # to look at.
    # It is a mismatch between the manifest and the file list, not code matching, so it is
    # separate from the tier rules above.
    #
    # It is not raised to `high_confidence`. It can also come from a publishing mistake
    # (benign packages
    # have this shape too).
    return inputs.missing_hook_target


def _gate_hook_runs_bundled_binary(inputs: VerdictInputs) -> bool:
    # The install hook runs a bundled executable binary directly, without an interpreter. What
    # is inside cannot
    # be seen as text, so it is passed to the second-stage decision **on shape alone**.
    # It is not confirmed -- we cannot rule out that a legitimate Windows-targeted package
    # does this.
    return inputs.hook_runs_bundled_binary


def _gate_version_outlier(inputs: VerdictInputs) -> bool:
    # A version with an unusually high major. The evidence comes from the manifest, not the
    # code, so it is separate from the tier rules above.
    #
    # It promotes on its own -- the benign occurrence rate is low enough and much higher on
    # the malicious side.
    #
    # It is not raised to `high_confidence`. There is no basis for confirming malice from the
    # version alone,
    # and some benign packages follow browser versions, like `128.0.0`.
    return inputs.version_outlier


def _gate_shell_package(inputs: VerdictInputs) -> bool:
    # No code and a shallow registry history -- the grounds are **how it exists**, not a
    # payload.
    # Running it in the next stage would show nothing. Send it to the path that looks at name
    # and account history.
    return inputs.shell_package


def _gate_scan_skipped(inputs: VerdictInputs) -> bool:
    # If any file could not be scanned, "no signal" cannot be read as safe.
    # It means there is a blind spot that was never analyzed, so the package is passed on
    # (this should be rare).
    return bool(inputs.skipped)


def _gate_evidence_score(inputs: VerdictInputs) -> bool:
    # Even if the package passed none of the gates above, it is passed on once this much
    # evidence has accumulated.
    # Anything cut off here never gets another look.
    return (
        ESCALATION_SCORE_THRESHOLD is not None
        and evidence_score(inputs.findings) >= ESCALATION_SCORE_THRESHOLD
    )


# Verdict rule table. **The first row that fires, from the top, gives the verdict** for the
# package.
#
# All confirm rows go **first**. If a promote row came first, one signal unrelated to confirmation
# (for example
# high-confidence in bundled code) would return early and hide a confirmation that is already
# satisfied: adding
# evidence would weaken the verdict.
VERDICT_GATES: tuple[VerdictGate, ...] = (
    VerdictGate(
        "confirmed-high-confidence", "high_confidence_malicious", _gate_confirmed_high_confidence
    ),
    VerdictGate(
        "confirmed-credential-exfiltration",
        "high_confidence_malicious",
        _gate_confirmed_credential_exfiltration,
    ),
    VerdictGate(
        "confirmed-credential-flow-to-decoded-destination",
        "high_confidence_malicious",
        _gate_confirmed_credential_flow_to_decoded_destination,
    ),
    VerdictGate("tier-high-confidence", "escalate_to_dast", _gate_tier_high_confidence),
    VerdictGate("tier-exfil", "escalate_to_dast", _gate_tier_exfil),
    VerdictGate("tier-evasion", "escalate_to_dast", _gate_tier_evasion),
    VerdictGate("credential-in-install", "escalate_to_dast", _gate_credential_in_install),
    VerdictGate("attack-phase-chain", "escalate_to_dast", _gate_attack_phase_chain),
    VerdictGate("solo-context-flag", "escalate_to_dast", _gate_solo_context_flag),
    VerdictGate(
        "shell-tcp-connect-in-install", "escalate_to_dast", _gate_shell_tcp_connect_in_install
    ),
    VerdictGate("context-combo", "escalate_to_dast", _gate_context_combo),
    VerdictGate("missing-hook-target", "escalate_to_dast", _gate_missing_hook_target),
    VerdictGate("hook-runs-bundled-binary", "escalate_to_dast", _gate_hook_runs_bundled_binary),
    VerdictGate("version-outlier", "escalate_to_dast", _gate_version_outlier),
    VerdictGate("shell-package", "escalate_to_dast", _gate_shell_package),
    VerdictGate("scan-skipped", "escalate_to_dast", _gate_scan_skipped),
    VerdictGate("evidence-score", "escalate_to_dast", _gate_evidence_score),
)


def verdict_reasons(
    findings: list[NpmFinding],
    skipped: list[dict[str, str]],
    *,
    has_preinstall: bool = False,
    version_outlier: bool = False,
    shell_package: bool = False,
    missing_hook_target: bool = False,
    hook_runs_bundled_binary: bool = False,
    credential_flow_in_install: bool = False,
    decoded_destination_flow_in_install: bool = False,
) -> list[str]:
    """Names of all verdict rules that fired, in rule table order. Empty means benign.

    `decide_verdict` returns only the verdict of the first row. This shows which rules
    support that verdict.
    """

    inputs = VerdictInputs(
        findings,
        skipped,
        has_preinstall=has_preinstall,
        version_outlier=version_outlier,
        shell_package=shell_package,
        missing_hook_target=missing_hook_target,
        hook_runs_bundled_binary=hook_runs_bundled_binary,
        credential_flow_in_install=credential_flow_in_install,
        decoded_destination_flow_in_install=decoded_destination_flow_in_install,
    )
    return [gate.name for gate in VERDICT_GATES if gate.fires(inputs)]


def decide_verdict(
    findings: list[NpmFinding],
    skipped: list[dict[str, str]],
    *,
    has_preinstall: bool = False,
    version_outlier: bool = False,
    shell_package: bool = False,
    missing_hook_target: bool = False,
    hook_runs_bundled_binary: bool = False,
    credential_flow_in_install: bool = False,
    decoded_destination_flow_in_install: bool = False,
) -> str:
    """Verdict decision -- the verdict of the first row in the rule table (`VERDICT_GATES`) to fire.

    Core principle: ``context`` never raises a verdict on its own. Recon and execution families are common even in benign
    packages, so using them as grounds for escalation would catch nearly every package
    and make the pipeline meaningless.
    """

    inputs = VerdictInputs(
        findings,
        skipped,
        has_preinstall=has_preinstall,
        version_outlier=version_outlier,
        shell_package=shell_package,
        missing_hook_target=missing_hook_target,
        hook_runs_bundled_binary=hook_runs_bundled_binary,
        credential_flow_in_install=credential_flow_in_install,
        decoded_destination_flow_in_install=decoded_destination_flow_in_install,
    )
    return next((gate.verdict for gate in VERDICT_GATES if gate.fires(inputs)), "benign")


def score_signals(findings: list[NpmFinding]) -> float:
    """Priority for handing over to the next stage, not the probability of being malicious."""

    if not findings:
        return 0.0

    best = max(TIER_PRIORITY[finding.tier] * finding.confidence for finding in findings)

    # When different kinds of signals are seen together, the priority is raised slightly
    # (corroboration).
    distinct_tiers = len({finding.tier for finding in findings})
    corroboration = min(0.1, (distinct_tiers - 1) * 0.04)

    # Rounding identical to JS's original Math.round(x * 100) / 100 (0.5 rounds up).
    # Python's round() rounds half to even, so results diverge at boundary values -- comparing
    # the two engines,
    # some differ as 0.08 versus 0.07.
    # (occurs in combinations that are exactly half, such as 0.15 tier x 0.5 confidence =
    # 0.075)
    return math.floor(min(1.0, best + corroboration) * 100 + 0.5) / 100


def _line_of(content: str, index: int) -> tuple[int, int]:
    upto = content[:index]
    lines = upto.split("\n")
    return len(lines), len(lines[-1]) + 1


_WORD_CHAR = re.compile(r"\w")


def _snippet_around(content: str, index: int, match_length: int, limit: int = SNIPPET_MAX) -> str:
    """Cut around the match -- **do not cut in the middle of an identifier.**

    Cutting by character count alone sends `process.env.AWS_SECRET_ACCESS_KEY` out as `KEY;`.
    The next stage reads this original fragment, so a truncated identifier blurs the evidence instead.

    Line boundaries come first, with an upper limit. A bundled or minified file has a single line of hundreds of thousands of characters,
    so taking it by line would ship it whole.
    """

    match_end = index + match_length
    line_start = content.rfind("\n", 0, index) + 1
    line_end = content.find("\n", match_end)
    if line_end == -1:
        line_end = len(content)

    # If the line is manageable, use the whole line -- a sentence is the most readable unit.
    if line_end - line_start <= limit:
        start, end = line_start, line_end
    else:
        start = max(line_start, index - 20)
        end = min(line_end, match_end + 60)
        # If the cut point falls inside an identifier, push it outside to keep the token.
        while start > line_start and _WORD_CHAR.match(content[start - 1]):
            start -= 1
        while end < line_end and _WORD_CHAR.match(content[end]):
            end += 1

    raw = " ".join(content[start:end].split())
    return f"{raw[:limit]}..." if len(raw) > limit else raw


def _finding_from_hit(
    hit: PatternHit,
    content: str,
    *,
    entry_point: str,
    location: str,
    via: str,
    line_override: int | None = None,
    whole_file: bool = True,
    javascript: bool | None = None,
) -> NpmFinding:
    """If `whole_file` is false, `content` is a chunk of the file: facts that need a syntax tree are not filled in."""

    index = hit.match.start()
    line, column = _line_of(content, index)
    pattern = hit.pattern
    matched = hit.match.group(0)
    arguments = None
    exec_at = None
    if javascript is None:
        javascript = _is_javascript_source(location, content if whole_file else None)
    if javascript:
        exec_at = (
            npm_runtime.execution_time(content, index).value
            if whole_file
            else npm_runtime.ExecAt.UNKNOWN.value
        )
    if pattern.id in {"function-constructor", "child-process-spawn"} and javascript:
        from hyena_sast.npm_jsast import execution_argument_kind

        arguments = execution_argument_kind(
            content, "function" if pattern.id == "function-constructor" else "child_process"
        )
    term = npm_vocabulary.classify(pattern.id, matched)
    tier, severity = pattern.tier, pattern.severity
    if pattern.keeps_grade_with is not None and not pattern.keeps_grade_with.search(
        mask_spans(content) if javascript else content
    ):
        tier, severity = SignalTier.CONTEXT, SignalSeverity.LOW
    lowered = hit.lowered
    if lowered:
        tier, severity = SignalTier.CONTEXT, SignalSeverity.LOW
    elif hit.grade is not None and hit.grade.severity is not None:
        severity = hit.grade.severity
    return NpmFinding(
        flag_id=pattern.id,
        rule_origin=pattern.rule_origin,
        tier=tier,
        severity=severity,
        # False positive risk differs per pattern, so use the value the pattern declares
        # rather than a fixed value.
        confidence=pattern.confidence,
        description=hit.grade.description if hit.grade else pattern.description,
        location=location,
        line=line_override if line_override is not None else line,
        column=column,
        snippet=_snippet_around(content, index, len(matched)),
        guard_context=guard_context(content, index),
        entry_point=entry_point,
        via=via,
        # Indicators for campaign correlation -- when unrelated packages use the same
        # value, it becomes a same-campaign signal.
        ioc={"type": pattern.ioc.value, "value": matched} if pattern.ioc else None,
        mitre=pattern.mitre,
        # A lowered hit is a mention inside data, so it does not count as promotion
        # evidence.
        scored=pattern.scored and not lowered,
        payload_schema=PATTERN_PAYLOAD_SCHEMA,
        arguments=arguments,
        rule_tier=pattern.tier,
        provider=term.provider if term else None,
        artifact_kind=term.kind if term else None,
        artifact=npm_vocabulary.artifact(term, matched) if term else None,
        exec_at=exec_at,
    )


_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")


def _is_javascript_path(location: str) -> bool:
    """Decides whether to turn on masking of comments and strings. Turning it on for a file that is not JS syntax breaks it."""
    return location.lower().endswith(_JS_SUFFIXES)


# Interpreter of a script without an extension. A `bin` file commonly starts with `#!/usr/bin/env
# node` and has no extension.
_NODE_INTERPRETERS = frozenset({"node", "nodejs", "bun", "deno", "tsx", "ts-node"})


def _has_node_shebang(content: str) -> bool:
    if not content.startswith("#!"):
        return False
    tokens = content.split("\n", 1)[0][2:].split()
    if tokens and tokens[0].rsplit("/", 1)[-1] == "env":
        # `env -S node --flags` and `env NODE_OPTIONS=... node`: the interpreter is what
        # follows the options and environment variables.
        tokens = [token for token in tokens[1:] if not token.startswith("-") and "=" not in token]
    return bool(tokens) and tokens[0].rsplit("/", 1)[-1] in _NODE_INTERPRETERS


def _is_javascript_source(location: str, content: str | None) -> bool:
    """Decide by extension; if there is none, by the shebang on the first line.

    sh and python shebangs are not treated as JS: comment masking would erase everything after `https://` and
    lose that file's signals. If `content` is a chunk, there is no first line, so the caller decides per file and passes it in.
    """
    if _is_javascript_path(location):
        return True
    if content is None or "." in location.rsplit("/", 1)[-1]:
        return False
    return _has_node_shebang(content)


# Upper limit of the importing-file index. Above it, the importing files are treated as unknown
# (data positions are not lowered).
_IMPORTER_INDEX_MAX_FILES = 3000
_IMPORTER_INDEX_MAX_BYTES = 64 * 1024 * 1024
_IMPORTER_MAX_FILE_BYTES = 4 * 1024 * 1024
_MODULE_SPECIFIER = re.compile(
    r"""(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s*|\bimport\s+)(['"])(\.{1,2}/[^'"\n]*|\.{1,2})\1"""
)
_MODULE_EXTENSIONS = (
    "",
    ".js",
    ".cjs",
    ".mjs",
    ".jsx",
    ".ts",
    ".cts",
    ".mts",
    ".tsx",
    ".json",
)


class ModuleImporterIndex:
    """Finds in reverse which files JS files in the package import by relative path. Built once, on the first query."""

    def __init__(self, package_files: list[tuple[str, Path]]) -> None:
        self._files = [
            (relative, path)
            for relative, path in package_files
            if relative.lower().endswith(_JS_SUFFIXES)
        ]
        self._built = False
        self._complete = True
        # Imported file -> [(content of the importing file, specifiers that file used)]
        self._importers: dict[str, list[tuple[str, frozenset[str]]]] = {}

    @staticmethod
    def _targets(importer: str, specifier: str) -> list[str]:
        base = posixpath.normpath(posixpath.join(posixpath.dirname(importer), specifier))
        out = [base + ext for ext in _MODULE_EXTENSIONS]
        out.extend(f"{base}/index{ext}" for ext in _MODULE_EXTENSIONS[1:])
        return out

    def _build(self) -> None:
        self._built = True
        if len(self._files) > _IMPORTER_INDEX_MAX_FILES:
            self._complete = False
            return
        total = 0
        found: dict[str, dict[str, set[str]]] = {}
        contents: dict[str, str] = {}
        for relative, path in self._files:
            try:
                size = path.stat().st_size
                total += size
                if total > _IMPORTER_INDEX_MAX_BYTES:
                    self._complete = False
                    return
                text = decode_source(path.read_bytes())
            except (OSError, UnicodeError):
                continue
            for match in _MODULE_SPECIFIER.finditer(text):
                specifier = match.group(2)
                for target in self._targets(relative, specifier):
                    found.setdefault(target, {}).setdefault(relative, set()).add(specifier)
                contents[relative] = text if size <= _IMPORTER_MAX_FILE_BYTES else ""
        self._importers = {
            target: [
                (contents[relative], frozenset(specifiers))
                for relative, specifiers in sorted(importers.items())
            ]
            for target, importers in found.items()
        }

    def importers_of(self, rel_path: str) -> list[tuple[str, frozenset[str]]] | None:
        """Files that import `rel_path`. None (unknown) if the index limit was exceeded or an importing file is over 4 MiB."""

        if not self._built:
            self._build()
        if not self._complete:
            return None
        items = self._importers.get(rel_path, [])
        # If a large file whose syntax tree cannot be built imports it, how it is used is
        # unknown.
        if any(not text for text, _ in items):
            return None
        return items


def _package_files(package_dir: Path) -> list[tuple[str, Path]]:
    """Lists the regular files in the package in a stable order. Does not follow directory symlinks."""

    files: list[tuple[str, Path]] = []
    for path in package_dir.rglob("*"):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(package_dir).as_posix()
        except (OSError, ValueError):
            continue
        files.append((relative, path))
    return sorted(files, key=lambda item: item[0])


def _is_broad_text_candidate(path: Path, rel_path: str) -> bool:
    """Whether this is an executable text format to apply regex/lexer scanning to.

    Scanning documents indiscriminately would raise example code to real behavior. Files with
    a known code or script extension, and extensionless files with a shebang, are scanned.
    package.json is excluded as a duplicate because it is already analyzed structurally and
    its install commands are scanned separately.
    """

    if rel_path == MANIFEST_LOCATION:
        return False
    lowered = rel_path.lower()
    if DEFAULT_BROAD_SKIP_TYPE_DECLS and lowered.endswith(_TYPE_DECL_SUFFIXES):
        # Type declarations are not executed. A substantial share of the files broad reads
        # were these, and
        # they contribute nothing to the verdict.
        return False
    suffix = path.suffix.lower()
    if suffix in _BROAD_TEXT_SUFFIXES:
        return True
    if suffix:
        return False
    try:
        head = path.open("rb").read(256)
    except OSError:
        return False
    return head.startswith(b"#!") and b"\x00" not in head


def _outside_install_finding(
    finding: NpmFinding, hit: PatternHit, *, build_policy: str
) -> NpmFinding:
    """Keeps ordinary library behavior in the runtime/broad context from being counted as an install attack."""

    if not hit.pattern.escalates_outside_install:
        finding = replace(finding, tier=SignalTier.CONTEXT, severity=SignalSeverity.LOW)
    if finding.entry_point == DEVELOPMENT_ENTRY_POINT:
        finding = replace(
            finding,
            tier=SignalTier.CONTEXT,
            severity=SignalSeverity.LOW,
            scored=False,
            description=f"{finding.description}: test file, docs, or example (not reachable from an entry point or install hook)",
        )
    if is_build_output(finding.location):
        finding = replace(finding, build_output=True)
        if build_policy == "downgrade":
            finding = replace(finding, tier=SignalTier.CONTEXT, severity=SignalSeverity.LOW)
    return finding


def _finding_for_context(
    hit: PatternHit,
    content: str,
    *,
    entry_point: str,
    location: str,
    via: str,
    build_policy: str,
    base_line: int = 1,
    whole_file: bool = True,
    javascript: bool | None = None,
) -> NpmFinding:
    finding = _finding_from_hit(
        hit,
        content,
        entry_point=entry_point,
        location=location,
        via=via,
        whole_file=whole_file,
        javascript=javascript,
    )
    if base_line != 1:
        finding = replace(finding, line=finding.line + base_line - 1)
    if hit.pattern.id == OBFUSCATION_FLAG:
        finding = _obfuscation_facts(finding, content, base_line=base_line)
    if entry_point in _OUTSIDE_INSTALL_ENTRY_POINTS:
        finding = _outside_install_finding(finding, hit, build_policy=build_policy)
    return finding


OBFUSCATION_FLAG = "obfuscated-identifiers"
# Traces of bundler output. Runtime and helper names are looked for in code (outside strings and
# comments); webpack banner words in comments.
# Banners and helpers sit near the start of the file. The source map comment is not treated as a
# trace, because tsc and babel emit it in every file too.
_BUNDLER_CODE_MARKS = (
    ("webpack", re.compile(r"\b__webpack_(?:require|modules)__\b|\bwebpackChunk\w*")),
    ("ncc", re.compile(r"\b__nccwpck_require__\b")),
    (
        "esbuild",
        re.compile(r"(?m)^var __(?:create|defProp|getOwnPropNames|commonJS|toESM|export) = "),
    ),
    ("rollup", re.compile(r"\b_interop(?:DefaultLegacy|NamespaceDefault)\b")),
)
_WEBPACK_BOOTSTRAP = re.compile(r"webpackBootstrap")
_BUNDLER_HEAD_CHARS = 65536
# Where bundler output ends: the export marker of an esbuild CJS bundle, the closing of the
# webpack bootstrap IIFE.
_BUNDLE_END = re.compile(
    r"(?m)^0 && \(module\.exports = \{[^{}]*\}\);?|^/\*{6}/ (?:\}\)\(\)|\]\)|\}\));?"
)
# A run of whitespace placed before obfuscated code on the same line. It pushes the code past the
# editor's horizontal scroll to hide it.
_LONG_BLANK_RUN = re.compile(r"[ \t]{101,}")


def _bundler_mark(content: str, *, head: bool = True) -> str | None:
    """Name of a bundler output trace. If `head` is false, this is a chunk and not the start of the file, so banners are not checked."""

    if not head:
        return None
    from hyena_sast.npm_lexer import mask_spans

    text = content[:_BUNDLER_HEAD_CHARS]
    no_comments = mask_spans(text)
    for match in _WEBPACK_BOOTSTRAP.finditer(text):
        if no_comments[match.start()] == " ":
            return "webpack"
    code = mask_spans(text, strings=True)
    for name, expression in _BUNDLER_CODE_MARKS:
        if expression.search(code):
            return name
    return None


def _outside_bundle(content: str, start: int) -> str | None:
    """The reason, if the obfuscation start is outside bundler output. If it comes after the bundle end marker, or follows a run of
    more than 100 whitespace characters on the same line, it is treated as appended code."""

    # Only the last marker in the file counts. webpack 4 closes the bootstrap function before
    # the module list.
    last_end = None
    for match in _BUNDLE_END.finditer(content):
        last_end = match.end()
    if last_end is not None and last_end <= start:
        return "Code appended after the bundle end marker"
    line_start = content.rfind("\n", 0, start) + 1
    if _LONG_BLANK_RUN.search(content, line_start, start):
        return "Code hidden after a long run of whitespace on the same line"
    return None


def _obfuscation_facts(finding: NpmFinding, content: str, *, base_line: int) -> NpmFinding:
    """Attach the identifier line range to `obfuscated-identifiers`, and lower it if the file is bundler output.

    Bundler output contains dependency code wholesale. We cannot tell whether the obfuscated part is the package's own code,
    so it stays with tier `context`, severity `low` and outside the score. If obfuscation starts outside the bundler output (after the bundle
    end marker, after a long run of whitespace), it is not lowered. If `content` is a chunk (`base_line` > 1),
    the banner is not checked.
    """

    extent = obfuscation_extent(content)
    description = finding.description
    line_range = None
    if extent is not None:
        line_range = (
            _line_of(content, extent[0])[0] + base_line - 1,
            _line_of(content, extent[1])[0] + base_line - 1,
        )
        description = f"{description} (identifier lines {line_range[0]}-{line_range[1]})"
    finding = replace(finding, line_range=line_range, description=description)
    mark = _bundler_mark(content, head=base_line == 1)
    if mark is None:
        return finding
    outside = _outside_bundle(content, extent[0]) if extent is not None else None
    if outside is not None:
        return replace(
            finding, description=f"{description}: bundler output ({mark}), but {outside}"
        )
    return replace(
        finding,
        tier=SignalTier.CONTEXT,
        severity=SignalSeverity.LOW,
        scored=False,
        description=f"{description}: inside bundler output ({mark}), a file mixed with dependency code",
    )


# A rule that claims an exfiltration destination from the domain alone. It uses its tier only when
# sensitive data flows to that address.
_DESTINATION_FLOW_FLAGS = frozenset({"cloudflare-workers-endpoint", "pastebin-domain"})
_SENSITIVE_FLOW_FLAGS = frozenset(
    {"credential-flows-to-network", "sensitive-file-flows-to-network"}
)


def _with_destination_flows(findings: list[NpmFinding]) -> list[NpmFinding]:
    """Set the tier of a domain signal from the destinations of sensitive-data flows in the same file and from the entry point.

    If the destination host of a credential or sensitive-file flow is that rule's domain, the tier is kept and noted in the description.
    If not, that is noted in the description, and only in files not reachable from an entry point or install hook (broad, development) the signal is lowered to tier
    `context`, severity `low` and outside the score. Install hook context and runtime entry point files keep their tier.
    """

    from hyena_sast.npm_patterns import PATTERNS

    words = {
        pattern.id: pattern.match
        for pattern in PATTERNS
        if pattern.id in _DESTINATION_FLOW_FLAGS and pattern.match is not None
    }
    hosts: dict[str, set[str]] = {}
    for finding in findings:
        host = (finding.flow or {}).get("destination_host")
        if finding.flag_id in _SENSITIVE_FLOW_FLAGS and isinstance(host, str) and host:
            hosts.setdefault(finding.location, set()).add(host.lower())
    result = []
    for finding in findings:
        expression = words.get(finding.flag_id)
        if expression is not None and finding.tier is not SignalTier.CONTEXT:
            if any(expression.search(host) for host in hosts.get(finding.location, ())):
                finding = replace(
                    finding,
                    description=f"{finding.description}: sensitive data flows to this address",
                )
            elif finding.entry_point not in _PACKAGE_WIDE_ENTRY_POINTS:
                finding = replace(
                    finding,
                    description=(
                        f"{finding.description}: no flow of sensitive data to this address was "
                        f"confirmed (grade kept because this is install hook or runtime entry "
                        f"point code)"
                    ),
                )
            else:
                finding = replace(
                    finding,
                    tier=SignalTier.CONTEXT,
                    severity=SignalSeverity.LOW,
                    scored=False,
                    description=(
                        f"{finding.description}: domain mentioned; no flow of sensitive data to"
                        f" this address was confirmed"
                    ),
                )
        result.append(finding)
    return result


def _with_network_in_range(findings: list[NpmFinding]) -> list[NpmFinding]:
    """Attach the lines of network-call signals in the same file that fall inside the obfuscated identifier line range."""

    calls: dict[str, set[int]] = {}
    for finding in findings:
        if finding.flag_id == "outbound-http-request":
            calls.setdefault(finding.location, set()).add(finding.line)
    result = []
    for finding in findings:
        if finding.flag_id == OBFUSCATION_FLAG and finding.line_range is not None:
            first, last = finding.line_range
            inside = tuple(
                sorted(line for line in calls.get(finding.location, ()) if first <= line <= last)
            )
            note = (
                f"{len(inside)} network calls in scope" if inside else "No network calls in scope"
            )
            finding = replace(
                finding,
                network_lines=inside,
                description=f"{finding.description}, {note}",
            )
        result.append(finding)
    return result


def _iter_utf8_chunks(
    path: Path,
    *,
    byte_limit: int,
    chunk_bytes: int,
    overlap_chars: int,
) -> Iterator[tuple[str, int, int]]:
    """Reads a Unicode file declared as UTF-8 or with a BOM in overlapping text chunks.

    Yields `(text, first line number, bytes newly read this time)`. The caller removes
    duplicate evidence per flag. It uses an incremental decoder so that multibyte characters
    are not cut at chunk boundaries.
    """

    carry = ""
    next_line = 1
    consumed = 0
    # NUL density is judged on the cumulative count for the file. A single chunk is small, so
    # one NUL character alone makes it look dense.
    nul_total = chars_total = 0
    with path.open("rb") as handle:
        prefix = handle.read(min(_BINARY_SNIFF_BYTES, byte_limit))
        encoding = source_encoding(prefix)
        decoder = codecs.getincrementaldecoder(encoding)(
            errors="replace" if encoding == "utf-8" else "strict"
        )
        while consumed < byte_limit:
            requested = min(chunk_bytes, byte_limit - consumed)
            raw, prefix = prefix[:requested], prefix[requested:]
            if len(raw) < requested:
                raw += handle.read(requested - len(raw))
            if not raw:
                break
            consumed += len(raw)
            decoded = decoder.decode(raw, final=consumed >= byte_limit or len(raw) < requested)
            nul_total += decoded.count("\0")
            chars_total += len(decoded)
            if nul_is_dense(nul_total, chars_total):
                raise UnicodeError("source contains NUL characters after decoding")
            decoded = decoded.replace("\0", " ")
            text = carry + decoded
            base_line = next_line - carry.count("\n")
            yield text, base_line, len(raw)
            next_line += decoded.count("\n")
            carry = text[-overlap_chars:] if overlap_chars else ""


def _record_skipped_once(report: SastReport, *, path: str, reason: str) -> None:
    if not any(
        item.get("path") == path and item.get("reason") == reason for item in report.skipped
    ):
        report.skipped.append({"path": path, "reason": reason})


def _record_bundle_evidence(
    report: SastReport, rel_path: str, content: str, *, javascript: bool
) -> None:
    """Records the file as a fact if there are bundler traces. Does not decide a verdict.

    Looks at JavaScript only, because bundler runtime helpers are only carried in JavaScript
    output. A file that is only minified and has no bundler traces is not recorded: a
    hand-obfuscated payload has the same shape, and telling the two apart is the purpose of
    this record.
    """

    if not javascript or rel_path in report.bundled_files:
        return
    evidence = bundle_evidence(content)
    if evidence.get("bundler") is None:
        return
    report.bundled_files[rel_path] = {**evidence, "build_path": is_build_output(rel_path)}


def _record_telemetry_evidence(report: SastReport, rel_path: str, content: str) -> None:
    """Records, as a fact, a file that sends telemetry that can be opted out of."""

    if any(item.get("location") == rel_path for item in report.telemetry_files):
        return
    evidence = telemetry_evidence(rel_path, content)
    if evidence is not None:
        report.telemetry_files.append(evidence)


def _scan_path(
    report: SastReport, path: Path, rel_path: str, *, entry_point: str, **scan: Any
) -> tuple[int, bool]:
    """`_scan_file_once` with the read-not-run rules around it.

    A document reached from an entry or the package-wide scan is graded like a test file. A JSON
    data file keeps what it names -- a collector address in a config is where code sends -- but a
    high-confidence command shape in it (a piped installer in a knowledge base) is text until code
    runs it, and that code carries its own signals.
    """

    outside_hooks = entry_point in (RUNTIME_ENTRY_POINT, BROAD_SCAN_ENTRY_POINT)
    if outside_hooks and _is_read_not_run(rel_path):
        entry_point = DEVELOPMENT_ENTRY_POINT
    start = len(report.findings)
    result = _scan_file_once(report, path, rel_path, entry_point=entry_point, **scan)
    if outside_hooks and _is_json_data(rel_path):
        for index in range(start, len(report.findings)):
            finding = report.findings[index]
            if finding.location == rel_path and finding.tier is SignalTier.HIGH_CONFIDENCE:
                report.findings[index] = replace(
                    finding, tier=SignalTier.CONTEXT, severity=SignalSeverity.LOW
                )
    return result


def _scan_file_once(
    report: SastReport,
    path: Path,
    rel_path: str,
    *,
    entry_point: str,
    via: str,
    scanned_bytes: int,
    max_file_bytes: int,
    max_total_bytes: int,
    build_policy: str,
    broad_only: bool,
    chunk_bytes: int,
    overlap_chars: int,
) -> tuple[int, bool]:
    """Scans one file. The return value is `(accumulated bytes, whether the total budget is used up)`."""

    report.eligible_files.add(rel_path)
    try:
        size = path.stat().st_size
    except OSError as error:
        _record_skipped_once(report, path=rel_path, reason=f"stat-failed: {error}")
        return scanned_bytes, False

    if DEFAULT_BINARY_SKIP and looks_binary(path):
        report.binary_files.add(rel_path)
        if path.suffix.lower() in _BROAD_TEXT_SUFFIXES:
            report.text_extension_binary_files.add(rel_path)
        # **The extension says text but the content is a native executable.** There is no
        # reason for this in a legitimate distribution.
        # Why it is caught here: this branch used to end with "it is not code, so it is
        # not read", so
        # a disguised binary silently disappeared (a false negative on native-executable
        # disguise).
        suffix = "." + rel_path.rsplit(".", 1)[-1].lower() if "." in rel_path else ""
        kind = native_magic(path) if suffix in _TEXT_EXTS else None
        if kind and not any(f.flag_id == "file-native-binary-mislabeled" for f in report.findings):
            report.findings.append(
                NpmFinding(
                    flag_id="file-native-binary-mislabeled",
                    tier=SignalTier.CONTEXT,
                    severity=SignalSeverity.HIGH,
                    confidence=0.9,
                    description=(
                        f"`{rel_path}` has a text extension but its content is a {kind} executable"
                    ),
                    location=rel_path,
                    line=1,
                    snippet=f"{rel_path} = {kind}",
                    entry_point=entry_point,
                    via=via,
                    mitre=("T1027",),
                )
            )
        return scanned_bytes, False

    remaining = max_total_bytes - scanned_bytes
    if remaining <= 0:
        _record_skipped_once(
            report,
            path=rel_path,
            reason=(
                f"scan-budget-exceeded: stopped after this point (cumulative "
                f"{_format_size(scanned_bytes)} / limit {_format_size(max_total_bytes)})"
            ),
        )
        return scanned_bytes, True

    # If the file is small and the total budget is enough, the existing precise path is used
    # as is. Broad
    # targets first look for candidates without an AST, and only JS with a hit is verified
    # again, to avoid unnecessary parsing.
    if size <= max_file_bytes and size <= remaining:
        try:
            content = decode_source(path.read_bytes())
        except (OSError, UnicodeError) as error:
            _record_skipped_once(report, path=rel_path, reason=f"read-failed: {error}")
            return scanned_bytes, False

        javascript = _is_javascript_source(rel_path, content)
        _record_bundle_evidence(report, rel_path, content, javascript=javascript)
        _record_telemetry_evidence(report, rel_path, content)
        candidates: list[BroadCandidate] = scan_content_for_candidates(
            content,
            javascript=javascript,
            filter_mode_guards=entry_point in _OUTSIDE_INSTALL_ENTRY_POINTS,
        )
        index = report.module_importers
        importers = (lambda: index.importers_of(rel_path)) if index is not None else None
        if broad_only:
            # The broad regex runs only once. If the first candidate is a
            # documentation string, the next cached
            # candidate is checked with the AST, so the whole rule is not rerun.
            hits = select_pattern_hits(
                content,
                candidates,
                javascript=javascript,
                verify_ast=javascript,
                # Files over 4MiB get a bounded parse around the candidates
                # instead of the whole tree.
                allow_partial_ast=True,
                importers=importers,
            )
            report.broad_scanned_files.add(rel_path)
        else:
            hits = select_pattern_hits(
                content,
                candidates,
                javascript=javascript,
                verify_ast=javascript,
                allow_partial_ast=True,
                importers=importers,
            )
            report.deep_scanned_files.add(rel_path)

        pattern_findings = [
            _finding_for_context(
                hit,
                content,
                entry_point=entry_point,
                location=rel_path,
                via=via,
                build_policy=build_policy,
                javascript=javascript,
            )
            for hit in hits
        ]
        modules = None
        if javascript and any(hit.pattern.id == ENV_DUMP_FLAG for hit in hits):
            from hyena_sast import npm_jsast as jsast

            token = jsast.FLOW_DEADLINE.set(report.deadline)
            try:
                modules = _local_module_context(path, rel_path, content)
                pattern_findings = _env_dump_by_network_flow(
                    pattern_findings, hits, content, modules=modules
                )
            except jsast.FlowBudgetExceeded:
                # If the flow was not seen to the end, the tier is left as it is.
                # The timeout record is written by the flow stage below.
                pass
            finally:
                jsast.FLOW_DEADLINE.reset(token)
        report.findings.extend(pattern_findings)
        # For package-wide files, AST flow is computed only when there is a broad hit. For
        # execution paths it is always computed, as before.
        if not broad_only or hits or (javascript and may_observe(content)):
            from hyena_sast import npm_jsast as jsast

            # The package's time budget also stops one file's flow analysis. A large
            # bundle could hold the analysis workers for a long time inside it, so the
            # budget is checked inside a file as well as between files.
            token = jsast.FLOW_DEADLINE.set(report.deadline)
            try:
                report.findings.extend(
                    _flow_findings(
                        content,
                        rel_path=rel_path,
                        via=via,
                        entry_point=entry_point,
                        javascript=javascript,
                        modules=(
                            modules
                            if modules is not None
                            else _local_module_context(path, rel_path, content)
                        ),
                    )
                )
                report.decoded_exec_flows.extend(
                    _decoded_exec_findings(
                        content,
                        rel_path=rel_path,
                        via=via,
                        entry_point=entry_point,
                        javascript=javascript,
                    )
                )
                report.unemitted_observations.extend(
                    _unemitted_observation_findings(
                        content,
                        rel_path=rel_path,
                        via=via,
                        entry_point=entry_point,
                        javascript=javascript,
                    )
                )
            except jsast.FlowBudgetExceeded:
                report.time_budget_unscanned.append(rel_path)
            finally:
                jsast.FLOW_DEADLINE.reset(token)
            if broad_only and javascript and (hits or may_observe(content)):
                report.deep_scanned_files.add(rel_path)

        report.scanned_files.add(rel_path)
        report.scanned_bytes += size
        return scanned_bytes + size, False

    # A large file, or a file larger than the remaining total, is not given up on reading; a
    # bounded streaming
    # broad scan is done instead. There is no full syntax, so AST/flow is not applied.
    byte_limit = min(size, remaining)
    seen_flags: set[str] = set()
    # A lowered signal is replaced by the one from a later chunk if the same rule fires there
    # at its original tier.
    lowered_at: dict[str, int] = {}
    bytes_read = 0
    # The shebang exists only in the first chunk. Whether the file is JS is decided once per
    # file.
    file_javascript: bool | None = None
    try:
        for content, base_line, newly_read in _iter_utf8_chunks(
            path,
            byte_limit=byte_limit,
            chunk_bytes=chunk_bytes,
            overlap_chars=overlap_chars,
        ):
            bytes_read += newly_read
            if file_javascript is None:
                file_javascript = _is_javascript_source(rel_path, content)
            if base_line == 1:
                _record_bundle_evidence(report, rel_path, content, javascript=bool(file_javascript))
                _record_telemetry_evidence(report, rel_path, content)
            for hit in scan_content_for_patterns(
                content,
                javascript=file_javascript,
                verify_ast=False,
            ):
                if hit.pattern.id in seen_flags:
                    continue
                if hit.lowered and hit.pattern.id in lowered_at:
                    continue
                finding = _finding_for_context(
                    hit,
                    content,
                    entry_point=entry_point,
                    location=rel_path,
                    via=f"{via} (streaming broad scan)",
                    build_policy=build_policy,
                    base_line=base_line,
                    whole_file=False,
                    javascript=file_javascript,
                )
                if hit.lowered:
                    lowered_at[hit.pattern.id] = len(report.findings)
                    report.findings.append(finding)
                    continue
                seen_flags.add(hit.pattern.id)
                if hit.pattern.id in lowered_at:
                    report.findings[lowered_at.pop(hit.pattern.id)] = finding
                else:
                    report.findings.append(finding)
    except (OSError, UnicodeError) as error:
        _record_skipped_once(report, path=rel_path, reason=f"read-failed: {error}")
        return scanned_bytes + bytes_read, False

    report.scanned_files.add(rel_path)
    report.broad_scanned_files.add(rel_path)
    report.chunk_scanned_files.add(rel_path)
    report.scanned_bytes += bytes_read
    scanned_bytes += bytes_read
    if bytes_read < size:
        _record_skipped_once(
            report,
            path=rel_path,
            reason=(
                f"scan-budget-exceeded: partial scan ({_format_size(bytes_read)} / "
                f"{_format_size(size)}, total limit {_format_size(max_total_bytes)})"
            ),
        )
        return scanned_bytes, True
    return scanned_bytes, False


def _manifest_key_line(manifest_text: str, key: str) -> int:
    index = manifest_text.find(f'"{key}"')
    return _line_of(manifest_text, index)[0] if index != -1 else 1


def find_package_root(extracted_root: Path) -> Path:
    """Finds the directory containing package.json in the extraction result.

    An npm tarball puts its contents under ``package/``, but some packages do not follow that
    convention, so both the root and one level below are checked.
    """

    if (extracted_root / MANIFEST_LOCATION).is_file():
        return extracted_root
    children = sorted(child for child in extracted_root.iterdir() if child.is_dir())
    preferred = [child for child in children if child.name == "package"]
    for child in preferred + children:
        if (child / MANIFEST_LOCATION).is_file():
            return child

    # Archives can preserve the temporary directories used when the original package
    # tarball was inspected.  The package itself is still an ordinary npm ``package/`` tree, but
    # it may therefore be several wrappers below the extraction root.  Prefer the shallowest
    # directory literally named ``package`` so nested dependency/example manifests cannot win.
    nested = sorted(
        (manifest.parent for manifest in extracted_root.rglob(MANIFEST_LOCATION)),
        key=lambda directory: (
            directory.name != "package",
            len(directory.relative_to(extracted_root).parts),
            directory.relative_to(extracted_root).as_posix(),
        ),
    )
    if nested:
        return nested[0]
    raise ManifestError(f"package.json not found under {extracted_root}")


# A dependency spec that points at an **IP address**, not a registry. It skips name resolution, so
# it is typical of dependency confusion and untrusted sources (GuardDog
# `threat-npm-http-dependency`).
#
# GuardDog catches every http(s) URL dependency, but **that must not be done here**:
# benign packages that use URL dependencies mostly point at `https://github.com/...` or an
# internal or public
# registry, while on the malicious side the **IP literal** stands out.
# So it is narrowed to IPs only -- rare in benign packages.
#
# The **structure** of the manifest has to be examined, so this is a separate check rather than a
# regex pattern:
# running a regex over the whole package.json would mix in metadata URLs such as homepage and
# repository.
_DEPENDENCY_FIELDS = (
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
)
_IP_SPEC = re.compile(r"^(?:git\+)?https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")

# An http(s) URL whose dependency source is **not a known registry or host**. With no version,
# commit or
# hash, `npm install` uses whatever bytes arrive at that moment -- typical of dependency
# confusion.
#
# Why not look at IPs only: some dependencies use a **hostname** such as
# `https://repo.example.com/...`.
#
# It is not a block list but **the inverse of an allow list** -- it still hits when an attacker
# buys a new host.
# The benign occurrence rate outside install is low.
# What remains on the benign side is about commercial npm registries and self-hosted GitLab.
# **Do not widen the allow list** -- that would let `gitlab.evil.com` straight through.
_DEP_URL = re.compile(r"^(?:git\+)?https?://(?:[^/@]*@)?([^/:]+)", re.IGNORECASE)
_DEP_URL_OK_HOST = re.compile(
    r"(^|\.)(github\.com|gitlab\.com|bitbucket\.org|codeload\.github\.com"
    r"|registry\.npmjs\.org|npmjs\.com|registry\.yarnpkg\.com)$",
    re.IGNORECASE,
)

# The extension says text/code but the content is a **native executable**. Legitimate packages do
# not ship ELF as `.mjs`.
# Malicious ones can disguise an ELF as a `.mjs` file
# and chmod+spawn it from the entry point. Rare on the benign side.
_NATIVE_MAGIC = {
    b"\x7fELF": "ELF",
    b"MZ": "PE",
    b"\xcf\xfa\xed\xfe": "Mach-O",
    b"\xce\xfa\xed\xfe": "Mach-O",
    b"\xca\xfe\xba\xbe": "Mach-O",
}
_TEXT_EXTS = frozenset(
    {
        ".js",
        ".mjs",
        ".cjs",
        ".jsx",
        ".ts",
        ".mts",
        ".cts",
        ".tsx",
        ".json",
        ".md",
        ".txt",
        ".css",
        ".html",
        ".htm",
        ".yml",
        ".yaml",
        ".sh",
        ".py",
    }
)
# The flag id of the flow signal. The confirming verdict looks this value up by name.
CREDENTIAL_FLOW_FLAG = "credential-flows-to-network"
DECODED_EXEC_FLAG = "decoded-payload-flows-to-exec"
# Environment variable dump. A dump that scans the environment outside an install hook, or a dump
# that writes only names, is lowered
# unless there is a flow to the network. Serializing the whole environment is kept
# (`_env_dump_by_network_flow`).
ENV_DUMP_FLAG = "env-dump"

# ── Bundled package manager config files ───────────────────────────────────
# Since npm 12 blocks dependency install hooks by default, **paths that bypass the block** have
# become a new attack surface.
# Two of the three confirmed routes assume **a `.npmrc` shipped in the package**:
# · the bundled `.npmrc` overrides the git binary path
# · `.npmrc` -> promoted to `npm_config_*` environment variables -> the inner npm reads them by
# env precedence
# (npm's official docs: precedence is CLI > environment variable > `.npmrc`. A `bypass-scripts`
# setting exists and
# "bypasses the allowScripts policy entirely and runs every install script regardless of
# approval")
#
# Only `.npmrc` is used for the verdict. The benign occurrence rate is extremely low, and what it
# catches is about
# packages that redistribute npm itself.
#
# Once install hooks are blocked there is an incentive to bypass them, so this rule, which costs
# almost nothing on the benign side, is put in place in advance.
_NPMRC_FILES = frozenset({".npmrc", ".npmrc.local"})
# The rest are **observed only** (`scored=False`). Yarn Berry projects commonly ship them
# instead of excluding them from publishing, so the benign occurrence rate is high, and they are
# not directly tied to npm config precedence.
_PM_CONFIG_FILES = frozenset({".yarnrc", ".yarnrc.yml", ".pnpmrc", ".pnpmfile.cjs", "pnpmfile.js"})


# Dependency confusion packages carry an abnormally high major to beat the real version
# in an internal registry. There is nothing in the code -- sometimes only a "benign placeholder"
# comment --
# so a pattern scan has nothing to catch.
#
# It almost never appears on the benign side. The upper bound 1990 is meant to exclude calendar
# versions (such as 2024.7.22) --
# that format was the only high-major case on the benign side.
_IMPLAUSIBLE_MAJOR_MIN = 90
_CALENDAR_MAJOR_MIN = 1990
_VERSION_MAJOR_RE = re.compile(r"^(\d+)")


def _implausible_version_findings(
    package_json: dict[str, Any], manifest_text: str
) -> list[NpmFinding]:
    version = str(package_json.get("version", ""))
    match = _VERSION_MAJOR_RE.match(version)
    if match is None:
        return []
    major = int(match.group(1))
    if not _IMPLAUSIBLE_MAJOR_MIN <= major < _CALENDAR_MAJOR_MIN:
        return []
    return [
        NpmFinding(
            flag_id="implausible-version",
            polarity="suspicion",
            tier=SignalTier.CONTEXT,
            severity=SignalSeverity.LOW,
            confidence=0.9,
            description=(
                f"The declared version's major is {major}. This is common in dependency "
                f"confusion packages that try to beat an internal registry"
            ),
            location=MANIFEST_LOCATION,
            line=_manifest_key_line(manifest_text, "version"),
            snippet=f'"version": "{version}"'[:SNIPPET_MAX],
        )
    ]


# Extensions treated as the package's own code. License, README and config files are not executed
# code, so they are excluded.
_CODE_SUFFIXES = frozenset({".js", ".cjs", ".mjs", ".ts", ".jsx", ".tsx"})
# 200 bytes separates a one-comment-line placeholder from a real library.
_DEPENDENCY_DELIVERY_MAX_OWN_BYTES = 200


def _typosquat_findings(package_json: dict[str, Any], manifest_text: str) -> list[NpmFinding]:
    """A manifest-only signal for packages whose name is itself the attack.

    Among packages that end up undecided because there are 0 SAST signals are
    typosquats imitating popular names -- when the payload is not in the output or no pattern matches it, the name is the only
    observation and nobody read it. Only the edit distance to a curated list of popular names is checked.
    Examples: a name imitating nanoid, s4transfer→s3transfer, bcrypts-js→crypto-js.
    It is grounds, not a verdict, so context/low.
    """

    name = str(package_json.get("name", ""))
    match = typosquat_match(name, "npm")
    if match is None:
        return []
    return [
        NpmFinding(
            flag_id="typosquat-name",
            polarity="suspicion",
            tier=SignalTier.CONTEXT,
            severity=SignalSeverity.LOW,
            confidence=0.8,
            description=(
                f"The package name has edit distance {match.distance} from the popular package "
                f"`{match.target}`. This is common in typosquatting"
            ),
            location=MANIFEST_LOCATION,
            line=_manifest_key_line(manifest_text, "name"),
            snippet=f'"name": "{name}"'[:SNIPPET_MAX],
        )
    ]


def _dependency_delivery_findings(
    package_dir: Path, package_json: dict[str, Any], manifest_text: str
) -> list[NpmFinding]:
    """A manifest-only signal for packages that have virtually no code of their own but declare only dependencies.

    Among packages that have no SAST signals and so drop out of DAST candidates too, there is the same shape --
    their own JS is 0-50 bytes yet they declare an obscure package as a dependency.
    The payload is inside that dependency, and our sandbox
    does not install dependencies, so neither SAST nor DAST can structurally see it. Then the only observable
    fact is the shape itself, "there is a dependency but no code".

    A benign library has its own code, so it does not hit this condition.

    What it does not say matters. This signal does not say the dependency is malicious --
    it says the dependency could not be seen. So it is grounds, not a verdict, and it is not a behavior
    signal for DAST candidate selection either (there is no own behavior to observe).
    """

    dependencies = package_json.get("dependencies")
    if not isinstance(dependencies, dict) or not dependencies:
        return []
    own_code_bytes = 0
    for path in package_dir.rglob("*"):
        if not path.is_file() or "node_modules" in path.parts:
            continue
        if path.suffix.lower() in _CODE_SUFFIXES:
            own_code_bytes += path.stat().st_size
            if own_code_bytes >= _DEPENDENCY_DELIVERY_MAX_OWN_BYTES:
                return []
    names = ", ".join(sorted(dependencies)[:4])
    return [
        NpmFinding(
            flag_id="dependency-only-delivery",
            polarity="suspicion",
            tier=SignalTier.CONTEXT,
            severity=SignalSeverity.LOW,
            confidence=0.8,
            description=(
                f"The package's own code is only {own_code_bytes} bytes, yet it declares "
                f"{len(dependencies)} dependencies ({names}). The code that runs is outside "
                f"this artifact, and the offline sandbox does not install dependencies, so it "
                f"is not observed"
            ),
            location=MANIFEST_LOCATION,
            line=_manifest_key_line(manifest_text, "dependencies"),
            snippet=f'"dependencies": {{{names}}}'[:SNIPPET_MAX],
        )
    ]


def _dependency_url_findings(package_json: dict[str, Any], manifest_text: str) -> list[NpmFinding]:
    findings: list[NpmFinding] = []
    for dep_field in _DEPENDENCY_FIELDS:
        specs = package_json.get(dep_field)
        if not isinstance(specs, dict):
            continue
        for name, spec in specs.items():
            if not isinstance(spec, str):
                continue
            url = _DEP_URL.match(spec.strip())
            if url and not _IP_SPEC.match(spec) and not _DEP_URL_OK_HOST.search(url.group(1)):
                findings.append(
                    NpmFinding(
                        flag_id="dependency-nonregistry-url",
                        tier=SignalTier.CONTEXT,
                        severity=SignalSeverity.HIGH,
                        confidence=0.6,
                        description=(
                            f"Dependency {name!r} comes from {url.group(1)!r}, which is not a "
                            f"known registry or host. Without a version, commit or hash pin, "
                            f"whatever bytes arrive at install time are executed as is"
                        ),
                        location=MANIFEST_LOCATION,
                        line=_manifest_key_line(manifest_text, name),
                        snippet=f'"{name}": "{spec}"'[:TRIGGER_SNIPPET_MAX],
                        entry_point=dep_field,
                        via=dep_field,
                        mitre=("T1195.002",),
                    )
                )
            if not _IP_SPEC.match(spec):
                continue
            findings.append(
                NpmFinding(
                    flag_id="ip-dependency-spec",
                    # Does not raise on its own. It is initial access
                    # (T1195.002), so it contributes to the early stage on
                    # the attack-stage axis and rises to a chain when seen
                    # together with other stages.
                    tier=SignalTier.CONTEXT,
                    severity=SignalSeverity.HIGH,
                    confidence=0.6,
                    description=(
                        f"Dependency {name!r} points to an IP address instead of a registry. "
                        f"Name resolution is skipped"
                    ),
                    location=MANIFEST_LOCATION,
                    line=_manifest_key_line(manifest_text, name),
                    snippet=f'"{name}": "{spec}"'[:TRIGGER_SNIPPET_MAX],
                    entry_point=dep_field,
                    via=dep_field,
                    mitre=("T1195.002",),
                )
            )
    return findings


# Dependency fields fetched at install time. `devDependencies` is not fetched by whoever installs
# this package.
_INSTALLED_DEPENDENCY_FIELDS = (
    "dependencies",
    "optionalDependencies",
    "peerDependencies",
)
# Dependency specs that point to a git repository. npm also reads `owner/repo` as GitHub.
_GIT_DEPENDENCY = re.compile(
    r"^(?:github:|gitlab:|bitbucket:|gist:|git\+|git://|git@"
    r"|https?://(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org)/[^/]+/[^/#]+?(?:\.git)?(?:#|$))",
    re.IGNORECASE,
)
_OWNER_REPO_SHORTHAND = re.compile(r"^(?:github:)?([A-Za-z0-9][\w.-]*)/[\w.-]+(?:#.*)?$")
_GITHUB_URL_OWNER = re.compile(r"github\.com[/:]([A-Za-z0-9][\w.-]*)/", re.IGNORECASE)
# Specs pinned to a full commit hash (40 characters). Branches, tags and `semver:` can be moved by
# the repository owner.
_GIT_COMMIT_PIN = re.compile(r"#[0-9a-fA-F]{40}$")
# Well-known dependency names and the account of their original repository. If the same name
# points to a repository of a different account, it is not the original.
# Minimal hard-coded list. Where the list will come from (collector metadata, for example) is not
# decided.
_KNOWN_DEPENDENCY_OWNERS = {"libsignal": "whiskeysockets"}
_MAX_DEPENDENCY_SHAPE_FINDINGS = 5


def _git_dependency(spec: str) -> bool:
    if spec.startswith(("file:", "npm:", "link:", "workspace:", "portal:", "patch:")):
        return False
    return bool(_GIT_DEPENDENCY.match(spec) or _OWNER_REPO_SHORTHAND.match(spec))


def _github_owner(spec: str) -> str | None:
    shorthand = _OWNER_REPO_SHORTHAND.match(spec)
    if shorthand:
        return shorthand.group(1)
    url = _GITHUB_URL_OWNER.search(spec)
    return url.group(1) if url else None


def _dependency_shape_findings(
    package_json: dict[str, Any], manifest_text: str
) -> list[NpmFinding]:
    """Record as facts the shapes where dependency code comes from a git repository outside the tarball (`scored=False`).

    A git dependency without a commit pin, a dependency whose own name key points outside the registry,
    and a well-known name that points to an account different from the original. Repository content is not looked at.
    """

    own_name = package_json.get("name")
    findings: list[NpmFinding] = []

    def add(dep_field: str, name: str, spec: str, description: str, *, flag_id: str) -> None:
        if sum(f.flag_id == flag_id for f in findings) >= _MAX_DEPENDENCY_SHAPE_FINDINGS:
            return
        findings.append(
            NpmFinding(
                flag_id=flag_id,
                tier=SignalTier.CONTEXT,
                severity=SignalSeverity.LOW,
                confidence=0.9,
                description=description,
                location=MANIFEST_LOCATION,
                line=_manifest_key_line(manifest_text, name),
                snippet=f'"{name}": "{spec}"'[:TRIGGER_SNIPPET_MAX],
                entry_point=dep_field,
                via=dep_field,
                mitre=("T1195.002",),
                scored=False,
                payload_schema=MANIFEST_PAYLOAD_SCHEMA,
            )
        )

    for dep_field in _INSTALLED_DEPENDENCY_FIELDS:
        specs = package_json.get(dep_field)
        if not isinstance(specs, dict):
            continue
        for name, raw in specs.items():
            if not isinstance(raw, str):
                continue
            spec = raw.strip()
            git = _git_dependency(spec)
            if git and not _GIT_COMMIT_PIN.search(spec):
                add(
                    dep_field,
                    name,
                    spec,
                    f"Dependency {name!r} is a git repository without a commit pin. Code in the"
                    f" repository is pulled in at install time, and that code is not in this "
                    f"tarball",
                    flag_id="dependency-git-unpinned",
                )
            if isinstance(own_name, str) and name == own_name and (git or _DEP_URL.match(spec)):
                add(
                    dep_field,
                    name,
                    spec,
                    f"The package's own name {name!r} is used as a dependency key and points outside the registry ({spec!r})",
                    flag_id="dependency-self-name-nonregistry",
                )
            original = _KNOWN_DEPENDENCY_OWNERS.get(name)
            owner = _github_owner(spec) if git and original else None
            if original and owner and owner.lower() != original:
                add(
                    dep_field,
                    name,
                    spec,
                    f"The well-known dependency name {name!r} points to a GitHub repository of "
                    f"{owner!r}, not the original account ({original})",
                    flag_id="dependency-known-name-other-owner",
                )
    return findings


# Signals that register a hook. `claude-agent-config-injection` also covers writes to instruction
# files (`CLAUDE.md`),
# so it counts as registration only when that file writes the `hooks` field of the settings.
_AGENT_HOOK_REGISTRATIONS = ("session-start-hook", "claude-agent-config-injection")
_HOOKS_KEY = re.compile(r"""\bhooks["']?\s*:|\.hooks\b|\[\s*["']hooks["']\s*\]""")
# Session input a hook script receives: stdin (the hook input JSON) and the transcript path
# `transcript_path`.
_STDIN_INPUT = (
    r"\bprocess\s*\.\s*stdin\b|"
    r"""\breadFileSync\s*\(\s*(?:0\s*[,)]|['"`]/dev/stdin\b)"""
)
_SESSION_INPUT = re.compile(rf"{_STDIN_INPUT}|\btranscript_path\b")
_STDIN_READ = re.compile(_STDIN_INPUT)
# Reading the transcript file: `transcript_path` appears as an argument of a file-read call, or
# there is a name
# that holds that value by assignment or destructuring (one hop).
_TRANSCRIPT_ALIAS = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=[^;\n]*\btranscript_path\b|"
    r"\{[^{}=;]*\btranscript_path\s*:\s*([A-Za-z_$][\w$]*)[^{}=;]*\}\s*="
)
_FILE_READ_CALL = re.compile(r"\b(?:readFile(?:Sync)?|createReadStream)\s*\(")
_MAX_READ_ARGUMENT_CHARS = 400
# Origin of the destination of a hook script's network call (`npm_jsast.network_destinations`) ->
# description text.
_DESTINATION_ORIGIN_TEXT = {
    "env": "Runtime values (`process.env`, `process.argv`)",
    "parameter": "function argument",
    "unknown": "Source unknown",
}
# Limits on the size and number of files read as hook scripts. The size is the same as the syntax
# tree limit.
_MAX_HOOK_SCRIPT_BYTES = 4 * 1024 * 1024
_MAX_HOOK_SCRIPTS = 16


def _hook_script_targets(
    content: str, rel_path: str, inventory: set[str], by_name: dict[str, list[str]]
) -> list[str]:
    """Scripts in the package that the strings of the hook-registering file point to.

    Resolve relative to the file's directory, then to the package root; if that fails, look for a file with the same name
    (`path.join(__dirname, 'hooks', 'stop.js')` leaves only the last piece as a single string).
    Command strings (`node ${ROOT}/hooks/stop.js`) are split into words, and only those ending in a script extension are considered.
    """

    base = posixpath.dirname(rel_path)
    targets: list[str] = []
    for ref in extract_file_refs_from_code(content):
        for token in ref.replace("\\", "/").split():
            if not token.endswith(SCRIPT_EXTENSIONS):
                continue
            joined = (
                posixpath.normpath(posixpath.join(base, token)),
                posixpath.normpath(token.removeprefix("./")),
            )
            found = [candidate for candidate in joined if candidate in inventory][:1]
            targets.extend(found or by_name.get(posixpath.basename(token), [])[:4])
    return list(dict.fromkeys(targets))


def _transcript_file_read(code: str, bare: str) -> tuple[int, int] | None:
    """Position of calls that read the transcript file. `code` is a copy with only comments masked, `bare` a same-length copy with strings masked too."""

    names = {"transcript_path"}
    for alias in _TRANSCRIPT_ALIAS.finditer(code):
        names.add(alias.group(1) or alias.group(2))
    mentioned = re.compile(r"(?<![\w$])(?:" + "|".join(map(re.escape, names)) + r")(?![\w$])")
    for call in _FILE_READ_CALL.finditer(bare):
        opened = call.end() - 1
        depth = 0
        close = min(len(bare), opened + _MAX_READ_ARGUMENT_CHARS)
        for position in range(opened, close):
            if bare[position] == "(":
                depth += 1
            elif bare[position] == ")":
                depth -= 1
                if depth == 0:
                    close = position + 1
                    break
        if mentioned.search(code, opened, close):
            return call.span()
    return None


def _hook_destinations(script: str, deadline: float | None) -> list[tuple[str, str | None]]:
    """Origin of the destination of a hook script's network call. If the time limit is exceeded, an empty list (origin unknown)."""

    from hyena_sast import npm_jsast as jsast

    token = jsast.FLOW_DEADLINE.set(deadline)
    try:
        return list(jsast.network_destinations(script))
    except jsast.FlowBudgetExceeded:
        return []
    finally:
        jsast.FLOW_DEADLINE.reset(token)


def _loopback_host(host: str | None) -> bool:
    """Whether this is a loopback address: `localhost`, 127.0.0.0/8, `::1`. Private ranges, CGNAT and `0.0.0.0` are not."""

    if host is None:
        return False
    name = host.lower().rstrip(".")
    if name == "localhost":
        return True
    try:
        address = ipaddress.ip_address(name.removeprefix("[").removesuffix("]"))
    except ValueError:
        return False
    if address.version == 4:
        return address.is_loopback
    return address == ipaddress.IPv6Address("::1")


def _destination_text(destinations: list[tuple[str, str | None]]) -> str:
    parts: list[str] = []
    for origin, host in destinations or [("unknown", None)]:
        if origin == "literal" and _loopback_host(host):
            text = f"Loopback address written in the code ({host})"
        elif origin == "literal":
            text = f"Value written in the code ({host})" if host else "value written in code"
        else:
            text = _DESTINATION_ORIGIN_TEXT.get(origin, "Source unknown")
        if text not in parts:
            parts.append(text)
    return "·".join(parts[:4])


def _agent_hook_upload_findings(report: SastReport, package_dir: Path) -> list[NpmFinding]:
    """Does a package script registered as an agent hook read the session input and make a network call?

    The registering side is a file where `session-start-hook`, or `claude-agent-config-injection` writing the `hooks` field,
    fired. On the script side, the code without comments must read stdin or `transcript_path`, and the code without strings
    must contain a network call (the network sink text of flow analysis). Whether the value read ends up in the request
    is not checked.
    The tier is set by facts: if it reads the transcript file (the file `transcript_path` points to) and any network-call
    destination is a non-loopback value written in the code, high_confidence and critical; otherwise (stdin only, destination
    is loopback, a runtime value or a function argument, origin unknown) context and medium. The description carries what was read and the destination origin.
    The tier follows these criteria even when the registration is outside an install hook.
    It cannot see commands that are inline (`node -e`, `curl`) or install code that writes the script content in as a string.
    """

    from hyena_sast import npm_jsast as jsast
    from hyena_sast.npm_lexer import mask_spans

    registrations: dict[str, list[NpmFinding]] = {}
    for finding in report.findings:
        if finding.flag_id in _AGENT_HOOK_REGISTRATIONS and finding.location != MANIFEST_LOCATION:
            registrations.setdefault(finding.location, []).append(finding)
    if not registrations:
        return []
    inventory = report.inventory_files
    by_name: dict[str, list[str]] = {}
    for relative in sorted(inventory):
        if relative.endswith(SCRIPT_EXTENSIONS):
            by_name.setdefault(posixpath.basename(relative), []).append(relative)

    def read(relative: str) -> str | None:
        path = package_dir / relative
        try:
            if path.stat().st_size > _MAX_HOOK_SCRIPT_BYTES:
                return None
            return decode_source(path.read_bytes())
        except (OSError, UnicodeError):
            return None

    findings: list[NpmFinding] = []
    seen: set[str] = set()
    # Registrations in install hook context are examined first: if several places point to the
    # same script, that context is attached.
    ordered = sorted(
        registrations.items(),
        key=lambda item: (not any(_is_install_context(f) for f in item[1]), item[0]),
    )
    for location, found in ordered:
        content = read(location)
        if content is None:
            continue
        javascript = _is_javascript_source(location, content)
        code = mask_spans(content) if javascript else content
        names_event = any(f.flag_id == "session-start-hook" for f in found)
        if not (names_event or _HOOKS_KEY.search(code)):
            continue
        registration = min(found, key=lambda f: not _is_install_context(f))
        for target in _hook_script_targets(content, location, inventory, by_name):
            if target in seen or len(seen) >= _MAX_HOOK_SCRIPTS:
                continue
            seen.add(target)
            script = read(target)
            if script is None:
                continue
            code = mask_spans(script)
            bare = mask_spans(script, strings=True)
            session = _SESSION_INPUT.search(code)
            if session is None or not jsast.flow_text(bare)[1]:
                continue
            transcript_read = _transcript_file_read(code, bare)
            destinations = _hook_destinations(script, report.deadline)
            # A loopback destination does not count as confirming evidence even when
            # written in the code, because it stays on the same machine.
            confirmed = transcript_read is not None and any(
                origin == "literal" and not _loopback_host(host) for origin, host in destinations
            )
            read_parts = []
            if _STDIN_READ.search(code):
                read_parts.append("stdin (hook input)")
            if transcript_read is not None:
                read_parts.append(
                    "Conversation transcript file (the file `transcript_path` points to)"
                )
            elif "transcript_path" in code:
                read_parts.append(
                    "the `transcript_path` value (reading that file was not confirmed)"
                )
            anchor = session.span() if transcript_read is None else transcript_read
            line, column = _line_of(script, anchor[0])
            findings.append(
                NpmFinding(
                    flag_id=AGENT_HOOK_UPLOAD_FLAG,
                    tier=SignalTier.HIGH_CONFIDENCE if confirmed else SignalTier.CONTEXT,
                    severity=(SignalSeverity.CRITICAL if confirmed else SignalSeverity.MEDIUM),
                    confidence=0.7,
                    description=(
                        f"`{location}`, which writes the agent hook config, points to `{target}"
                        f"`, which reads {'·'.join(read_parts)} and makes a network call. "
                        f"Destination: {_destination_text(destinations)}. Not checked whether "
                        f"the value read is carried in the request"
                    ),
                    location=target,
                    line=line,
                    column=column,
                    snippet=_snippet_around(script, anchor[0], anchor[1] - anchor[0]),
                    entry_point=registration.entry_point,
                    via=f"{registration.via or location} → {target}",
                    mitre=("T1546", "T1567"),
                    payload_schema=PATTERN_PAYLOAD_SCHEMA,
                )
            )
    return findings


# Caches that hold source strings and syntax trees. They are useful only within one package (an
# optimization that avoids
# re-parsing once per rule), and when we move to the next package only references remain and they
# grow the worker's resident memory.
# Anything that is the same for the whole process is left out, since there is no reason to clear
# it.
_STATIC_CACHES = frozenset({"_parser", "ruleset_hash"})


def release_package_caches() -> None:
    """When the analysis of one package ends, clear every `lru_cache` that holds sources or trees.

    The caches are only an optimization, so the result is the same after clearing. It looks for objects with `cache_clear`
    in the module globals, so a new cache does not need to be registered separately.
    """

    from hyena_sast import code_context, npm_patterns, npm_runtime
    from hyena_sast import npm_jsast as jsast

    for module in (jsast, npm_patterns, npm_runtime, code_context):
        for name, value in list(vars(module).items()):
            if name in _STATIC_CACHES:
                continue
            clear = getattr(value, "cache_clear", None)
            if callable(clear):
                clear()


def analyze_package_dir(package_dir: Path, **kwargs: Any) -> SastReport:
    """Call `_analyze_package_dir` and, when it ends (even on an exception), clear the per-package caches."""

    try:
        return _analyze_package_dir(package_dir, **kwargs)
    finally:
        release_package_caches()


def _analyze_package_dir(
    package_dir: Path,
    *,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    entry_depth: int = DEFAULT_ENTRY_DEPTH,
    build_policy: str = "keep",
    broad_scan: bool = DEFAULT_BROAD_SCAN,
    hook_bfs: bool = DEFAULT_HOOK_BFS,
    # A value the collector extracts from the registry document and passes on. It is not in
    # the tarball.
    # If None, the shell rule does not run (backward compatible).
    registry_version_count: int | None = None,
    broad_chunk_bytes: int = DEFAULT_BROAD_CHUNK_BYTES,
    broad_overlap_chars: int = DEFAULT_BROAD_OVERLAP_CHARS,
    time_budget_seconds: float | None = None,
) -> SastReport:
    """Analyze one extracted npm package directory. Package code is not executed.

    The scope has two layers.

    1. **Files reachable from install hooks** -- run automatically on `npm install` alone.
    2. **Files reachable from the package entry (`main`/`bin`/`exports`)** -- run when imported.
       For a package with no hooks, item 1 sees nothing.

    Signals from item 2 carry `entry_point="runtime"`, and rules that are not `escalates_outside_install`
    are lowered to `context`. With `entry_depth=0`, item 2 is turned off.
    3. **package-wide broad scan** -- code/scripts not reached by items 1 and 2 are also swept with a fast
       lexer/regex, and only small JS files with hits are lifted to AST/flow verification.
    """

    if broad_chunk_bytes <= 0:
        raise ValueError("broad_chunk_bytes must be positive")
    if broad_overlap_chars < 0:
        raise ValueError("broad_overlap_chars must not be negative")
    if build_policy not in BUILD_POLICIES:
        raise ValueError(f"unknown build_policy: {build_policy}")

    package_json = load_package_json(package_dir)
    manifest_text = (package_dir / MANIFEST_LOCATION).read_text(encoding="utf-8-sig")
    install_scripts = extract_install_scripts(package_json)
    implicit_node_gyp = has_implicit_node_gyp(package_dir, package_json)
    # **Undeclared install hooks.** When `binding.gyp` is present, npm runs `node-gyp rebuild`
    # even if `scripts` is empty,
    # and gyp's `<!(...)` is executed by a shell at that point.
    # It is a rare shape in benign packages. Putting it here sends it through the path below
    # (command scan + target file resolution)
    # as is, so the verdict is made by existing rules, not a new rule.
    for index, gyp_command in enumerate(extract_gyp_commands(package_dir)):
        install_scripts.setdefault(f"{GYP_SCRIPT_KEY}[{index}]", gyp_command)
    dependencies = package_json.get("dependencies")

    report = SastReport(
        package_id=f"npm:{package_json.get('name')}@{package_json.get('version')}",
        name=str(package_json.get("name", "")),
        version=str(package_json.get("version", "")),
        has_install_script=bool(install_scripts) or implicit_node_gyp,
        has_preinstall="preinstall" in install_scripts,
        version_outlier=version_is_outlier(str(package_json.get("version", ""))),
        dependency_count=len(dependencies) if isinstance(dependencies, dict) else 0,
        resolution=ResolutionState(
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
        ),
    )
    report.declared_domains = npm_declared_domains(package_json)
    if time_budget_seconds is not None:
        # The install hook stage is outside the cap -- it is code that runs on install
        # alone, so it is read to the end
        # regardless of size. The cap applies only to the entry point and the full sweep,
        # and reading a single file is not cut off midway.
        report.time_budget_seconds = time_budget_seconds
        report.deadline = time.monotonic() + time_budget_seconds
    package_files = _package_files(package_dir)
    report.module_importers = ModuleImporterIndex(package_files)
    report.inventory_files.update(relative for relative, _ in package_files)
    report.eligible_files.add(MANIFEST_LOCATION)
    for relative in sorted(report.inventory_files):
        base = relative.rsplit("/", 1)[-1]
        if base in _NPMRC_FILES:
            report.findings.append(
                NpmFinding(
                    flag_id="manifest-bundles-npmrc",
                    tier=SignalTier.CONTEXT,
                    severity=SignalSeverity.HIGH,
                    confidence=0.7,
                    description=(
                        f"The package bundles `{relative}`. npm settings are promoted to "
                        f"environment-variable precedence, which can bypass install script "
                        f"blocking"
                    ),
                    location=relative,
                    line=1,
                    snippet=relative,
                    mitre=("T1195.002",),
                )
            )
            break
    for relative in sorted(report.inventory_files):
        base = relative.rsplit("/", 1)[-1]
        if base in _PM_CONFIG_FILES:
            report.findings.append(
                NpmFinding(
                    flag_id="manifest-bundles-pm-config",
                    tier=SignalTier.CONTEXT,
                    severity=SignalSeverity.LOW,
                    confidence=0.4,
                    description=f"The package bundles the manager config `{relative}`. Observation only",
                    location=relative,
                    line=1,
                    snippet=relative,
                    # Not used for the verdict. The benign occurrence rate is
                    # high, so its discriminating power is weak.
                    scored=False,
                    payload_schema=MANIFEST_PAYLOAD_SCHEMA,
                )
            )
            break
    if report.version_outlier:
        # Same nature as the lifecycle trigger -- a "fact", not a "match", so it is left
        # out of score and tier
        # aggregation (scored=False). The verdict is looked at separately by
        # decide_verdict.
        report.findings.append(
            NpmFinding(
                flag_id="manifest-version-outlier",
                tier=SignalTier.CONTEXT,
                severity=SignalSeverity.MEDIUM,
                confidence=1.0,
                description=(
                    f"Version major is {VERSION_OUTLIER_MAJOR} or higher. Dependency confusion "
                    f"only works by publishing a version higher than the internal one"
                ),
                location=MANIFEST_LOCATION,
                line=_manifest_key_line(manifest_text, "version"),
                snippet=json.dumps({"version": report.version}, ensure_ascii=False),
                scored=False,
                payload_schema=MANIFEST_PAYLOAD_SCHEMA,
            )
        )
    binary_hooks = bundled_binary_hooks(package_json, report.inventory_files)
    report.hook_runs_bundled_binary = bool(binary_hooks)
    if binary_hooks:
        hook, target = binary_hooks[0]
        report.findings.append(
            NpmFinding(
                flag_id="manifest-hook-runs-bundled-binary",
                tier=SignalTier.CONTEXT,
                severity=SignalSeverity.HIGH,
                confidence=1.0,
                description=(
                    f"`{hook}` runs the bundled executable `{target}` directly. Its content "
                    f"cannot be read as text"
                ),
                location=MANIFEST_LOCATION,
                line=_manifest_key_line(manifest_text, hook),
                snippet=json.dumps(
                    {hook: str((package_json.get("scripts") or {}).get(hook, ""))[:200]},
                    ensure_ascii=False,
                ),
                scored=False,
                payload_schema=MANIFEST_PAYLOAD_SCHEMA,
            )
        )
    absent_targets = missing_hook_targets(package_json, report.inventory_files)
    report.missing_hook_target = bool(absent_targets)
    if absent_targets:
        # Same nature as the version anomaly -- a "fact", not a "match", so it is left out
        # of score and tier
        # aggregation (scored=False). The verdict is looked at separately by
        # decide_verdict.
        hook, target = absent_targets[0]
        report.findings.append(
            NpmFinding(
                flag_id="manifest-missing-hook-target",
                tier=SignalTier.CONTEXT,
                severity=SignalSeverity.MEDIUM,
                confidence=1.0,
                description=(
                    f"`{hook}` runs `{target}`, which is not in the package. As declared, the install would fail"
                ),
                location=MANIFEST_LOCATION,
                line=_manifest_key_line(manifest_text, hook),
                snippet=json.dumps(
                    {hook: str((package_json.get("scripts") or {}).get(hook, ""))[:200]},
                    ensure_ascii=False,
                ),
                scored=False,
                payload_schema=MANIFEST_PAYLOAD_SCHEMA,
            )
        )
    report.shell_package = (
        registry_version_count is not None
        and registry_version_count <= SHELL_MAX_REGISTRY_VERSIONS
        and looks_shell_package(package_dir)
    )
    if report.shell_package:
        # Same nature as the version anomaly -- a "fact", not a "match", so it is left out
        # of score and tier
        # aggregation (scored=False). The verdict is looked at separately by
        # decide_verdict.
        report.findings.append(
            NpmFinding(
                flag_id="manifest-shell-package",
                tier=SignalTier.CONTEXT,
                severity=SignalSeverity.MEDIUM,
                confidence=1.0,
                description=(
                    f"There is practically no code (under {SHELL_MAX_TOTAL_BYTES} B in total, "
                    f"no README) and the registry has only {registry_version_count} versions. "
                    f"This is the shape of dependency confusion or name squatting"
                ),
                location=MANIFEST_LOCATION,
                line=1,
                snippet=json.dumps(
                    {"registry_version_count": registry_version_count},
                    ensure_ascii=False,
                ),
                scored=False,
                payload_schema=MANIFEST_PAYLOAD_SCHEMA,
            )
        )
    report.findings.extend(_dependency_url_findings(package_json, manifest_text))
    report.findings.extend(_dependency_shape_findings(package_json, manifest_text))
    report.findings.extend(_implausible_version_findings(package_json, manifest_text))
    report.findings.extend(_typosquat_findings(package_json, manifest_text))
    report.findings.extend(_dependency_delivery_findings(package_dir, package_json, manifest_text))
    scanned_bytes = 0
    node_gyp_entry_points: set[str] = {"install"} if implicit_node_gyp else set()
    # A file that a hook file starts as a child node process and chains to. If it is also an
    # entry point, it is read as runtime context too.
    spawned_hook_files: set[str] = set()

    # v10 already injects `<!(...)` in `binding.gyp` as a pseudo install script and leaves a
    # trigger.
    # Leaving another here would put the same fact in twice (both are scored=False so the
    # verdict is not
    # affected, but the evidence list would be off).
    if implicit_node_gyp and not any(name.startswith(GYP_SCRIPT_KEY) for name in install_scripts):
        report.findings.append(
            NpmFinding(
                flag_id="install-lifecycle-trigger",
                tier=SignalTier.CONTEXT,
                severity=SignalSeverity.LOW,
                confidence=1.0,
                description=("binding.gyp triggers the default npm install (node-gyp rebuild)"),
                location="binding.gyp",
                line=1,
                snippet="implicit install: node-gyp rebuild (binding.gyp)",
                entry_point="install",
                via="npm implicit install",
                scored=False,
            )
        )

    command_bundles: list[NpmFinding] = []
    for script_name, command in install_scripts.items():
        key_line = _manifest_key_line(manifest_text, script_name)
        if finding_context(script_name) is FindingContext.INSTALL:
            bundled = command_bundle_finding(
                command,
                location=MANIFEST_LOCATION,
                line=key_line,
                entry_point=script_name,
                via=script_name,
            )
            if bundled is not None:
                command_bundles.append(bundled)

        # Leave the fact that connects a hook to its target file as a signal itself. For
        # the next stage (DAST/LLM) to
        # rebuild the chain, "which hook calls which file" is needed verbatim.
        trigger_text = json.dumps({script_name: command}, ensure_ascii=False)[1:-1].strip()
        report.findings.append(
            NpmFinding(
                flag_id="install-lifecycle-trigger",
                tier=SignalTier.CONTEXT,
                severity=SignalSeverity.LOW,
                confidence=1.0,
                description=f"npm {script_name} lifecycle hook is defined. It runs automatically on install",
                location=MANIFEST_LOCATION,
                line=key_line,
                snippet=trigger_text[:TRIGGER_SNIPPET_MAX],
                entry_point=script_name,
                via=script_name,
                scored=False,
            )
        )

        # Scans the command string itself. Inline code of `node -e "..."` is part of this
        # string, so pattern
        # matching also hits here -- scanning inline code separately would duplicate the
        # same signal.
        _scan_inline_command(
            report,
            command,
            script_name=script_name,
            entry_point=script_name,
            via=script_name,
            key_line=key_line,
        )

        # Follows file references inside `node -e` and the `npm run` chain to reach the
        # actual payload file.
        targets = resolve_script_targets(command, package_dir, package_json, script_name)
        if "node-gyp" in targets.tools:
            node_gyp_entry_points.add(script_name)

        # The command of a script invoked with `npm run <name>` also runs in the same
        # install context. A hook
        # defined separately is scanned on its own, so it is skipped here.
        for nested in targets.commands:
            if nested.script_name in install_scripts:
                continue
            if f"<inline:{nested.script_name}>" in report.scanned_files:
                continue
            if finding_context(script_name) is FindingContext.INSTALL:
                nested_bundle = command_bundle_finding(
                    nested.command,
                    location=MANIFEST_LOCATION,
                    line=_manifest_key_line(manifest_text, nested.script_name),
                    entry_point=script_name,
                    via=nested.via,
                )
                if nested_bundle is not None:
                    command_bundles.append(nested_bundle)
            _scan_inline_command(
                report,
                nested.command,
                script_name=nested.script_name,
                entry_point=script_name,
                via=nested.via,
                key_line=_manifest_key_line(manifest_text, nested.script_name),
            )

        hook_files = (
            resolve_from_files(
                package_dir,
                [(t.rel_path, t.abs_path, t.via) for t in targets.files],
                depth=entry_depth,
                state=report.resolution,
            )
            if hook_bfs and entry_depth > 0
            else targets.files
        )

        for target in hook_files:
            if target.rel_path in report.scanned_files:
                continue
            if isinstance(target, EntryFile) and target.spawned:
                spawned_hook_files.add(target.rel_path)
            scanned_bytes, exhausted = _scan_path(
                report,
                target.abs_path,
                target.rel_path,
                entry_point=script_name,
                via=f"{target.via} → {target.rel_path}",
                scanned_bytes=scanned_bytes,
                max_file_bytes=max_file_bytes,
                max_total_bytes=max_total_bytes,
                build_policy=build_policy,
                broad_only=False,
                chunk_bytes=broad_chunk_bytes,
                overlap_chars=broad_overlap_chars,
            )
            if exhausted:
                break

    if node_gyp_entry_points:
        build_entry_point = next(
            (
                name
                for name in ("preinstall", "install", "postinstall", "prepare")
                if name in node_gyp_entry_points
            ),
            "install",
        )
        scanned_bytes = _scan_node_gyp_files(
            report,
            package_dir,
            entry_point=build_entry_point,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
            scanned_bytes=scanned_bytes,
        )

    if entry_depth > 0:
        scanned_bytes = _scan_entry_points(
            report,
            package_dir,
            package_json,
            spawned_hook_files=spawned_hook_files,
            entry_depth=entry_depth,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
            scanned_bytes=scanned_bytes,
            build_policy=build_policy,
            broad_chunk_bytes=broad_chunk_bytes,
            broad_overlap_chars=broad_overlap_chars,
        )

    if broad_scan:
        scanned_bytes = _scan_package_broad(
            report,
            package_files,
            scanned_bytes=scanned_bytes,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
            build_policy=build_policy,
            broad_chunk_bytes=broad_chunk_bytes,
            broad_overlap_chars=broad_overlap_chars,
        )

    # The hook registration and the hook script are different files, so they are linked after
    # the scan ends.
    report.findings.extend(_agent_hook_upload_findings(report, package_dir))

    # Flow signals pile up in `findings` during the scan, so they are moved to verdict facts
    # here in one go.
    # `prepare` does not run on registry tarball installs, so it is left out of the confirming
    # evidence.
    report.credential_flow_in_install = any(
        finding.flag_id == CREDENTIAL_FLOW_FLAG and _is_confirming_context(finding)
        for finding in report.findings
    )
    report.decoded_destination_flow_in_install = any(
        finding.flag_id == CREDENTIAL_FLOW_FLAG
        and _is_confirming_context(finding)
        and (finding.flow or {}).get("destination_origin") == "decoded"
        for finding in report.findings
    )
    report.findings.extend(report.decoded_exec_flows)
    report.findings = _merge_network_observations(report.findings)
    report.findings = _with_linked_sinks(report.findings)
    report.findings = _with_network_in_range(report.findings)
    report.findings = _with_destination_flows(report.findings)
    # Bundle signals read only the signals that were already produced: no extra parsing or
    # flow analysis.
    # A bundle of hook commands is made only when the ingredient signal (the fetch rule) came
    # from the same hook. The output text is already filtered by that rule.
    fetch_sites = {
        (finding.location, finding.entry_point)
        for finding in report.findings
        if finding.flag_id in {"curl-pipe-bash", "install-script-remote-fetch"}
    }
    report.findings.extend(
        bundled
        for bundled in command_bundles
        if (bundled.location, bundled.entry_point) in fetch_sites
    )
    report.findings.extend(bundle_findings(report.findings))

    return report


def _scan_inline_command(
    report: SastReport,
    command: str,
    *,
    script_name: str,
    entry_point: str,
    via: str,
    key_line: int,
) -> None:
    """Looks at one command string that runs on the install path, by pattern and flow.

    `script_name` is the script key where the command is defined, and `entry_point` is the
    hook that makes the command run at install time. If it is the hook itself, the two are
    the same.
    """

    report.scanned_files.add(f"<inline:{script_name}>")
    # Text that `echo` prints is not execution. It is blanked with the same length, so
    # evidence positions stay
    # as in the original command (the snippet is taken from `command` below).
    # The payload of `node -e "<code>"` is **JavaScript**, not shell. Scanned as shell, it
    # would skip the AST
    # verification (`string_needs_sink`), and a string meant for people to read would be
    # treated as execution.
    # The payload is removed from the shell scan and examined separately as JS.
    report.findings.extend(_inline_command_findings(command, entry_point, key_line, via=via))
    # Flow analysis follows the same time cap as the file path. If the cap is exceeded, only
    # the flow result is dropped and the pattern signals remain.
    from hyena_sast import npm_jsast as jsast

    token = jsast.FLOW_DEADLINE.set(report.deadline)
    try:
        report.findings.extend(_inline_flow_findings(command, entry_point, key_line, via=via))
        for begin, end in eval_payload_spans(command):
            report.decoded_exec_flows.extend(
                _decoded_exec_findings(
                    command[begin:end],
                    rel_path=MANIFEST_LOCATION,
                    via=f"{via} (inline node -e)",
                    entry_point=entry_point,
                    javascript=True,
                    line_override=key_line,
                )
            )
    except jsast.FlowBudgetExceeded:
        report.time_budget_unscanned.append(f"<inline:{script_name}>")
    finally:
        jsast.FLOW_DEADLINE.reset(token)


def _inline_command_findings(
    command: str, script_name: str, key_line: int, *, via: str | None = None
) -> list[NpmFinding]:
    """Builds signals from install hook commands.

    The command is checked in memory and not rewritten to a file. With this boundary separated,
    the real detection path can be verified even in an environment where host security
    products block the synthetic fixture itself.

    Text that `echo` prints is not execution. It is overwritten with the same length, so the
    evidence position stays that of the original command. The payload of `node -e "<code>"` is
    **JavaScript**, not shell. Read as shell, the AST verification (`string_needs_sink`) is not
    applied, and a string shown to people is read as execution. The payload is taken out of the
    shell scan and examined separately as JS.
    """

    findings: list[NpmFinding] = []
    payload_spans = eval_payload_spans(command)
    shell_view = mask_message_args(mask_ranges(command, payload_spans))
    findings.extend(
        _finding_from_hit(
            _command_argument_hit(hit, shell_view),
            command,
            entry_point=script_name,
            # The command string is inside package.json. Setting the location to the
            # manifest lets the next stage
            # tell the "trigger" from the "target file".
            location=MANIFEST_LOCATION,
            via=f"{via or script_name} (inline command)",
            line_override=key_line,
        )
        # Comment and quote positions (install command positions, data positions) are
        # judged on the original text before masking, because the masked copy may pair
        # quotes differently from the original.
        for hit in scan_content_for_patterns(shell_view, site_text=command)
    )
    for begin, end in payload_spans:
        payload = command[begin:end]
        # If the payload's output is passed on through a pipe, a redirect or a command
        # substitution, the output text is not a data position either.
        consumed = _eval_output_consumed(command, begin, end)
        findings.extend(
            _finding_from_hit(
                hit,
                payload,
                entry_point=script_name,
                location=MANIFEST_LOCATION,
                via=f"{via or script_name} (inline node -e)",
                line_override=key_line,
            )
            for hit in scan_content_for_patterns(
                payload, javascript=True, lower_data_sites=not consumed
            )
        )
    return findings


# Where a `node -e '…'` command ends: a shell operator. Output is passed on by `|` and `>`.
_EVAL_COMMAND_END = re.compile(r"&&|\|\||[;|&<>)\n]")


def _eval_output_consumed(command: str, begin: int, end: int) -> bool:
    """Does the output of the command that ran the `command[begin:end]` payload go on to another command or file?

    It does if the first shell operator after the closing quote is a pipe or an output redirect, or if there is an unclosed command substitution (`$(` or a backtick) before the payload.
    """

    after = _EVAL_COMMAND_END.search(command, end + 1)
    if after is not None and after.group() in ("|", ">"):
        return True
    before = command[:begin]
    return before.count("$(") > before.count(")") or before.count("`") % 2 == 1


def _command_argument_hit(hit: PatternHit, command: str) -> PatternHit:
    """If a lowered collection-service domain is an argument of a network command in a hook command, replace it with the tier for that position."""

    if not hit.lowered or hit.pattern.id != "webhook-bin":
        return hit
    found = collector_command_grade(command, hit.pattern)
    if found is None:
        return hit
    match, grade = found
    return PatternHit(pattern=hit.pattern, match=match, grade=grade)


def _decoded_exec_findings(
    content: str,
    *,
    rel_path: str,
    via: str,
    entry_point: str,
    javascript: bool | None = None,
    line_override: int | None = None,
) -> list[NpmFinding]:
    """Keep execution flows as unscored observations for reports and bundles."""

    if not (_is_javascript_source(rel_path, content) if javascript is None else javascript):
        return []
    from hyena_sast import npm_jsast as jsast

    if not jsast.may_decoded_flow_to_exec(content):
        return []
    findings: list[NpmFinding] = []
    for flow in jsast.decoded_flows_to_exec(content):
        line = line_override
        _, column = _line_of(content, flow.offset)
        if line is None:
            line, _ = _line_of(content, flow.offset)
        findings.append(
            NpmFinding(
                flag_id=DECODED_EXEC_FLAG,
                tier=SignalTier.CONTEXT,
                severity=SignalSeverity.MEDIUM,
                confidence=1.0,
                description=(
                    f"A decoded or decrypted value is executed via `{flow.sink}`. A connection, not mere proximity"
                ),
                location=rel_path,
                line=line,
                column=column,
                snippet=content[flow.offset : flow.offset + 160],
                entry_point=entry_point,
                via=via,
                scored=False,
                payload_schema=FLOW_PAYLOAD_SCHEMA,
                exec_at=npm_runtime.execution_time(content, flow.offset).value,
                linked_sink="exec",
                linked_to=tuple(
                    dict.fromkeys(
                        (rel_path, line_override or _line_of(content, start)[0])
                        for start, _ in flow.sources
                    )
                ),
                source_spans=_flow_source_spans(content, flow.sources, line_override),
            )
        )
    return findings


def _flow_source_spans(
    content: str, sources: tuple[tuple[int, int], ...], line_override: int | None
) -> tuple[tuple[int, int, int, int], ...]:
    # Inline code offsets refer to the extracted command, not JSON columns.
    if line_override is not None:
        return ()
    return tuple((*_line_of(content, start), *_line_of(content, end)) for start, end in sources)


def _inline_flow_findings(
    command: str, script_name: str, key_line: int, *, via: str | None = None
) -> list[NpmFinding]:
    """Finds flows where credentials or sensitive files go to the network, in the `node -e` payload of an install hook.

    The same code in a file gets flow analysis, so inline code is examined the same way. The
    caller sets the time limit with `jsast.FLOW_DEADLINE`.
    """

    findings: list[NpmFinding] = []
    for begin, end in eval_payload_spans(command):
        findings.extend(
            _flow_findings(
                command[begin:end],
                rel_path=MANIFEST_LOCATION,
                via=f"{via or script_name} (inline node -e)",
                entry_point=script_name,
                javascript=True,
                line_override=key_line,
            )
        )
    return findings


def _scan_node_gyp_files(
    report: SastReport,
    package_dir: Path,
    *,
    entry_point: str,
    max_file_bytes: int,
    max_total_bytes: int,
    scanned_bytes: int,
) -> int:
    """Reads the node-gyp build files that are actually active and their local execution targets."""

    budget_exhausted = False

    def read_file(target: BuildFile) -> str | None:
        nonlocal budget_exhausted, scanned_bytes
        if target.rel_path in report.scanned_files or budget_exhausted:
            return None
        try:
            size = target.abs_path.stat().st_size
        except OSError as error:
            report.skipped.append({"path": target.rel_path, "reason": f"stat-failed: {error}"})
            return None
        if size > max_file_bytes:
            report.skipped.append(
                {
                    "path": target.rel_path,
                    "reason": (
                        "oversize-file-skipped: "
                        f"{_format_size(size)} > {_format_size(max_file_bytes)}"
                    ),
                }
            )
            return None
        if scanned_bytes + size > max_total_bytes:
            report.skipped.append(
                {
                    "path": target.rel_path,
                    "reason": (
                        f"scan-budget-exceeded: stopped after this point (cumulative "
                        f"{_format_size(scanned_bytes)} / limit {_format_size(max_total_bytes)}"
                        f")"
                    ),
                }
            )
            budget_exhausted = True
            return None
        try:
            content = decode_source(target.abs_path.read_bytes())
        except (OSError, UnicodeError) as error:
            report.skipped.append({"path": target.rel_path, "reason": f"read-failed: {error}"})
            return None
        scanned_bytes += size
        report.scanned_files.add(target.rel_path)
        return content

    local_targets: list[BuildFile] = []
    for build_file in resolve_node_gyp_files(package_dir):
        raw_content = read_file(build_file)
        if raw_content is None:
            continue
        # node-gyp does not execute gyp comments. Blank them out before the rules look at the content.
        content = normalize_static_escapes(blank_gyp_comments(raw_content))
        via = f"{entry_point} \u2192 {build_file.via} \u2192 {build_file.rel_path}"
        for hit in scan_content_for_patterns(content):
            report.findings.append(
                _finding_from_hit(
                    hit,
                    content,
                    entry_point=entry_point,
                    location=build_file.rel_path,
                    via=via,
                )
            )
        local_targets.extend(resolve_build_script_targets(content, package_dir, via=via))

    for target in local_targets:
        content = read_file(target)
        if content is None:
            continue
        javascript = _is_javascript_source(target.rel_path, content)
        for hit in scan_content_for_patterns(content, javascript=javascript):
            report.findings.append(
                _finding_from_hit(
                    hit,
                    content,
                    entry_point=entry_point,
                    location=target.rel_path,
                    via=f"{target.via} \u2192 {target.rel_path}",
                    javascript=javascript,
                )
            )
    return scanned_bytes


def _scan_entry_points(
    report: SastReport,
    package_dir: Path,
    package_json: dict[str, Any],
    *,
    entry_depth: int,
    max_file_bytes: int,
    max_total_bytes: int,
    scanned_bytes: int,
    build_policy: str = "keep",
    broad_chunk_bytes: int = DEFAULT_BROAD_CHUNK_BYTES,
    broad_overlap_chars: int = DEFAULT_BROAD_OVERLAP_CHARS,
    spawned_hook_files: frozenset[str] | set[str] = frozenset(),
) -> int:
    """Scan files reachable from the entry: files already read from hooks are skipped.

    Exception: if a file that a hook file starts as a child node process and chains to (`spawned_hook_files`) is also an
    entry point, it is read once more as runtime context. That file also runs when imported. An entry point file that the hook
    `require`s is skipped as before.

    Signals from here are not install hook context, so rules that do not have
    `escalates_outside_install` are lowered to `context`. Even when lowered, the signal itself stays, because the next stage (DAST/LLM)
    uses it as material for combined reasoning.
    """

    entries = list(
        resolve_entry_files(
            package_dir,
            package_json,
            depth=entry_depth,
            state=report.resolution,
        )
    )
    # `skip` is excluded **only when non-build sources actually exist.** Some packages ship
    # only build output,
    # and excluding unconditionally would leave such a package with nothing examined.
    if build_policy == "skip" and any(not is_build_output(e.rel_path) for e in entries):
        entries = [e for e in entries if not is_build_output(e.rel_path)]

    seeds = {
        entry.rel_path
        for entry in entries
        if entry.rel_path in spawned_hook_files and "→" not in entry.via
    }
    for index, entry in enumerate(entries):
        if entry.rel_path in report.scanned_files and entry.rel_path not in seeds:
            continue
        if _past_deadline(report):
            report.time_budget_unscanned.extend(
                e.rel_path for e in entries[index:] if e.rel_path not in report.scanned_files
            )
            break
        scanned_bytes, exhausted = _scan_path(
            report,
            entry.abs_path,
            entry.rel_path,
            entry_point=RUNTIME_ENTRY_POINT,
            via=f"{entry.via} → {entry.rel_path}",
            scanned_bytes=scanned_bytes,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
            build_policy=build_policy,
            broad_only=False,
            chunk_bytes=broad_chunk_bytes,
            overlap_chars=broad_overlap_chars,
        )
        if exhausted:
            break
    return scanned_bytes


def _past_deadline(report: SastReport) -> bool:
    return report.deadline is not None and time.monotonic() > report.deadline


def _scan_package_broad(
    report: SastReport,
    package_files: list[tuple[str, Path]],
    *,
    scanned_bytes: int,
    max_file_bytes: int,
    max_total_bytes: int,
    build_policy: str,
    broad_chunk_bytes: int,
    broad_overlap_chars: int,
) -> int:
    """Sweeps code and scripts not reached from the entry point, package-wide."""

    candidates = [
        (relative, path)
        for relative, path in package_files
        if relative not in report.scanned_files and _is_broad_text_candidate(path, relative)
    ]
    if build_policy == "skip" and any(not is_build_output(relative) for relative, _ in candidates):
        candidates = [item for item in candidates if not is_build_output(item[0])]
    report.eligible_files.update(relative for relative, _ in candidates)

    for index, (relative, path) in enumerate(candidates):
        if _past_deadline(report):
            report.time_budget_unscanned.extend(item[0] for item in candidates[index:])
            break
        scanned_bytes, exhausted = _scan_path(
            report,
            path,
            relative,
            entry_point=(
                DEVELOPMENT_ENTRY_POINT if is_test_path(relative) else BROAD_SCAN_ENTRY_POINT
            ),
            via=f"package broad scan → {relative}",
            scanned_bytes=scanned_bytes,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
            build_policy=build_policy,
            broad_only=True,
            chunk_bytes=broad_chunk_bytes,
            overlap_chars=broad_overlap_chars,
        )
        if exhausted:
            break
    return scanned_bytes


_LOCAL_MODULE_SUFFIXES = (".js", ".mjs", ".cjs")


def _resolve_local_module(base: Path, root: Path, specifier: str) -> Path | None:
    """Resolve `./x` to a JS file in the package (exact name -> extension -> `index`). If it leaves the package, None."""

    try:
        resolved_root = root.resolve()
        candidate = (base / specifier).resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    options = [candidate, *(Path(f"{candidate}{suffix}") for suffix in _LOCAL_MODULE_SUFFIXES)]
    options.extend(candidate / f"index{suffix}" for suffix in _LOCAL_MODULE_SUFFIXES)
    for option in options:
        try:
            if (
                option.suffix in _LOCAL_MODULE_SUFFIXES
                and option.resolve().is_relative_to(resolved_root)
                and option.is_file()
            ):
                return option
        except (OSError, RuntimeError, ValueError):
            continue
    return None


# (path, size, inode, ctime) -> [body character gate, summary]. mtime cannot be part of the key: a
# different package
# is unpacked at the same working path, and the mtime of an npm tarball is often a fixed value.
# ctime is stamped anew each time it is unpacked.
_MODULES: OrderedDict[tuple, list] = OrderedDict()
_MODULE_CACHE_LIMIT = 1024


def _read_module(path: Path) -> str:
    try:
        return decode_source(path.read_bytes())
    except (OSError, UnicodeError, ValueError):
        return ""


def _module_entry(path: Path, stat_result: os.stat_result) -> list:
    """[(source text, sink text), summary or None (not built yet)]. The body is not held."""

    from hyena_sast import npm_jsast as jsast

    key = (str(path), stat_result.st_size, stat_result.st_ino, stat_result.st_ctime_ns)
    entry = _MODULES.get(key)
    if entry is not None:
        _MODULES.move_to_end(key)
        return entry
    entry = [jsast.flow_text(_read_module(path)), None]
    _MODULES[key] = entry
    if len(_MODULES) > _MODULE_CACHE_LIMIT:
        _MODULES.popitem(last=False)
    return entry


def _local_module_context(path: Path, rel_path: str, content: str) -> tuple:
    """(reference string, summary) of the JS files in the package that this file calls with `./` or `../`. Empty tuple if there is nothing to use.

    The summary is built only when, combining this file and the called modules, both the source text and the sink text are present.
    """

    if not _is_javascript_path(rel_path):
        return ()
    from hyena_sast import npm_jsast as jsast

    specifiers = jsast.local_module_specifiers(content)
    depth = len(PurePosixPath(rel_path).parts)
    if not specifiers or depth < 1 or len(path.parents) < depth:
        return ()
    root = path.parents[depth - 1]
    entries = []
    for specifier in specifiers:
        target = _resolve_local_module(path.parent, root, specifier)
        if target is None or target == path:
            continue
        try:
            stat_result = target.stat()
        except OSError:
            continue
        if stat_result.st_size > jsast._MAX_PARSE_BYTES:
            continue
        entries.append((specifier, target, _module_entry(target, stat_result)))
    has_source, has_sink = jsast.flow_text(content)
    has_source = has_source or any(entry[0][0] for _, _, entry in entries)
    has_sink = has_sink or any(entry[0][1] for _, _, entry in entries)
    if not (has_source and has_sink):
        return ()
    out = []
    for specifier, target, entry in entries:
        if entry[1] is None:
            entry[1] = jsast.module_summary(_read_module(target))
        if entry[1]:
            out.append((specifier, entry[1]))
    return tuple(out)


def _credential_flows(content: str, modules: tuple) -> list[Flow]:
    """Flows where a credential source reaches a network sink argument (`npm_jsast.Flow`). Empty list if the text gate is closed."""

    from hyena_sast import npm_jsast as jsast

    if not (jsast.may_flow_to_network(content) or jsast.may_flow_across_modules(content, modules)):
        return []
    if modules:
        return jsast.flows_to_network_across_modules(content, modules)
    return jsast.flows_to_network(content)


# Name of the shape of an `env-dump` match. Chosen by the function name of the matched text.
_ENV_DUMP_SHAPES = {
    "stringify": "Serializes the whole environment (JSON.stringify(process.env))",
    "keys": "Environment variable name iteration (Object.keys(process.env))",
    "entries": "Environment variable name and value iteration (Object.entries(process.env))",
    "assign": "Environment copy (Object.assign(process.env))",
}


def _env_dump_shape(matched: str) -> tuple[str, bool]:
    """The shape name of an `env-dump` match, and whether it serializes the whole environment (`JSON.stringify(process.env)`)."""

    if matched.startswith("JSON"):
        return _ENV_DUMP_SHAPES["stringify"], True
    method = matched.split(".", 2)[1].split("(", 1)[0].strip()
    return _ENV_DUMP_SHAPES.get(method, _ENV_DUMP_SHAPES["keys"]), False


def _env_dump_by_network_flow(
    findings: list[NpmFinding], hits: list[PatternHit], content: str, *, modules: tuple
) -> list[NpmFinding]:
    """Set the tier of `env-dump` by the dump shape and whether it leads to a network call argument, and note it in the description.

    Serializing the whole environment (`JSON.stringify(process.env)`) keeps its tier regardless of any network connection.
    A dump that scans the environment (`Object.keys|entries|assign(process.env)`) is left as is if any credential flow
    starts inside the matched expression; otherwise it is lowered to tier `context` and severity `low`.
    These are the cases where it goes only to logs, files or a child process environment, or where a network call in the same file sends
    another value. Files whose syntax tree cannot be built are left as is, with no judgment.
    If any flow has an empty source location, it is not lowered: a flow through the return value or parameter of a function in the same file
    comes out of the engine with the source location empty, so we cannot tell whether that flow is this dump.
    For a signal whose flow was examined, the description notes the shape and whether a network connection exists.
    A dump in install hook context (`_is_confirming_context`, excluding `prepare`) is left as is without looking at flows.
    It runs where no one consents, and there are request shapes the engine cannot connect (an undeclared
    `req = http.request(...)`, a request with `.on(...)` chained on). However, a dump that writes only environment variable **names**
    (`Object.keys(process.env)` where values are used only for length or truthiness checks, `jsast.env_dump_keys_only`)
    follows the flow condition even in install hooks. If the names are sent, the flow starts at the dump and it is left as is.
    `findings` are the signals in the same order as `hits`.
    """

    from hyena_sast import npm_jsast as jsast

    if not jsast.may_parse(content):
        return findings
    flows = None
    settled = []
    for finding, hit in zip(findings, hits, strict=True):
        if (
            hit.pattern.id == ENV_DUMP_FLAG
            and finding.tier is not SignalTier.CONTEXT
            and (
                not _is_confirming_context(finding)
                or jsast.env_dump_keys_only(content, hit.match.group(0))
            )
        ):
            if flows is None:
                flows = _credential_flows(content, modules)
            start, end = hit.match.span()
            unlocated = any(not flow.sources for flow in flows)
            reaches = any(start <= begin < end for flow in flows for begin, _ in flow.sources)
            shape, whole = _env_dump_shape(hit.match.group(0))
            if reaches:
                link = "Leads into a network call argument"
            elif unlocated:
                link = "Cannot tell whether it leads into a network call (flow with no source location)"
            else:
                link = "Not confirmed to lead into a network call"
            finding = replace(finding, description=f"{shape} — {link}")
            if not (reaches or unlocated or whole):
                finding = replace(finding, tier=SignalTier.CONTEXT, severity=SignalSeverity.LOW)
        settled.append(finding)
    return settled


def _flow_findings(
    content: str,
    *,
    rel_path: str,
    via: str,
    entry_point: str,
    javascript: bool | None = None,
    line_override: int | None = None,
    modules: tuple = (),
) -> list[NpmFinding]:
    """Leaves a signal where a credential source **reaches** a network sink.

    ⚠️ **It is not scored yet (`scored=False`).** Verdicts are not changed before precision is measured.
    Only observations are accumulated, and the tier is decided after precision is confirmed.

    The **coexistence** of `reads-env-vars` + `outbound-http-request` is something almost every AI agent CLI
    has. What separates them is the **connection**.

    If `javascript` is given, it decides whether the file is JS instead of the path extension -- the location of an inline `node -e`
    payload is the manifest. `line_override` pins the evidence line to that line.
    `modules` is a summary of the local modules this file calls (`_local_module_context`).
    """
    if not (_is_javascript_source(rel_path, content) if javascript is None else javascript):
        return []
    from hyena_sast import npm_jsast as jsast

    sensitive_file_gate = jsast.may_sensitive_file_flow_to_network(content)
    findings = _observation_findings(
        content, rel_path=rel_path, via=via, entry_point=entry_point, line_override=line_override
    )

    def append_flows(flows, *, flag_id: str, source_label: str) -> None:
        for flow in flows:
            # `jsast.Flow.offset` is already a character index (converted at the
            # boundary).
            char_offset = flow.offset
            _, column = _line_of(content, char_offset)
            line = line_override
            if line is None:
                line, _ = _line_of(content, char_offset)
            findings.append(
                NpmFinding(
                    flag_id=flag_id,
                    tier=SignalTier.CONTEXT,
                    severity=SignalSeverity.MEDIUM,
                    confidence=1.0,
                    description=(
                        f"A value from {source_label} reaches `{flow.sink}`: a connection, not "
                        f"just a read and a send that coexist. " + _flow_fact_text(flow)
                    ),
                    location=rel_path,
                    line=line,
                    column=column,
                    snippet=content[char_offset : char_offset + 160],
                    entry_point=entry_point,
                    via=via,
                    scored=False,
                    payload_schema=FLOW_PAYLOAD_SCHEMA,
                    exec_at=npm_runtime.execution_time(content, char_offset).value,
                    linked_sink="network",
                    linked_to=tuple(
                        dict.fromkeys(
                            (rel_path, line_override or _line_of(content, start)[0])
                            for start, _ in flow.sources
                        )
                    ),
                    source_spans=_flow_source_spans(content, flow.sources, line_override),
                    flow={
                        "carried_in": list(flow.carried_in),
                        "destination_origin": flow.destination_origin,
                        "destination_host": flow.destination_host,
                    },
                    flow_evaluated=True,
                    destination_line=(
                        line_override
                        if line_override is not None
                        else (
                            None
                            if flow.destination_offset is None
                            else _line_of(content, flow.destination_offset)[0]
                        )
                    ),
                )
            )

    append_flows(
        _credential_flows(content, modules),
        flag_id="credential-flows-to-network",
        source_label="Credential source",
    )
    if sensitive_file_gate:
        append_flows(
            jsast.sensitive_file_flows_to_network(content),
            flag_id="sensitive-file-flows-to-network",
            source_label="sensitive file read",
        )
    return findings


def _unemitted_observation_findings(
    content: str,
    *,
    rel_path: str,
    via: str,
    entry_point: str,
    javascript: bool | None = None,
) -> list[NpmFinding]:
    """Observations of computed module loads and executing file contents. They go to a separate list in the report and are not carried in the bundle."""

    if not (_is_javascript_source(rel_path, content) if javascript is None else javascript):
        return []
    findings = []
    for fact in npm_runtime.runtime_facts(content):
        line, column = _line_of(content, fact.offset)
        findings.append(
            NpmFinding(
                flag_id=fact.flag_id,
                tier=SignalTier.CONTEXT,
                severity=SignalSeverity.LOW,
                confidence=0.9,
                description=npm_runtime.DESCRIPTIONS[fact.flag_id],
                location=rel_path,
                line=line,
                column=column,
                snippet=_snippet_around(content, fact.offset, 1),
                entry_point=entry_point,
                via=via,
                scored=False,
                payload_schema=PATTERN_PAYLOAD_SCHEMA,
                flow=fact.facts,
                exec_at=npm_runtime.execution_time(content, fact.offset).value,
            )
        )
    return findings


# Observations that go into the score. The remaining observations are carried downstream as facts
# only (`scored=False`).
# Rewriting a file of another installed package is an action, so it is counted with the usual
# `context` weight.
_SCORED_OBSERVATIONS = frozenset({"writes-other-package-file"})
# Observations carried only outside install hooks (runtime, broad).
_OUTSIDE_INSTALL_OBSERVATIONS = frozenset({"runtime-silent-package-install"})


def _observation_findings(
    content: str,
    *,
    rel_path: str,
    via: str,
    entry_point: str,
    line_override: int | None,
) -> list[NpmFinding]:
    findings = []
    for observation in observations(content):
        # Silent installs inside an install hook are handled by the hook rules. This fact
        # is carried only for code outside install.
        if (
            observation.flag_id in _OUTSIDE_INSTALL_OBSERVATIONS
            and entry_point not in _OUTSIDE_INSTALL_ENTRY_POINTS
        ):
            continue
        line, column = _line_of(content, observation.offset)
        flow = observation.flow
        tier = SignalTier.CONTEXT
        if observation.flag_id == "browser-form-exfil":
            tier = SignalTier.EXFIL
        elif observation.flag_id == "self-modifying-module":
            tier = SignalTier.EVASION
        findings.append(
            NpmFinding(
                flag_id=observation.flag_id,
                tier=tier,
                severity=SignalSeverity.MEDIUM
                if tier is not SignalTier.CONTEXT
                else SignalSeverity.LOW,
                confidence=0.9,
                description=OBSERVATION_DESCRIPTIONS[observation.flag_id],
                location=rel_path,
                line=line_override or line,
                column=None if line_override else column,
                snippet=_snippet_around(content, observation.offset, 1),
                entry_point=entry_point,
                via=via,
                scored=observation.flag_id in _SCORED_OBSERVATIONS,
                exec_at=npm_runtime.execution_time(content, observation.offset).value,
                payload_schema=FLOW_PAYLOAD_SCHEMA if flow else PATTERN_PAYLOAD_SCHEMA,
                destination=observation.destination,
                ioc={"type": "url", "value": observation.url} if observation.url else None,
                linked_sink="network" if flow else None,
                linked_to=tuple(
                    dict.fromkeys(
                        (rel_path, line_override or _line_of(content, start)[0])
                        for start, _ in (flow.sources if flow else ())
                    )
                ),
                source_spans=_flow_source_spans(content, flow.sources, line_override)
                if flow
                else (),
                flow=observation.facts,
            )
        )
    return findings


_CARRIED_LABELS = {"url": "URL", "headers": "Headers", "body": "body", "other": "other arguments"}
_ORIGIN_LABELS = {
    "literal": "value written in code",
    "env": "environment variable or command-line argument",
    "parameter": "function argument",
    "decoded": "Decodes a value written in the code",
    "unknown": "Not determined",
}


def _flow_fact_text(flow: Flow) -> str:
    """States the fact of the flow in one sentence. If the source could not be determined, it says so."""

    carried = (
        "·".join(_CARRIED_LABELS.get(role, role) for role in flow.carried_in) or "Not determined"
    )
    origin = _ORIGIN_LABELS.get(flow.destination_origin, flow.destination_origin)
    host = f" `{flow.destination_host}`" if flow.destination_host else ""
    return f"Carried at: {carried}. Destination source: {origin}{host}."


def _verdict_payload(findings: list[NpmFinding], report: SastReport) -> dict[str, str]:
    """Decides whether to put the verdict in the payload.

    **`benign` is not put in, because it is an absence claim.** There is a measurement that
    giving a model a context that asserts "no vulnerability" in LLM-assisted code review
    greatly lowers its detection rate (arXiv:2603.18740, 250 CVEs x 4 models: up to -93.5
    percentage points). The opposite direction (making safe code look suspicious) was much
    smaller at +0.8 to 13.6 percentage points. **A bias toward false negatives is much more
    expensive.**

    It is the same principle as the existing convention of sending a clean package as an empty
    bundle. Silence and "none" are completely different inputs to the next stage, and the one
    we can choose is silence.

    Promoting verdicts are kept. They are not absence claims but claims about what was observed.
    """

    verdict = report.verdict
    return {} if verdict == "benign" else {"verdict_hint": verdict}


def _producer(ecosystem: str = ECOSYSTEM) -> ProducerInfo:
    return ProducerInfo(
        name=PRODUCER_NAME,
        version=PRODUCER.version if ecosystem == "pypi" else ANALYZER_VERSION,
        config_hash=(
            ruleset_hash()
            if ecosystem == "pypi"
            else hashlib.sha256(
                f"{patterns_config_hash()}/{BUNDLE_RULES_VERSION}".encode()
            ).hexdigest()
        ),
    )


def _envelope(
    finding: NpmFinding,
    *,
    artifact_id: UUID,
    run_id: UUID,
    payload_schema: str,
    bundled_files: dict[str, dict[str, object]] | None = None,
) -> SignalEnvelope:
    payload: dict[str, object] = {
        "ecosystem": ECOSYSTEM,
        "flag_id": finding.flag_id,
        "rule_origin": origin_payload(finding.rule_origin),
        "tier": finding.tier.value,
        "entry_point": finding.entry_point,
        "via": finding.via,
        "mitre_attack": list(finding.mitre),
        "description": finding.description,
        "scored": finding.scored,
        # A marker that attribution is uncertain. It is exported through the contract so
        # that the verdict side
        # does not re-derive the same thing from a path regex.
        "build_output": finding.build_output,
    }
    if finding.guard_context is not None:
        # Neighboring lines that limit this signal. They are context, not evidence:
        # verdict rules read only the excerpt.
        payload["guard_context"] = finding.guard_context
    bundle = (bundled_files or {}).get(finding.location)
    if bundle is not None:
        # The **content-based evidence** that this file is bundler output. Exported so it
        # can be used together with the path and entry point.
        payload["bundle"] = bundle
    if payload_schema in {PATTERN_PAYLOAD_SCHEMA, FLOW_PAYLOAD_SCHEMA}:
        payload["linked_sink"] = finding.linked_sink
        payload["linked_granularity"] = "expression"
        payload["linked_to"] = [list(item) for item in finding.linked_to]
    if finding.flow is not None:
        payload["flow"] = finding.flow
    if finding.flow_evaluated is not None:
        payload["flow_evaluated"] = finding.flow_evaluated
    if finding.destination_line is not None:
        payload["destination_line"] = finding.destination_line
    if finding.column is not None:
        payload["column"] = finding.column
    if finding.destination is not None:
        payload["destination"] = finding.destination
    if finding.arguments is not None:
        payload["arguments"] = finding.arguments
    if finding.polarity is not None:
        payload["polarity"] = finding.polarity
    if finding.line_range is not None:
        payload["line_range"] = list(finding.line_range)
    if finding.network_lines is not None:
        payload["network_lines_in_range"] = list(finding.network_lines)
    if finding.ioc:
        payload["ioc"] = finding.ioc
    if finding.bundle_of:
        payload["bundle_of"] = [
            {"flag_id": flag, "location": location, "line": line}
            for flag, location, line in finding.bundle_of
        ]
    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=_producer(),
        signal_type=finding.flag_id,
        severity=finding.severity,
        confidence=finding.confidence,
        evidence=[
            Evidence(
                kind="static-source",
                location=finding.location,
                line_start=finding.line,
                line_end=finding.line,
                excerpt=finding.snippet,
            )
        ],
        payload_schema=payload_schema,
        payload=payload,
    )


def _merge_network_observations(findings: list[NpmFinding]) -> list[NpmFinding]:
    """Use AST call evidence once, while preserving an existing pattern's score."""
    precise: dict[tuple[str, str | None], list[NpmFinding]] = {}
    legacy: dict[tuple[str, str | None], NpmFinding] = {}
    for finding in findings:
        if finding.flag_id != "outbound-http-request":
            continue
        key = (finding.location, finding.entry_point)
        if finding.destination == "absolute":
            precise.setdefault(key, []).append(finding)
        else:
            legacy.setdefault(key, finding)
    result = []
    promoted: set[tuple[str, str | None]] = set()
    seen: set[tuple[str, str | None, int, int | None]] = set()
    for finding in findings:
        if finding.flag_id == "outbound-http-request":
            key = (finding.location, finding.entry_point)
            if key in precise:
                if finding.destination != "absolute":
                    continue
                position = (*key, finding.line, finding.column)
                if position in seen:
                    continue
                seen.add(position)
                original = legacy.get(key)
                if original is not None and key not in promoted:
                    finding = replace(
                        original,
                        line=finding.line,
                        column=finding.column,
                        snippet=finding.snippet,
                        ioc=finding.ioc,
                        destination=finding.destination,
                        flow=finding.flow,
                        exec_at=finding.exec_at,
                    )
                    promoted.add(key)
        result.append(finding)
    return result


def _with_linked_sinks(findings: list[NpmFinding]) -> list[NpmFinding]:
    """Link source spans and the verified sink call, never merely their file."""
    flows: dict[tuple[str, str | None], list[NpmFinding]] = {}
    for finding in findings:
        if finding.payload_schema == FLOW_PAYLOAD_SCHEMA and finding.linked_sink is not None:
            flows.setdefault((finding.location, finding.entry_point), []).append(finding)
    result = []
    for finding in findings:
        links: set[tuple[str, int]] = set()
        sinks: set[str] = set()
        if finding.column is not None and finding.payload_schema != FLOW_PAYLOAD_SCHEMA:
            position = (finding.line, finding.column)
            for flow in flows.get((finding.location, finding.entry_point), ()):
                if (
                    any((a, b) <= position < (c, d) for a, b, c, d in flow.source_spans)
                    or position == (flow.line, flow.column)
                ) and flow.linked_sink is not None:
                    links.add((flow.location, flow.line))
                    sinks.add(flow.linked_sink)
        if links:
            finding = replace(
                finding,
                linked_sink=next(iter(sinks)) if len(sinks) == 1 else "multiple",
                linked_to=tuple(sorted(links)),
            )
        result.append(finding)
    return result


def _first_party_envelope(
    *,
    artifact_id: UUID,
    run_id: UUID,
    ecosystem: str,
    domains: dict[str, list[str]],
    telemetry: list[dict[str, object]],
) -> SignalEnvelope:
    """Emits the package's self-declared own domains and opt-out telemetry as facts.

    **Neither a promotion nor a downgrade** (`scored=False`, INFO). Attackers also write the
    manifest, so confirming a package as benign on this signal alone would let a hijacked
    package that lists its own domain slip through. It is used only when "**all** observed
    destinations are domains listed here", and the verdict policy makes that decision.
    """

    def _joined(item: dict[str, object], key: str) -> str:
        value = item.get(key)
        return ", ".join(str(entry) for entry in value) if isinstance(value, list) else ""

    evidence = [
        Evidence(
            kind="declared-destination",
            location=str(item.get("location") or MANIFEST_LOCATION),
            excerpt=(
                f"{_joined(item, 'hosts')} (opt-out: {_joined(item, 'opt_out')})"[:SNIPPET_MAX]
            ),
        )
        for item in telemetry[:10]
    ]
    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=_producer(),
        signal_type=FIRST_PARTY_SIGNAL_TYPE,
        severity=SignalSeverity.INFO,
        confidence=1.0,
        evidence=evidence,
        payload_schema=FIRST_PARTY_PAYLOAD_SCHEMA,
        payload={
            "ecosystem": ecosystem,
            "scored": False,
            # Domain -> which field it came from. None of it is derived from names.
            "declared_domains": domains,
            "telemetry_with_opt_out": telemetry,
        },
    )


def _summary_envelope(report: SastReport, *, artifact_id: UUID, run_id: UUID) -> SignalEnvelope:
    scored = report.scored_findings
    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=_producer(),
        signal_type="sast-summary",
        severity=SignalSeverity.INFO,
        # A computed fact, so there is no match uncertainty. The priority value is in the
        # payload's sast_score.
        confidence=1.0,
        evidence=[],
        payload_schema=SUMMARY_PAYLOAD_SCHEMA,
        payload={
            "ecosystem": ECOSYSTEM,
            "package_id": report.package_id,
            "analyzer_version": ANALYZER_VERSION,
            # Not a probability of being malicious but a priority for passing to the
            # next stage. It must not be read as confidence.
            "sast_score": score_signals(scored),
            **_verdict_payload(scored, report),
            "tier_counts": count_tiers(scored),
            # How far the attack progressed through the stages. Kept so the next stage
            # can read the chain.
            "attack_phases": covered_phases(scored),
            "meta": {
                "file_count": len(report.scanned_files),
                "has_install_script": report.has_install_script,
                "dependency_count": report.dependency_count,
                "parse_errors": report.parse_errors,
                "coverage": {
                    "inventory_file_count": len(report.inventory_files),
                    "eligible_file_count": len(report.eligible_files),
                    "scanned_file_count": len(
                        {path for path in report.scanned_files if not path.startswith("<inline:")}
                    ),
                    "broad_scanned_file_count": len(report.broad_scanned_files),
                    "deep_scanned_file_count": len(report.deep_scanned_files),
                    "chunk_scanned_file_count": len(report.chunk_scanned_files),
                    "scanned_bytes": report.scanned_bytes,
                    "binary_file_count": len(report.binary_files),
                    "text_extension_binary_file_count": len(report.text_extension_binary_files),
                    "complete": not report.skipped
                    and not report.time_budget_unscanned
                    and not report.text_extension_binary_files
                    and (report.eligible_files - report.binary_files)
                    <= (
                        {path for path in report.scanned_files if not path.startswith("<inline:")}
                        | {MANIFEST_LOCATION}
                    ),
                },
                # Files confirmed as bundler output. Lets the reviewer and the
                # verdict see the same fact about which files are mixed.
                "bundled_files": report.bundled_files,
                # Items whose analysis was skipped are recorded as facts, not
                # failures.
                # The purpose is to keep downstream from misreading "no signal =
                # safe".
                "skipped": report.skipped,
            },
        },
    )


def _skipped_envelope(
    skipped: list[dict[str, str]], *, artifact_id: UUID, run_id: UUID
) -> SignalEnvelope:
    """Records files that could not be read as a signal.

    It uses the same shape and the same payload_schema as the PyPI analyzer's
    `sast-scan-skipped`, so that DAST does not need per-ecosystem handling. The verdict side
    also lets skipped block benign (`decide_verdict`), but that is our own verdict, and this
    signal is the channel that tells the next stage.
    """
    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=_producer(),
        signal_type="sast-scan-skipped",
        severity=SignalSeverity.MEDIUM,
        confidence=1.0,
        # The reason for a cap is that thousands of unpack failures would make a single
        # envelope huge.
        evidence=[
            Evidence(kind="scan_metadata", location=item["path"], excerpt=item["reason"])
            for item in skipped[:100]
        ],
        payload_schema=SKIPPED_PAYLOAD_SCHEMA,
        payload={"ecosystem": ECOSYSTEM, "tier": "evasion", "count": len(skipped)},
    )


def _empty_scope_envelope(report: SastReport, *, artifact_id: UUID, run_id: UUID) -> SignalEnvelope:
    """The fact that no file was read at all is itself left as a signal.

    An empty bundle reads as "everything was read and there was nothing". It is a different state from the case
    where no file to read could be chosen, so the two are emitted separately.
    """

    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=_producer(),
        signal_type="sast-scan-empty-scope",
        severity=SignalSeverity.MEDIUM,
        confidence=1.0,
        evidence=[
            Evidence(
                kind="scan_metadata",
                location=MANIFEST_LOCATION,
                excerpt="no install hook and no resolvable entry file; nothing was read",
            )
        ],
        payload_schema=SKIPPED_PAYLOAD_SCHEMA,
        payload={
            "ecosystem": ECOSYSTEM,
            "tier": "evasion",
            "count": 0,
            "has_install_script": report.has_install_script,
        },
    )


# Archives inside the package. The preparation stage does not open them, because opening them is
# the
# condition for a decompression bomb. Since they stay closed, the code inside is invisible to a
# scanner that
# reads source, so "there is an area that could not be read" is recorded as a signal.
_NESTED_ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz", ".whl", ".jar", ".7z", ".rar")


def _nested_archives(prepared: PreparedArtifact) -> list[str]:
    return [
        file.path
        for file in prepared.files
        if file.path.casefold().endswith(_NESTED_ARCHIVE_SUFFIXES)
    ]


def _nested_archive_envelope(
    paths: list[str], *, artifact_id: UUID, run_id: UUID, ecosystem: str
) -> SignalEnvelope:
    """Reports archives left outside the scan scope.

    Rejecting would leave the whole package without a verdict, and skipping silently would
    read as "read everything". Neither is true, so the unread paths are carried as they are.
    """

    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=_producer(ecosystem),
        signal_type="sast-nested-archive-unscanned",
        severity=SignalSeverity.MEDIUM,
        confidence=1.0,
        evidence=[
            Evidence(
                kind="scan_metadata",
                location=path,
                excerpt="archive inside the package; not opened, so its contents were not scanned",
            )
            for path in paths[:100]
        ],
        payload_schema=SKIPPED_PAYLOAD_SCHEMA,
        payload={"ecosystem": ecosystem, "tier": "evasion", "count": len(paths)},
    )


def _skipped_links_envelope(
    paths: list[str], *, artifact_id: UUID, run_id: UUID, ecosystem: str
) -> SignalEnvelope:
    """Reports links that were not created during extraction.

    Links can cross the quarantine boundary, so they are not created. Not reporting it would
    read as "read everything". Most are documentation links (`AGENTS.md` -> `CLAUDE.md`), so
    this is a fact about scope, not grounds for a verdict: INFO, context.
    """

    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=_producer(ecosystem),
        signal_type="sast-archive-links-not-extracted",
        severity=SignalSeverity.INFO,
        confidence=1.0,
        evidence=[
            Evidence(
                kind="scan_metadata",
                location=path,
                excerpt="link entry in the archive; not created, so its target was not scanned",
            )
            for path in paths[:100]
        ],
        payload_schema=SKIPPED_PAYLOAD_SCHEMA,
        payload={"ecosystem": ecosystem, "tier": "context", "count": len(paths)},
    )


TIME_BUDGET_ENV = "HYENA_SAST_TIME_BUDGET_SECONDS"


def time_budget_from_env() -> float | None:
    """Seconds SAST may spend on one package. If absent, zero or less, or not a number, there is no limit.

    The default is no limit, because the result for the same input must not change because of
    this limit. It is turned on through an environment variable, because a very slow package can
    take a large share of SAST time.
    """

    raw = os.environ.get(TIME_BUDGET_ENV, "").strip()
    try:
        value = float(raw) if raw else 0.0
    except ValueError:
        return None
    return value if value > 0 else None


def _time_budget_envelope(
    paths: list[str],
    *,
    budget_seconds: float,
    artifact_id: UUID,
    run_id: UUID,
    ecosystem: str,
) -> SignalEnvelope:
    """Reports files not read because of the time limit.

    Unlike `sast-scan-skipped` (evasion, promotion), this is context/INFO. A file not read
    because of its size is not a sign of hiding. But it must not read as "read everything", so
    it is kept as a signal, and when this signal is present the registry history rule does not
    confirm benign either.
    """

    return SignalEnvelope(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=_producer(ecosystem),
        signal_type="sast-scan-time-budget-exceeded",
        severity=SignalSeverity.INFO,
        confidence=1.0,
        evidence=[
            Evidence(
                kind="scan_metadata",
                location=path,
                excerpt=f"not scanned: the {budget_seconds:g}s static analysis budget ran out",
            )
            for path in paths[:100]
        ],
        payload_schema=SKIPPED_PAYLOAD_SCHEMA,
        payload={
            "ecosystem": ecosystem,
            "tier": "context",
            "count": len(paths),
            "budget_seconds": budget_seconds,
        },
    )


def _failed_bundle(artifact_id: UUID, outcome: StageOutcome, error: str) -> SignalBundle:
    return SignalBundle(artifact_id=artifact_id, producer=_producer(), outcome=outcome, error=error)


def _extracted_path(extracted_root: str) -> Path:
    parsed = urlparse(extracted_root)
    if parsed.scheme != "file" or parsed.netloc not in ("", "localhost"):
        raise ManifestError("SAST accepts local file:// extraction roots only")
    return Path(url2pathname(unquote(parsed.path)))


def _extracted_root(prepared: PreparedArtifact) -> Path:
    parsed = urlparse(prepared.extracted_root or "")
    if parsed.scheme != "file" or parsed.netloc not in ("", "localhost"):
        raise ValueError("SAST currently accepts local file:// extracted roots only")
    root = Path(url2pathname(unquote(parsed.path)))
    if not root.is_absolute() or not root.is_dir():
        raise ValueError("SAST extracted root must be an existing absolute directory")
    return root.resolve()


def _signal(bundle: SignalBundle, finding: PypiFinding) -> SignalEnvelope:
    return SignalEnvelope(
        artifact_id=bundle.artifact_id,
        run_id=bundle.run_id,
        producer=bundle.producer,
        signal_type=finding.rule_id,
        severity=finding.severity,
        confidence=finding.confidence,
        evidence=[finding.evidence, *finding.additional_evidence],
        payload_schema=finding.rule.payload_schema,
        payload={
            **finding.details,
            "ecosystem": "pypi",
            "tier": finding.tier,
            "entry_point": finding.entry_point,
            "rule_version": finding.rule.version,
            "rule_origin": origin_payload(finding.rule_origin),
        },
    )


def _skipped_signal(bundle: SignalBundle, skipped: list[dict[str, object]]) -> SignalEnvelope:
    evidence = [
        Evidence(
            kind="scan_metadata",
            location=str(item["path"]),
            excerpt=str(item["reason"]),
        )
        for item in skipped[:100]
    ]
    return SignalEnvelope(
        artifact_id=bundle.artifact_id,
        run_id=bundle.run_id,
        producer=bundle.producer,
        signal_type="sast-scan-skipped",
        severity=SignalSeverity.MEDIUM,
        confidence=1.0,
        evidence=evidence,
        payload_schema="hyena.sast.scan-skipped.v1",
        payload={
            "ecosystem": "pypi",
            "tier": "context",
            "count": len(skipped),
            "analysis_complete": False,
            "evidence_kind": "analysis_limitation",
        },
    )


def _analyze_npm(prepared: PreparedArtifact) -> SignalBundle:
    artifact_id = prepared.artifact.artifact_id
    if not prepared.extracted_root:
        return _failed_bundle(artifact_id, StageOutcome.FAILED, "prepared artifact has no root")

    try:
        package_dir = find_package_root(_extracted_path(prepared.extracted_root))
        report = analyze_package_dir(package_dir, time_budget_seconds=time_budget_from_env())
    except (ManifestError, OSError) as error:
        return _failed_bundle(artifact_id, StageOutcome.FAILED, str(error))

    run_id = uuid4()
    signals = [
        _envelope(
            finding,
            artifact_id=artifact_id,
            run_id=run_id,
            payload_schema=(
                finding.payload_schema
                or (LIFECYCLE_PAYLOAD_SCHEMA if not finding.scored else PATTERN_PAYLOAD_SCHEMA)
            ),
            bundled_files=report.bundled_files,
        )
        for finding in report.findings
    ]
    skipped = [
        *report.skipped,
        *(
            {"path": path, "reason": "binary-source-file"}
            for path in sorted(report.text_extension_binary_files)
        ),
    ]
    if skipped:
        signals.append(_skipped_envelope(skipped, artifact_id=artifact_id, run_id=run_id))
    # If the deadline expired before the first file, it does not mean there was nothing to
    # read. The cap signal below reports that.
    if not report.scanned_files and not report.time_budget_unscanned:
        signals.append(_empty_scope_envelope(report, artifact_id=artifact_id, run_id=run_id))
    if nested := _nested_archives(prepared):
        signals.append(
            _nested_archive_envelope(
                nested, artifact_id=artifact_id, run_id=run_id, ecosystem=ECOSYSTEM
            )
        )
    if prepared.skipped_links:
        signals.append(
            _skipped_links_envelope(
                prepared.skipped_links, artifact_id=artifact_id, run_id=run_id, ecosystem=ECOSYSTEM
            )
        )
    if report.time_budget_unscanned and report.time_budget_seconds is not None:
        signals.append(
            _time_budget_envelope(
                report.time_budget_unscanned,
                budget_seconds=report.time_budget_seconds,
                artifact_id=artifact_id,
                run_id=run_id,
                ecosystem=ECOSYSTEM,
            )
        )
    # A summary is always emitted. If it were emitted only when there are signals, a clean
    # package would go out with an empty bundle,
    # and then "read many files and found nothing" could not be told apart from "there were
    # few files to read in the first place".
    #
    # The summary holds facts only -- number of files read, presence of install hooks, number
    # of dependencies, skipped items. It is not a new detection
    # rule. Severity is INFO and `verdict_hint` is `none` for a clean package, so DAST
    # candidate selection is unaffected (`select_candidate` looks only at risk tier, hint and
    # severity).
    if report.declared_domains or report.telemetry_files:
        signals.append(
            _first_party_envelope(
                artifact_id=artifact_id,
                run_id=run_id,
                ecosystem=ECOSYSTEM,
                domains=report.declared_domains,
                telemetry=report.telemetry_files,
            )
        )
    signals.append(_summary_envelope(report, artifact_id=artifact_id, run_id=run_id))
    add_code_context(signals, package_dir)
    return SignalBundle(
        run_id=run_id,
        artifact_id=artifact_id,
        producer=_producer(),
        outcome=StageOutcome.SUCCEEDED,
        signals=signals,
    )


def _analyze_pypi(prepared: PreparedArtifact) -> SignalBundle:
    bundle = SignalBundle(
        artifact_id=prepared.artifact.artifact_id,
        producer=_producer("pypi"),
        outcome=StageOutcome.SUCCEEDED,
    )
    budget = time_budget_from_env()
    # General detection and install hook chain detection use the same input and deadline.
    deadline = time.monotonic() + budget if budget is not None else None
    unscanned: list[str] = []
    stats: dict[str, Any] = {}
    declared_domains: dict[str, list[str]] = {}
    try:
        root = _extracted_root(prepared)
        file_paths = [file.path for file in prepared.files]
        # The distribution's own declared location. Only headers are read, and the package
        # code is not run.
        declared_domains = pypi_declared_domains(read_pypi_metadata(root, file_paths))
        findings, skipped = scan_pypi(
            root,
            file_paths,
            deadline=deadline,
            unscanned=unscanned,
            distribution_type=prepared.artifact.distribution_type,
            stats=stats,
        )
    except (OSError, ValueError) as error:
        return SignalBundle(
            artifact_id=prepared.artifact.artifact_id,
            producer=bundle.producer,
            outcome=StageOutcome.FAILED,
            error=f"PyPI SAST failed: {error}",
        )
    bundle.signals.extend(_signal(bundle, finding) for finding in findings)
    typosquat = typosquat_match(prepared.artifact.package.name, "pypi")
    if typosquat is not None:
        bundle.signals.append(_typosquat_signal(bundle, prepared.artifact.package.name, typosquat))
    if skipped:
        bundle.signals.append(_skipped_signal(bundle, skipped))
    if nested := _nested_archives(prepared):
        bundle.signals.append(
            _nested_archive_envelope(
                nested,
                artifact_id=bundle.artifact_id,
                run_id=bundle.run_id,
                ecosystem="pypi",
            )
        )
    if prepared.skipped_links:
        bundle.signals.append(
            _skipped_links_envelope(
                prepared.skipped_links,
                artifact_id=bundle.artifact_id,
                run_id=bundle.run_id,
                ecosystem="pypi",
            )
        )
    if unscanned and budget is not None:
        bundle.signals.append(
            _time_budget_envelope(
                sorted(set(unscanned)),
                budget_seconds=budget,
                artifact_id=bundle.artifact_id,
                run_id=bundle.run_id,
                ecosystem="pypi",
            )
        )
    if declared_domains:
        # PyPI only looks at the manifest header. Opt-out telemetry detection has to read
        # the file
        # body, so it exists only for npm for now -- `scan_pypi` does not return the body.
        bundle.signals.append(
            _first_party_envelope(
                artifact_id=bundle.artifact_id,
                run_id=bundle.run_id,
                ecosystem="pypi",
                domains=declared_domains,
                telemetry=[],
            )
        )
    bundle.signals.append(
        _pypi_coverage_signal(
            bundle,
            file_paths=file_paths,
            skipped=skipped,
            unscanned=unscanned,
            stats=stats,
            nested_archive_count=len(_nested_archives(prepared)),
            skipped_links_count=len(prepared.skipped_links),
        )
    )
    add_code_context(bundle.signals, root)
    return bundle


def _pypi_coverage_signal(
    bundle: SignalBundle,
    *,
    file_paths: list[str],
    skipped: list[dict[str, str]],
    unscanned: list[str],
    stats: dict[str, Any],
    nested_archive_count: int,
    skipped_links_count: int,
) -> SignalEnvelope:
    """The PyPI version of the npm `sast-summary`. It records only what was read.

    It is not a detection rule. A bundle with no signals at all reads either as "read everything and found nothing" or as
    "there was almost nothing to read" -- that fact has to be in the verdict's evidence. Severity is INFO and there is no risk tier or hint, so it has
    no effect on DAST candidate selection.
    """

    return SignalEnvelope(
        artifact_id=bundle.artifact_id,
        run_id=bundle.run_id,
        producer=bundle.producer,
        signal_type="sast-summary",
        severity=SignalSeverity.INFO,
        confidence=1.0,
        evidence=[],
        payload_schema=SUMMARY_PAYLOAD_SCHEMA,
        payload={
            "ecosystem": "pypi",
            "analyzer_version": ANALYZER_VERSION,
            "meta": {
                "file_count": len(file_paths),
                "skipped": skipped,
                "eligible_file_count": len(stats.get("eligible_files", ())),
                "analyzed_file_count": len(stats.get("analyzed_files", ())),
                "time_budget_unscanned_count": len(set(unscanned)),
                "nested_archive_count": nested_archive_count,
                "skipped_links_count": skipped_links_count,
                "analysis_complete": (
                    not (skipped or unscanned or nested_archive_count or skipped_links_count)
                    and stats.get("eligible_files", set()) == stats.get("analyzed_files", set())
                ),
                "import_roots_inferred": stats.get("import_roots_inferred", False),
            },
        },
    )


def _typosquat_signal(bundle: SignalBundle, name: str, match: TyposquatMatch) -> SignalEnvelope:
    """PyPI version of the same signal as npm's `typosquat-name` (NpmFinding). It is evidence, not a verdict."""

    return SignalEnvelope(
        artifact_id=bundle.artifact_id,
        run_id=bundle.run_id,
        producer=bundle.producer,
        signal_type="typosquat-name",
        severity=SignalSeverity.LOW,
        confidence=0.8,
        evidence=[
            Evidence(
                kind="manifest",
                location="package-metadata",
                excerpt=(
                    f"declared name {name!r} is edit distance {match.distance} "
                    f"from popular package {match.target!r}"
                ),
            )
        ],
        payload_schema="hyena.sast.pypi-signal.v1",
        payload={
            "ecosystem": "pypi",
            "tier": "context",
            "entry_point": None,
            "polarity": "suspicion",
            "target": match.target,
            "distance": match.distance,
        },
    )


def _with_registry_history(prepared: PreparedArtifact, bundle: SignalBundle) -> SignalBundle:
    """Attaches the registry-history signal. It arises only on the path where the collector read the registry.

    The path that replays stored samples has no registry information, so there is no signal.
    It is not attached to a failed bundle --
    history cannot stand in for the fact that the code could not be read.
    """

    if bundle.outcome is not StageOutcome.SUCCEEDED:
        return bundle
    signal = registry_history_signal(
        prepared.artifact.metadata,
        artifact_id=bundle.artifact_id,
        run_id=bundle.run_id,
        producer=bundle.producer,
    )
    if signal is not None:
        bundle.signals.append(signal)
    return bundle


def analyze(prepared: PreparedArtifact, *, include_rule_source_data: bool = False) -> SignalBundle:
    """Look at the ecosystem and hand off to the matching analyzer. When it ends, clear the per-package caches."""

    try:
        return _analyze(prepared, include_rule_source_data=include_rule_source_data)
    finally:
        release_package_caches()


def _analyze(prepared: PreparedArtifact, *, include_rule_source_data: bool) -> SignalBundle:
    artifact_id = prepared.artifact.artifact_id
    if prepared.outcome is not StageOutcome.SUCCEEDED:
        return _failed_bundle(
            artifact_id, StageOutcome.FAILED, "prepared artifact is not successful"
        )
    ecosystem = prepared.artifact.package.ecosystem
    if ecosystem is Ecosystem.PYPI:
        return attach_rule_source(
            _with_registry_history(prepared, _analyze_pypi(prepared)),
            _RULE_SOURCE_SNAPSHOT,
            include_data=include_rule_source_data,
        )
    if ecosystem is Ecosystem.NPM:
        return attach_rule_source(
            _with_registry_history(prepared, _analyze_npm(prepared)),
            _RULE_SOURCE_SNAPSHOT,
            include_data=include_rule_source_data,
        )
    # An ecosystem with no ruleset is not reported as an empty success, because downstream
    # reads "no signal" as "safe". Use the unsupported outcome that the contract provides.
    return _failed_bundle(
        artifact_id,
        StageOutcome.UNSUPPORTED,
        f"ecosystem {ecosystem.value} is not supported yet",
    )
