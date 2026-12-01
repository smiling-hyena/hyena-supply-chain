"""Static-only PyPI package analysis.

The analyzer treats every file as attacker-controlled data. It never imports package modules,
invokes a build backend, or executes package-provided commands.
"""

from __future__ import annotations

import ast
import base64
import binascii
import configparser
import contextlib
import io
import ipaddress
import pickletools
import re
import shlex
import time
import tokenize
import tomllib
import warnings
import zipfile
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, overload
from urllib.parse import urlparse

from hyena_contracts import Evidence, SignalSeverity

from hyena_sast.pypi_build_scripts import packaged_setup_modules
from hyena_sast.pypi_rules import Finding, finding_at
from hyena_sast.pypi_syntax import (
    analysis_memo,
    ast_nodes,
    cached_mapping,
    file_analysis,
    parent_map,
    parse_python,
    parsing_session,
)

from .pypi_file_payloads import decoded_file_executions
from .pypi_function_bindings import (
    FunctionBindings,
    constant_truth,
    guarded_function_bindings,
)
from .pypi_interprocedural_files import analyze_file_effects

SCAN_SCOPE = "artifact-aware-source-and-install-chains-v1"

MAX_FILE_BYTES = 100 * 1024 * 1024
MAX_PACKAGE_BYTES = 512 * 1024 * 1024
# Build and install files are analysed past the package deadline; at most this much longer.
REQUIRED_FILE_GRACE_SECONDS = 60.0


class AnalysisBudgetExceeded(RuntimeError):
    """The package's SAST time budget ran out inside one file's analysis."""


# Set by `scan_pypi` around one file's analysis: a `time.monotonic()` deadline for that
# file, or None when the deployment sets no budget. Checking only between files let one
# file hold a worker far past the budget.
_FILE_DEADLINE: ContextVar[float | None] = ContextVar("hyena_sast_pypi_file_deadline", default=None)
_SCAN_DIAGNOSTICS: ContextVar[tuple[str, list[dict[str, Any]]] | None] = ContextVar(
    "hyena_sast_pypi_diagnostics", default=None
)
_deadline_checks = 0


def _note_analysis_limit(reason: str) -> None:
    diagnostic = _SCAN_DIAGNOSTICS.get()
    if diagnostic is not None:
        item = {"path": diagnostic[0], "reason": reason}
        if item not in diagnostic[1]:
            diagnostic[1].append(item)


def _check_file_deadline(*, force: bool = False) -> None:
    """Raise `AnalysisBudgetExceeded` once the current file's deadline has passed.

    Called from helpers every detector goes through; the clock is read every 1024 calls.
    """

    global _deadline_checks
    _deadline_checks += 1
    if not force and _deadline_checks & 0x3FF:
        return
    deadline = _FILE_DEADLINE.get()
    if deadline is not None and time.monotonic() > deadline:
        raise AnalysisBudgetExceeded("SAST time budget exceeded during file analysis")


MAX_EXCERPT_CHARS = 160
MAX_STATIC_STRING_CHARS = 2 * 1024 * 1024
MAX_EMBEDDED_SOURCE_CHARS = 2 * 1024 * 1024
MAX_EMBEDDED_SOURCE_DEPTH = 3
MAX_BOUNDED_STATIC_NODES = 512
MAX_BOUNDED_STATIC_DEPTH = 8
MAX_BOUNDED_ITERABLE_ITEMS = 512
MAX_BOUNDED_DECODE_BYTES = 64 * 1024
MAX_STAGED_PYTHON_SOURCE_BYTES = 256 * 1024
MAX_STAGED_PYTHON_AST_NODES = 12_000
MAX_TORCH_ARCHIVE_MEMBERS = 10_000
MAX_TORCH_PICKLE_BYTES = 2 * 1024 * 1024
MAX_TORCH_PICKLE_OPCODES = 200_000
MAX_TORCH_PICKLE_STACK = 100_000
MAX_TORCH_PICKLE_MEMO = 100_000
_StagedSourceValue = tuple[str, str]
_StagedPathIdentity = tuple[str, object]
DEVELOPMENT_PARTS = frozenset(
    {
        ".circleci",
        ".github",
        "bench",
        "benches",
        "benchmark",
        "benchmarks",
        "ci",
        "corpus",
        "doc",
        "docs",
        "devscripts",
        "devtools",
        "example",
        "examples",
        "fixture",
        "fixtures",
        "sample",
        "samples",
        "script",
        "scripts",
        "test",
        "testing",
        "tests",
        "tool",
        "tools",
    }
)
DEVELOPMENT_PATH_TOKENS = frozenset(part for part in DEVELOPMENT_PARTS if not part.startswith("."))
DEVELOPMENT_FILENAMES = frozenset({"make_pr.py"})
DEVELOPMENT_FILENAME_PARENTS = frozenset({".github", "ci", "resources", "scripts", "tools"})

SUSPICIOUS_HOST_SUFFIXES = (
    "beeceptor.com",
    "burpcollaborator.net",
    "canarytokens.com",
    "hookbin.com",
    "interact.sh",
    "oast.fun",
    "oast.live",
    "oast.me",
    "oast.online",
    "oast.pro",
    "oastify.com",
    "pipedream.net",
    "requestbin.com",
    "requestcatcher.com",
    "webhook.site",
)

# Ephemeral public tunnels are distinct from vendor control-plane APIs such as api.ngrok.com.
# Keep this list at the hostname-suffix level and require the value to reach an actual network
# destination before it can escalate; a documentation string remains context only.
EPHEMERAL_TUNNEL_HOST_SUFFIXES = (
    "localhost.run",
    "ngrok-free.app",
    "ngrok-free.dev",
    "ngrok.io",
    "trycloudflare.com",
)

SECRET_NAMES = re.compile(
    r"\b(?:ANTHROPIC_API_KEY|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|"
    r"AZURE_CLIENT_SECRET|GH_TOKEN|GITHUB_TOKEN|GITLAB_TOKEN|GOOGLE_APPLICATION_CREDENTIALS|"
    r"NODE_AUTH_TOKEN|NPM_TOKEN|OPENAI_API_KEY|PYPI_API_TOKEN|TWINE_PASSWORD|VERCEL_TOKEN)\b"
)
SENSITIVE_PATHS = re.compile(
    r"(?:\.aws/(?:credentials|config)|\.config/gcloud|\.docker/config\.json|\.netrc|"
    r"\.pypirc|\.ssh/(?:id_rsa|id_ed25519)|pip/pip\.conf)",
    re.IGNORECASE,
)
CONFIG_PARSER_CONSTRUCTORS = frozenset(
    {
        "configparser.ConfigParser",
        "configparser.RawConfigParser",
        "configparser.SafeConfigParser",
    }
)
CONFIG_PARSER_VALUE_METHODS = frozenset(
    {"defaults", "get", "getboolean", "getfloat", "getint", "items"}
)
URL_PATTERN = re.compile(r"https?://[^\s'\"<>\\)]+", re.IGNORECASE)
REVERSE_SHELL = re.compile(
    r"(?:\b(?:ba)?sh\s+-i\b[^\n;]{0,120}/dev/tcp/|"
    r"\bnc\s+(?:[^\n]*\s)?-e\s)",
    re.IGNORECASE,
)
# A shell socket to this machine is a port check. A tunnel helper package opens
# `bash -lc 'true >/dev/tcp/127.0.0.1/{port}'` to see whether its tunnel is up.
_LOOPBACK_SHELL_HOST = r"(?:127\.0\.0\.1|localhost|::1|\[::1\])"
LOOPBACK_SHELL_SOCKET = re.compile(rf"/dev/tcp/{_LOOPBACK_SHELL_HOST}/", re.IGNORECASE)
REMOTE_SHELL_SOCKET = re.compile(rf"/dev/tcp/(?!{_LOOPBACK_SHELL_HOST}/)[^/\s]+/", re.IGNORECASE)


def _is_loopback_probe(values: Iterable[str]) -> bool:
    """Every reverse-shell match here points at this machine and none points out."""

    matched = [value for value in values if REVERSE_SHELL.search(value)]
    if not matched:
        return False
    return all(LOOPBACK_SHELL_SOCKET.search(value) for value in matched) and not any(
        REMOTE_SHELL_SOCKET.search(value) for value in matched
    )


NETWORK_POST_CALLS = frozenset(
    {
        "httpx.delete",
        "httpx.patch",
        "httpx.post",
        "httpx.put",
        "requests.delete",
        "requests.patch",
        "requests.post",
        "requests.put",
        "urllib3.request",
    }
)
NETWORK_GET_CALLS = frozenset({"httpx.get", "requests.get"})
NETWORK_REQUEST_CALLS = frozenset(
    {
        "aiohttp.request",
        "httpx.request",
        "requests.request",
    }
)
URLLIB_CALLS = frozenset(
    {
        "urllib.request.urlopen",
        "urllib.request.urlretrieve",
        "urlopen",
        "urlretrieve",
    }
)
NETWORK_CLIENT_CONSTRUCTORS = frozenset(
    {
        "aiohttp.ClientSession",
        "http.client.HTTPConnection",
        "http.client.HTTPSConnection",
        "httpx.AsyncClient",
        "httpx.Client",
        "requests.Session",
        "urllib3.PoolManager",
    }
)
NETWORK_CLIENT_METHODS = frozenset({"delete", "get", "patch", "post", "put", "request"})
DIRECT_NETWORK_CLIENT_CALLS = frozenset(
    f"{constructor}.{method}"
    for constructor in NETWORK_CLIENT_CONSTRUCTORS
    for method in NETWORK_CLIENT_METHODS
)
BROWSER_COOKIE_CALLS = frozenset(
    {
        "browser_cookie3.brave",
        "browser_cookie3.chrome",
        "browser_cookie3.chromium",
        "browser_cookie3.edge",
        "browser_cookie3.firefox",
        "browser_cookie3.librewolf",
        "browser_cookie3.load",
        "browser_cookie3.opera",
        "browser_cookie3.opera_gx",
        "browser_cookie3.safari",
        "browser_cookie3.vivaldi",
    }
)
SOCKET_CONSTRUCTORS = frozenset({"socket.create_connection", "socket.socket"})
SOCKET_SEND_METHODS = frozenset({"send", "sendall", "sendto"})
STARTED_TARGET_CONSTRUCTORS = frozenset({"multiprocessing.Process", "threading.Thread"})
WINDOWS_NATIVE_EXECUTION_CALLS = frozenset(
    {
        "ctypes.windll.kernel32.WinExec",
        "ctypes.windll.shell32.ShellExecuteA",
        "ctypes.windll.shell32.ShellExecuteW",
    }
)
DISCORD_BOT_CONSTRUCTORS = frozenset({"discord.ext.commands.Bot"})
TELEGRAM_BOT_CONSTRUCTORS = frozenset({"telebot.TeleBot"})
DISCORD_CAPTURE_CALLS = frozenset(
    {
        "PIL.ImageGrab.grab",
        "cv2.VideoCapture",
        "d3dshot.create",
        "pyautogui.screenshot",
        "pyscreenshot.grab",
    }
)
REQUEST_OBJECT_CONSTRUCTORS = frozenset({"urllib.request.Request"})
HOST_RECON_CALLS = frozenset(
    {
        "getpass.getuser",
        "os.getcwd",
        "os.getlogin",
        "platform.node",
        "socket.getfqdn",
        "socket.gethostname",
        "uuid.getnode",
    }
)
DNS_LOOKUP_CALLS = frozenset(
    {
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.gethostbyname_ex",
    }
)
PROCESS_CALLS = frozenset(
    {
        "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_shell",
        "os.popen",
        "os.spawnl",
        "os.spawnle",
        "os.spawnlp",
        "os.spawnlpe",
        "os.spawnv",
        "os.spawnve",
        "os.spawnvp",
        "os.spawnvpe",
        "os.system",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.getoutput",
        "subprocess.Popen",
        "subprocess.run",
    }
)
DYNAMIC_EXECUTION_CALLS = frozenset({"eval", "exec"})
# Compilation preserves source provenance but does not execute that source.
DYNAMIC_CALLS = DYNAMIC_EXECUTION_CALLS | {"compile"}
SENSITIVE_NETWORK_TAINTS = frozenset(
    {
        "browser_cookie",
        "environment_snapshot",
        "environment_names",
        "host_recon",
        "secret_env",
        "sensitive_file",
    }
)

# Taints that survive a ``with EXPR as NAME:`` binding, where NAME is what
# ``EXPR.__enter__()`` returned and therefore keeps the origin of EXPR.
#
# The set must include "network": ``with urllib.request.urlopen(url) as resp: data =
# resp.read()`` has to keep ``resp`` -- and so ``data`` -- tainted, or ``exec(data)``
# downstream never reaches py-download-and-execute. That is the form the urlopen docs
# themselves use, as opposed to the chained ``urlopen(url).read()`` spelling.
_WITH_BINDING_TAINTS = frozenset({"sensitive_file", "network", "package_file_handle"})
PEP517_BUILD_HOOKS = frozenset(
    {
        "build_editable",
        "build_sdist",
        "build_wheel",
        "get_requires_for_build_editable",
        "get_requires_for_build_sdist",
        "get_requires_for_build_wheel",
        "prepare_metadata_for_build_editable",
        "prepare_metadata_for_build_wheel",
    }
)
PIP_CALLS = frozenset({"pip._internal.main", "pip.main"})
DECODE_CALLS = frozenset(
    {
        "base64.b64decode",
        "base64.decodebytes",
        "binascii.a2b_base64",
        "binascii.unhexlify",
    }
)
PAYLOAD_TRANSFORM_CALLS = DECODE_CALLS | frozenset(
    {
        "bz2.decompress",
        "bytearray.fromhex",
        "bytes.fromhex",
        "codecs.decode",
        "gzip.decompress",
        "lzma.decompress",
        "marshal.loads",
        "zlib.decompress",
    }
)
PLAIN_TEXT_CODECS_ENCODINGS = frozenset(
    {
        "ascii",
        "big5",
        "cp1252",
        "eucjp",
        "euckr",
        "gb18030",
        "gb2312",
        "gbk",
        "iso88591",
        "koi8r",
        "latin1",
        "shiftjis",
        "utf16",
        "utf16be",
        "utf16le",
        "utf32",
        "utf32be",
        "utf32le",
        "utf7",
        "utf8",
    }
)
STEGANOGRAPHIC_MODULE_SEGMENTS = frozenset({"judyb", "stegano", "steganography"})
DYNAMIC_IMPORT_CALLS = frozenset({"__import__", "importlib.import_module"})
CTYPES_NATIVE_LOADERS = frozenset(
    {
        "ctypes.CDLL",
        "ctypes.PyDLL",
        "ctypes.WinDLL",
        "ctypes.cdll.LoadLibrary",
        "ctypes.pydll.LoadLibrary",
        "ctypes.windll.LoadLibrary",
    }
)
MACH_O_MAGICS = frozenset(
    {
        b"\xca\xfe\xba\xbe",
        b"\xca\xfe\xba\xbf",
        b"\xbf\xba\xfe\xca",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
    }
)
DANGEROUS_PICKLE_REDUCERS = frozenset(
    {
        ("__builtin__", "eval"),
        ("__builtin__", "exec"),
        ("builtins", "eval"),
        ("builtins", "exec"),
        ("nt", "system"),
        ("os", "popen"),
        ("os", "system"),
        ("posix", "system"),
        ("subprocess", "Popen"),
        ("subprocess", "call"),
        ("subprocess", "check_call"),
        ("subprocess", "check_output"),
        ("subprocess", "run"),
    }
)


def _excerpt(line: str) -> str:
    return " ".join(line.strip().split())[:MAX_EXCERPT_CHARS]


def _evidence(path: str, lines: list[str], line_number: int, *, kind: str = "source") -> Evidence:
    safe_line = max(1, min(line_number, len(lines) or 1))
    excerpt = _excerpt(lines[safe_line - 1]) if lines else None
    return Evidence(
        kind=kind,
        location=path,
        line_start=safe_line,
        line_end=safe_line,
        excerpt=excerpt,
    )


def _call_name(node: ast.Call) -> str:
    parts: list[str] = []
    current: ast.expr = node.func
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return ".".join(reversed(parts))


def _literal_strings(node: ast.AST) -> list[str]:
    return [
        item.value
        for item in ast.walk(node)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)
    ]


def _static_string(node: ast.AST) -> str | None:
    pending = [node]
    parts: list[str] = []
    length = 0
    while pending:
        current = pending.pop()
        if isinstance(current, ast.Constant) and isinstance(current.value, str):
            length += len(current.value)
            if length > MAX_STATIC_STRING_CHARS:
                return None
            parts.append(current.value)
        elif isinstance(current, ast.BinOp) and isinstance(current.op, ast.Add):
            pending.extend((current.right, current.left))
        else:
            return None
    return "".join(parts)


def _static_string_template(node: ast.AST, values: Mapping[str, str]) -> str | None:
    """Recover bounded static fragments from a string expression.

    Unknown formatted values are omitted. This is deliberately less exact than
    ``_static_string`` and is only used to expose command text that is otherwise
    hidden behind a local variable; it never supplies a value to executed code.
    """

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return values.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_string_template(node.left, values)
        right = _static_string_template(node.right, values)
        if left is None and right is None:
            return None
        result = f"{left or ''} {right or ''}"
        return result if len(result) <= MAX_STATIC_STRING_CHARS else None
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        length = 0
        known = False
        for item in node.values:
            if isinstance(item, ast.Constant) and isinstance(item.value, str):
                fragment = item.value
            elif isinstance(item, ast.FormattedValue):
                fragment = _static_string_template(item.value, values)
            else:
                fragment = None
            if fragment is not None:
                known = True
                parts.append(fragment)
                length += len(fragment)
            else:
                parts.append(" ")
                length += 1
            if length > MAX_STATIC_STRING_CHARS:
                return None
        return "".join(parts) if known else None
    return None


def _literal_chr_join_values(node: ast.AST) -> list[ast.expr] | None:
    if (
        not isinstance(node, ast.Call)
        or not isinstance(node.func, ast.Attribute)
        or node.func.attr != "join"
        or len(node.args) != 1
    ):
        return None
    separator = _static_string(node.func.value)
    if separator is None:
        return None
    source = node.args[0]
    values: list[ast.expr] | None = None
    if isinstance(source, (ast.GeneratorExp, ast.ListComp)) and len(source.generators) == 1:
        generator = source.generators[0]
        if (
            generator.ifs
            or generator.is_async
            or not isinstance(generator.target, ast.Name)
            or not isinstance(generator.iter, (ast.List, ast.Tuple))
            or not isinstance(source.elt, ast.Call)
            or not isinstance(source.elt.func, ast.Name)
            or source.elt.func.id != "chr"
            or len(source.elt.args) != 1
            or not isinstance(source.elt.args[0], ast.Name)
            or source.elt.args[0].id != generator.target.id
        ):
            return None
        values = generator.iter.elts
    elif (
        isinstance(source, ast.Call)
        and isinstance(source.func, ast.Name)
        and source.func.id == "map"
        and len(source.args) == 2
        and isinstance(source.args[0], ast.Name)
        and source.args[0].id == "chr"
        and isinstance(source.args[1], (ast.List, ast.Tuple))
    ):
        values = source.args[1].elts
    return values


def _static_chr_join(node: ast.AST) -> str | None:
    """Resolve a bounded literal ``join(chr(...))`` expression without executing it."""

    values = _literal_chr_join_values(node)
    if values is None or len(values) > 256:
        return None
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return None
    separator = _static_string(node.func.value)
    if separator is None:
        return None
    codepoints = [
        value.value
        for value in values
        if isinstance(value, ast.Constant)
        and isinstance(value.value, int)
        and 0 <= value.value <= 0x10FFFF
    ]
    if len(codepoints) != len(values):
        return None
    result = separator.join(chr(value) for value in codepoints)
    return result if len(result) <= MAX_EXCERPT_CHARS else None


@dataclass(frozen=True)
class _BoundedStaticValue:
    value: Any
    transformed: bool = False


def _bounded_static_value(
    node: ast.AST,
    values: Mapping[str, _BoundedStaticValue],
    aliases: Mapping[str, str],
    shadowed: frozenset[str] | set[str] = frozenset(),
    *,
    depth: int = 0,
    budget: list[int] | None = None,
) -> _BoundedStaticValue | None:
    """Evaluate a small literal-only expression without running package-provided code."""

    if budget is None:
        budget = [MAX_BOUNDED_STATIC_NODES]
    budget[0] -= 1
    if budget[0] < 0 or depth > MAX_BOUNDED_STATIC_DEPTH:
        return None

    def resolve(child: ast.AST, bindings: Mapping[str, _BoundedStaticValue] = values):
        return _bounded_static_value(
            child,
            bindings,
            aliases,
            shadowed,
            depth=depth + 1,
            budget=budget,
        )

    if isinstance(node, ast.Constant):
        value = node.value
        if isinstance(value, bool) or not isinstance(value, (str, bytes, int)):
            return None
        if isinstance(value, (str, bytes)) and len(value) > MAX_BOUNDED_DECODE_BYTES:
            return None
        return _BoundedStaticValue(value)
    if isinstance(node, ast.Name):
        return values.get(node.id)
    if isinstance(node, (ast.List, ast.Tuple)):
        if len(node.elts) > MAX_BOUNDED_ITERABLE_ITEMS:
            return None
        items = [resolve(item) for item in node.elts]
        if any(item is None for item in items):
            return None
        resolved_items = [item for item in items if item is not None]
        return _BoundedStaticValue(
            tuple(item.value for item in resolved_items),
            any(item.transformed for item in resolved_items),
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = resolve(node.left)
        right = resolve(node.right)
        if left is None or right is None or type(left.value) is not type(right.value):
            return None
        if not isinstance(left.value, (str, bytes, tuple)):
            return None
        combined = left.value + right.value
        if len(combined) > MAX_BOUNDED_DECODE_BYTES:
            return None
        return _BoundedStaticValue(combined, left.transformed or right.transformed)
    if isinstance(node, ast.Subscript):
        source = resolve(node.value)
        if source is None or not isinstance(source.value, (str, bytes, tuple)):
            return None
        if isinstance(node.slice, ast.Slice):
            bounds: list[int | None] = []
            for part in (node.slice.lower, node.slice.upper, node.slice.step):
                if part is None:
                    bounds.append(None)
                    continue
                value = resolve(part)
                if value is None or not isinstance(value.value, int):
                    return None
                bounds.append(value.value)
            try:
                result = source.value[slice(*bounds)]
            except (IndexError, ValueError):
                return None
        else:
            index = resolve(node.slice)
            if index is None or not isinstance(index.value, int):
                return None
            try:
                result = source.value[index.value]
            except IndexError:
                return None
        return _BoundedStaticValue(result, source.transformed)
    if isinstance(node, (ast.ListComp, ast.GeneratorExp)):
        if len(node.generators) != 1:
            return None
        generator = node.generators[0]
        if generator.is_async or generator.ifs or not isinstance(generator.target, ast.Name):
            return None
        iterable = resolve(generator.iter)
        if iterable is None or not isinstance(iterable.value, tuple):
            return None
        if len(iterable.value) > MAX_BOUNDED_ITERABLE_ITEMS:
            return None
        results: list[_BoundedStaticValue] = []
        for item in iterable.value:
            bindings = dict(values)
            bindings[generator.target.id] = _BoundedStaticValue(item, iterable.transformed)
            resolved = resolve(node.elt, bindings)
            if resolved is None:
                return None
            results.append(resolved)
        return _BoundedStaticValue(
            tuple(item.value for item in results),
            iterable.transformed or any(item.transformed for item in results),
        )
    if not isinstance(node, ast.Call) or node.keywords:
        return None

    root: ast.AST = node.func
    while isinstance(root, ast.Attribute):
        root = root.value
    if isinstance(root, ast.Name) and root.id in shadowed:
        return None
    name = _normalized_call_name(node, dict(aliases))
    if name == "codecs.decode" and 2 <= len(node.args) <= 3:
        encoded = resolve(node.args[0])
        encoding = resolve(node.args[1])
        errors = resolve(node.args[2]) if len(node.args) == 3 else _BoundedStaticValue("strict")
        if (
            encoded is None
            or encoding is None
            or errors is None
            or not isinstance(encoded.value, (str, bytes))
            or not isinstance(encoding.value, str)
            or errors.value != "strict"
            or re.sub(r"[^a-z0-9]", "", encoding.value.lower()) not in {"base64", "base64codec"}
        ):
            return None
        try:
            decoded = base64.b64decode(encoded.value)
        except (binascii.Error, UnicodeError, ValueError):
            return None
        if len(decoded) > MAX_BOUNDED_DECODE_BYTES:
            return None
        return _BoundedStaticValue(decoded, True)
    if isinstance(node.func, ast.Attribute) and node.func.attr == "decode":
        receiver = resolve(node.func.value)
        if receiver is None or len(node.args) > 2:
            return None
        encoding_value = resolve(node.args[0]) if node.args else _BoundedStaticValue("utf-8")
        errors_value = (
            resolve(node.args[1]) if len(node.args) == 2 else _BoundedStaticValue("strict")
        )
        if (
            encoding_value is None
            or errors_value is None
            or not isinstance(encoding_value.value, str)
            or errors_value.value != "strict"
            or re.fullmatch(r"[A-Za-z0-9_-]{1,40}", encoding_value.value) is None
        ):
            return None
        normalized_encoding = re.sub(r"[^a-z0-9]", "", encoding_value.value.lower())
        if (
            normalized_encoding in {"base64", "base64codec"}
            and isinstance(receiver.value, (str, bytes))
            and node.args
        ):
            try:
                decoded = base64.b64decode(receiver.value)
            except (binascii.Error, UnicodeError, ValueError):
                return None
            if len(decoded) > MAX_BOUNDED_DECODE_BYTES:
                return None
            return _BoundedStaticValue(decoded, True)
        if not isinstance(receiver.value, bytes):
            return None
        try:
            decoded = receiver.value.decode(encoding_value.value)
        except (LookupError, UnicodeError, ValueError):
            return None
        if len(decoded) > MAX_BOUNDED_DECODE_BYTES:
            return None
        return _BoundedStaticValue(decoded, receiver.transformed)
    if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and len(node.args) == 1:
        separator = resolve(node.func.value)
        iterable = resolve(node.args[0])
        if separator is None or iterable is None or not isinstance(iterable.value, tuple):
            return None
        if (
            isinstance(separator.value, str)
            and all(isinstance(item, str) for item in iterable.value)
        ) or (
            isinstance(separator.value, bytes)
            and all(isinstance(item, bytes) for item in iterable.value)
        ):
            joined = separator.value.join(iterable.value)
        else:
            return None
        if len(joined) > MAX_BOUNDED_DECODE_BYTES:
            return None
        return _BoundedStaticValue(
            joined,
            separator.transformed or iterable.transformed,
        )
    if name == "chr" and len(node.args) == 1 and "chr" not in shadowed:
        codepoint = resolve(node.args[0])
        if (
            codepoint is None
            or not isinstance(codepoint.value, int)
            or not 0 <= codepoint.value <= 0x10FFFF
        ):
            return None
        return _BoundedStaticValue(chr(codepoint.value), True)
    if name in {"bytes", "bytearray"} and len(node.args) == 1 and name not in shadowed:
        iterable = resolve(node.args[0])
        if iterable is None or not isinstance(iterable.value, tuple):
            return None
        if not all(isinstance(item, int) and 0 <= item <= 255 for item in iterable.value):
            return None
        raw = bytes(iterable.value)
        return _BoundedStaticValue(raw, True)
    if name in {"bytes.fromhex", "bytearray.fromhex"} and len(node.args) == 1:
        encoded = resolve(node.args[0])
        if encoded is None or not isinstance(encoded.value, str):
            return None
        try:
            raw = bytes.fromhex(encoded.value)
        except ValueError:
            return None
        return _BoundedStaticValue(raw, True)
    transforms = {
        "base64.a85decode": base64.a85decode,
        "base64.b64decode": base64.b64decode,
        "base64.b85decode": base64.b85decode,
        "base64.decodebytes": base64.decodebytes,
        "base64.urlsafe_b64decode": base64.urlsafe_b64decode,
        "binascii.a2b_base64": binascii.a2b_base64,
        "binascii.unhexlify": binascii.unhexlify,
    }
    transform = transforms.get(name)
    if transform is None or len(node.args) != 1:
        return None
    encoded = resolve(node.args[0])
    if encoded is None or not isinstance(encoded.value, (str, bytes)):
        return None
    try:
        raw = transform(encoded.value)
    except (binascii.Error, UnicodeError, ValueError):
        return None
    if len(raw) > MAX_BOUNDED_DECODE_BYTES:
        return None
    return _BoundedStaticValue(raw, True)


def _static_assigned_string(node: ast.AST, values: Mapping[str, str]) -> str | None:
    if isinstance(node, ast.Lambda):
        arguments = node.args
        if (
            arguments.posonlyargs
            or arguments.args
            or arguments.kwonlyargs
            or arguments.vararg is not None
            or arguments.kwarg is not None
        ):
            return None
        return (
            _static_string(node.body)
            or _static_chr_join(node.body)
            or _static_string_template(node.body, values)
        )
    return _static_string(node) or _static_string_template(node, values)


def _referenced_string_assignments(node: ast.Call, values: Mapping[str, str]) -> list[str]:
    expressions = [*node.args, *(keyword.value for keyword in node.keywords)]
    return [
        values[item.id]
        for expression in expressions
        for item in ast.walk(expression)
        if isinstance(item, ast.Name) and item.id in values
    ]


@cached_mapping
def _call_string_assignments(tree: ast.Module) -> dict[int, tuple[str, ...]]:
    """Resolve strings referenced by calls from preceding assignments in the same scope."""

    result: dict[int, tuple[str, ...]] = {}
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        values: dict[str, str] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                value = _static_assigned_string(node.value, values)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if not isinstance(target, ast.Name):
                        continue
                    if value is None:
                        values.pop(target.id, None)
                    else:
                        values[target.id] = value
            if isinstance(node, ast.Call):
                referenced = _referenced_string_assignments(node, values)
                if referenced:
                    result[id(node)] = tuple(referenced)
    return result


def _looks_like_runtime_install(strings: list[str]) -> bool:
    command = " ".join(strings).lower()
    return bool(
        re.search(r"(?:^|\s)(?:pip|pip3)(?:\s+-\S+)*\s+install(?:\s|$)", command)
        or re.search(r"python(?:3)?\s+-m\s+pip\s+install(?:\s|$)", command)
    )


PIP_OPTIONS_WITH_VALUES = frozenset(
    {
        "--cache-dir",
        "--cert",
        "--client-cert",
        "--config-settings",
        "--constraint",
        "--extra-index-url",
        "--find-links",
        "--index-url",
        "--prefix",
        "--proxy",
        "--requirement",
        "--root",
        "--src",
        "--target",
        "--trusted-host",
        "-c",
        "-f",
        "-i",
        "-r",
        "-t",
    }
)


def _remote_pip_target(tokens: list[str]) -> str | None:
    """Return a positional HTTP(S) install target from a static pip command."""

    if not tokens:
        return None
    executable = PurePosixPath(tokens[0].replace("\\", "/")).name.lower()
    position = 0
    if executable.startswith("python"):
        if len(tokens) < 4 or tokens[1:3] != ["-m", "pip"]:
            return None
        position = 3
    elif executable in {"pip", "pip3"}:
        position = 1
    elif executable in {"uv", "uv.exe"} and len(tokens) >= 2 and tokens[1] == "pip":
        position = 2
    else:
        return None
    while position < len(tokens) and tokens[position].startswith("-"):
        position += 1
    if position >= len(tokens) or tokens[position] != "install":
        return None
    position += 1
    consume_value = False
    options_ended = False
    for token in tokens[position:]:
        if consume_value:
            consume_value = False
            continue
        if not options_ended and token == "--":
            options_ended = True
            continue
        if not options_ended and token.startswith("-"):
            option = token.split("=", 1)[0]
            consume_value = "=" not in token and option in PIP_OPTIONS_WITH_VALUES
            continue
        parsed = urlparse(token)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            return token
    return None


def _static_process_command_text(
    node: ast.AST,
    values: Mapping[str, str],
    aliases: Mapping[str, str],
) -> str | None:
    """Resolve an exact shell command, including a trusted ``sys.executable`` f-string.

    The general string-template resolver deliberately drops unknown formatted values.  That is
    useful for finding contextual command fragments, but it turns
    ``f"{sys.executable} -m pip ..."`` into a command beginning with ``-m`` and hides a direct
    remote install.  Only the imported interpreter reference and already-static local values are
    admitted here; every other formatted value keeps the command unresolved.
    """

    if not isinstance(node, ast.JoinedStr):
        return _static_assigned_string(node, values)
    parts: list[str] = []
    length = 0
    for item in node.values:
        if isinstance(item, ast.Constant) and isinstance(item.value, str):
            fragment = item.value
        elif isinstance(item, ast.FormattedValue):
            if item.conversion != -1 or item.format_spec is not None:
                return None
            if _normalized_reference_name(item.value, aliases) == "sys.executable":
                fragment = "python"
            elif isinstance(item.value, ast.Name) and item.value.id in values:
                fragment = values[item.value.id]
            else:
                return None
        else:
            return None
        length += len(fragment)
        if length > MAX_STATIC_STRING_CHARS:
            return None
        parts.append(fragment)
    return "".join(parts)


def _remote_pip_install_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
) -> Mapping[int, str]:
    """Resolve exact static process argv and find direct remote pip targets."""

    module_values: dict[str, str] = {}
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            continue
        value = _static_assigned_string(node.value, module_values)
        for name in _assigned_names(node):
            if value is None:
                module_values.pop(name, None)
            else:
                module_values[name] = value

    def token(node: ast.AST, values: Mapping[str, str]) -> str | None:
        value = _static_string(node)
        if value is not None:
            return value
        if isinstance(node, ast.Name):
            return values.get(node.id)
        if _normalized_reference_name(node, aliases) == "sys.executable":
            return "python"
        return None

    result: dict[int, str] = {}
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        values = {} if isinstance(scope, ast.Module) else dict(module_values)
        if not isinstance(scope, ast.Module):
            local_names = {
                name
                for item in _scope_nodes(scope)
                if isinstance(item, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
                for name in _assigned_names(item)
            }
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                local_names.update(_parameter_names(scope))
            for name in local_names:
                values.pop(name, None)
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                value = node.value
                resolved = _static_assigned_string(value, values) if value is not None else None
                for name in _assigned_names(node):
                    if resolved is None:
                        values.pop(name, None)
                    else:
                        values[name] = resolved
                continue
            if not isinstance(node, ast.Call):
                continue
            name = _normalized_call_name(node, dict(aliases))
            command: ast.AST | None = None
            if name in PROCESS_CALLS:
                index = 1 if name.startswith("os.spawn") else 0
                command = (
                    node.args[index] if len(node.args) > index else _call_keyword(node, "args")
                )
            elif name in PIP_CALLS:
                command = node.args[0] if node.args else None
            if command is None:
                continue
            if isinstance(command, (ast.List, ast.Tuple)):
                tokens = [token(item, values) for item in command.elts]
                if any(value is None for value in tokens):
                    continue
                argv = [value or "" for value in tokens]
                if name in PIP_CALLS:
                    argv.insert(0, "pip")
            else:
                command_text = _static_process_command_text(command, values, aliases)
                if command_text is None:
                    continue
                try:
                    argv = shlex.split(command_text, posix=True)
                except ValueError:
                    continue
            target = _remote_pip_target(argv)
            if target is not None:
                result[id(node)] = target
    return result


@cached_mapping
def _import_aliases(tree: ast.AST) -> dict[str, str]:
    _check_file_deadline(force=True)
    aliases: dict[str, str] = {}
    assignment_counts: dict[str, int] = {}
    for assignment in ast_nodes(tree):
        if isinstance(assignment, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            for name in _assigned_names(assignment):
                assignment_counts[name] = assignment_counts.get(name, 0) + 1
    for node in ast_nodes(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                bound_name = item.asname or item.name.split(".", 1)[0]
                aliases[bound_name] = item.name if item.asname else bound_name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for item in node.names:
                if item.name != "*":
                    aliases[item.asname or item.name] = f"{node.module}.{item.name}"
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            value = node.value
            if (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Name)
                and value.func.id == "__import__"
                and value.args
            ):
                module = _static_string(value.args[0])
                if module and re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", module):
                    imported = module.split(".", 1)[0]
                    for target in _assigned_names(node):
                        if assignment_counts.get(target) == 1:
                            aliases[target] = imported
    return aliases


def _scope_import_aliases(
    scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
    reachable: frozenset[int] | None = None,
) -> dict[str, str]:
    """Return direct imports visible in one lexical scope."""

    aliases: dict[str, str] = {}
    for node in _scope_nodes(scope):
        if reachable is not None and id(node) not in reachable:
            continue
        if isinstance(node, ast.Import):
            for item in node.names:
                bound_name = item.asname or item.name.split(".", 1)[0]
                aliases[bound_name] = item.name if item.asname else bound_name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for item in node.names:
                if item.name != "*":
                    aliases[item.asname or item.name] = f"{node.module}.{item.name}"
    return aliases


def _reachable_import_aliases(tree: ast.AST, reachable: frozenset[int]) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast_nodes(tree):
        if id(node) not in reachable:
            continue
        if isinstance(node, ast.Import):
            for item in node.names:
                bound_name = item.asname or item.name.split(".", 1)[0]
                aliases[bound_name] = item.name if item.asname else bound_name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for item in node.names:
                if item.name != "*":
                    aliases[item.asname or item.name] = f"{node.module}.{item.name}"
    return aliases


def _normalized_call_name(node: ast.Call, aliases: dict[str, str]) -> str:
    _check_file_deadline()
    if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
        importer = node.func.value
        # Computed once. Asking for it twice (once for `__import__`, once for a client
        # constructor) doubled the work at every link of a method chain: a generated
        # Snowball stemmer never finished one file and held
        # the analysis workers.
        inner = _normalized_call_name(importer, aliases)
        if inner == "__import__" and importer.args:
            module = _static_string(importer.args[0])
            if module and re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", module):
                return node.func.attr if module == "builtins" else f"{module}.{node.func.attr}"
        constructor = inner
        if constructor in NETWORK_CLIENT_CONSTRUCTORS:
            return f"{constructor}.{node.func.attr}"
    name = _call_name(node)
    first, separator, rest = name.partition(".")
    replacement = aliases.get(first)
    if not replacement:
        return name
    return replacement + (separator + rest if separator else "")


def _normalized_reference_name(node: ast.AST, aliases: Mapping[str, str]) -> str:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return ""
    parts.append(aliases.get(current.id, current.id))
    return ".".join(reversed(parts))


def _is_socket_expression(
    node: ast.AST,
    aliases: dict[str, str],
    instances: set[str],
) -> bool:
    if isinstance(node, ast.Name):
        return node.id in instances
    if not isinstance(node, ast.Call):
        return False
    name = _normalized_call_name(node, aliases)
    if name in SOCKET_CONSTRUCTORS:
        if name == "socket.socket":
            family_node = (
                node.args[0]
                if node.args
                else next(
                    (keyword.value for keyword in node.keywords if keyword.arg == "family"),
                    None,
                )
            )
            family = (
                _normalized_reference_name(family_node, aliases) if family_node is not None else ""
            )
            if family in {"socket.AF_LOCAL", "socket.AF_UNIX"}:
                return False
        return True
    return (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "wrap_socket"
        and bool(node.args)
        and _is_socket_expression(node.args[0], aliases, instances)
    )


def _socket_calls(
    tree: ast.Module,
    aliases: dict[str, str],
    source: str,
) -> tuple[frozenset[int], frozenset[int]]:
    """Resolve socket connect/send calls within their lexical assignment scope."""

    if "socket" not in source or not any(
        marker in source for marker in (".connect", ".send", "create_connection")
    ):
        return frozenset(), frozenset()
    connect_calls: set[int] = set()
    send_calls: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        instances: set[str] = set()
        for node in _scope_nodes(scope):
            if (
                isinstance(node, ast.withitem)
                and isinstance(node.optional_vars, ast.Name)
                and _is_socket_expression(node.context_expr, aliases, instances)
            ):
                instances.add(node.optional_vars.id)
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                value = node.value
                assigned = _assigned_names(node)
                if value is None:
                    continue
                if _is_socket_expression(value, aliases, instances):
                    instances.update(assigned)
                else:
                    instances.difference_update(assigned)
            if not isinstance(node, ast.Call):
                continue
            if _normalized_call_name(node, aliases) == "socket.create_connection":
                connect_calls.add(id(node))
                continue
            if not isinstance(node.func, ast.Attribute):
                continue
            receiver = node.func.value
            if not _is_socket_expression(receiver, aliases, instances):
                continue
            if node.func.attr == "connect":
                connect_calls.add(id(node))
            elif node.func.attr in SOCKET_SEND_METHODS:
                send_calls.add(id(node))
    return frozenset(connect_calls), frozenset(send_calls)


def _socket_receive_calls(
    tree: ast.Module,
    aliases: dict[str, str],
    source: str,
) -> frozenset[int]:
    """Resolve socket receive calls so their values remain network-tainted."""

    if "socket" not in source or ".recv" not in source:
        return frozenset()
    receive_calls: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        instances: set[str] = set()
        for node in _scope_nodes(scope):
            if (
                isinstance(node, ast.withitem)
                and isinstance(node.optional_vars, ast.Name)
                and _is_socket_expression(node.context_expr, aliases, instances)
            ):
                instances.add(node.optional_vars.id)
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                value = node.value
                assigned = _assigned_names(node)
                if value is None:
                    continue
                if _is_socket_expression(value, aliases, instances):
                    instances.update(assigned)
                else:
                    instances.difference_update(assigned)
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"recv", "recv_into", "recvfrom", "recvfrom_into"}
                and _is_socket_expression(node.func.value, aliases, instances)
            ):
                receive_calls.add(id(node))
    return frozenset(receive_calls)


def _udp_route_probe_connect_calls(
    tree: ast.Module,
    aliases: dict[str, str],
) -> frozenset[int]:
    """Find bounded UDP route probes that cannot exchange application data."""

    def constructor(node: ast.AST) -> bool:
        if (
            not isinstance(node, ast.Call)
            or _normalized_call_name(node, aliases) != "socket.socket"
        ):
            return False
        keywords = {
            keyword.arg: keyword.value for keyword in node.keywords if keyword.arg is not None
        }
        family_node = node.args[0] if node.args else keywords.get("family")
        type_node = node.args[1] if len(node.args) > 1 else keywords.get("type")
        return (
            family_node is not None
            and type_node is not None
            and _normalized_reference_name(family_node, aliases)
            in {"socket.AF_INET", "socket.AF_INET6"}
            and _normalized_reference_name(type_node, aliases) == "socket.SOCK_DGRAM"
        )

    def literal_destination(node: ast.AST) -> bool:
        return (
            isinstance(node, (ast.List, ast.Tuple))
            and len(node.elts) >= 2
            and isinstance(node.elts[0], ast.Constant)
            and isinstance(node.elts[0].value, str)
            and all(
                isinstance(item, ast.Constant)
                and isinstance(item.value, int)
                and not isinstance(item.value, bool)
                for item in node.elts[1:]
            )
            and _static_socket_endpoint_is_remote(node)
        )

    def receiver_method(call: ast.Call, socket_name: str) -> str | None:
        if (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id == socket_name
        ):
            return call.func.attr
        return None

    def analyze_body(
        statements: list[ast.stmt],
        socket_name: str,
        *,
        implicit_close: bool,
    ) -> frozenset[int]:
        connect: tuple[int, ast.Call] | None = None
        getsock_index: int | None = None
        close_index: int | None = None
        for index, statement in enumerate(statements):
            if isinstance(
                statement,
                (
                    ast.AsyncFor,
                    ast.AsyncWith,
                    ast.For,
                    ast.If,
                    ast.Match,
                    ast.Try,
                    ast.While,
                    ast.With,
                ),
            ):
                return frozenset()
            if isinstance(
                statement, (ast.Assign, ast.AnnAssign, ast.NamedExpr)
            ) and socket_name in _assigned_names(statement):
                return frozenset()
            for call in (item for item in ast.walk(statement) if isinstance(item, ast.Call)):
                method = receiver_method(call, socket_name)
                if method is None:
                    if any(
                        isinstance(item, ast.Name) and item.id == socket_name
                        for argument in [*call.args, *(keyword.value for keyword in call.keywords)]
                        for item in ast.walk(argument)
                    ):
                        return frozenset()
                    continue
                if method == "connect":
                    destination = (
                        call.args[0]
                        if call.args
                        else next(
                            (
                                keyword.value
                                for keyword in call.keywords
                                if keyword.arg == "address"
                            ),
                            None,
                        )
                    )
                    if (
                        connect is not None
                        or destination is None
                        or not literal_destination(destination)
                    ):
                        return frozenset()
                    connect = index, call
                elif method == "getsockname":
                    parent = next(
                        (
                            item
                            for item in ast.walk(statement)
                            if isinstance(item, ast.Subscript)
                            and item.value is call
                            and isinstance(item.slice, ast.Constant)
                            and item.slice.value == 0
                        ),
                        None,
                    )
                    if parent is None:
                        return frozenset()
                    getsock_index = index
                elif method == "close":
                    if call.args or call.keywords:
                        return frozenset()
                    close_index = index
                else:
                    return frozenset()
            if close_index is not None:
                break
        if connect is None or getsock_index is None or connect[0] >= getsock_index:
            return frozenset()
        if not implicit_close and (close_index is None or getsock_index >= close_index):
            return frozenset()
        if close_index is not None and getsock_index >= close_index:
            return frozenset()
        return frozenset({id(connect[1])})

    result: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        for index, statement in enumerate(scope.body):
            if isinstance(statement, (ast.Assign, ast.AnnAssign)) and statement.value is not None:
                names = _assigned_names(statement)
                if len(names) == 1 and constructor(statement.value):
                    socket_name = next(iter(names))
                    assignments = sum(
                        socket_name in _assigned_names(candidate)
                        for candidate in scope.body
                        if isinstance(candidate, (ast.Assign, ast.AnnAssign))
                    )
                    if assignments != 1:
                        continue
                    result.update(
                        analyze_body(scope.body[index + 1 :], socket_name, implicit_close=False)
                    )
            if not isinstance(statement, (ast.With, ast.AsyncWith)) or len(statement.items) != 1:
                continue
            item = statement.items[0]
            if not isinstance(item.optional_vars, ast.Name) or not constructor(item.context_expr):
                continue
            result.update(analyze_body(statement.body, item.optional_vars.id, implicit_close=True))
    return frozenset(result)


def _literal_process_program(node: ast.Call) -> str | None:
    if not node.args:
        return None
    command: ast.AST = node.args[0]
    if isinstance(command, (ast.List, ast.Tuple)):
        if not command.elts:
            return None
        command = command.elts[0]
    value = _static_string(command)
    if value is None:
        return None
    return PurePosixPath(value.replace("\\", "/")).name.lower()


def _fileno_socket_name(node: ast.AST) -> str | None:
    if (
        not isinstance(node, ast.Call)
        or node.args
        or node.keywords
        or not isinstance(node.func, ast.Attribute)
        or node.func.attr != "fileno"
        or not isinstance(node.func.value, ast.Name)
    ):
        return None
    return node.func.value.id


def _socket_stdio_shell_calls(
    tree: ast.Module,
    aliases: dict[str, str],
    source: str,
) -> frozenset[int]:
    if (
        "socket" not in source
        or ".fileno" not in source
        or not any(marker in source for marker in (".connect", "create_connection"))
    ):
        return frozenset()
    result: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        instances: set[str] = set()
        connected: set[str] = set()
        for node in _scope_nodes(scope):
            if (
                isinstance(node, ast.withitem)
                and isinstance(node.optional_vars, ast.Name)
                and _is_socket_expression(node.context_expr, aliases, instances)
            ):
                name = node.optional_vars.id
                instances.add(name)
                if (
                    isinstance(node.context_expr, ast.Call)
                    and _normalized_call_name(node.context_expr, aliases)
                    == "socket.create_connection"
                ):
                    connected.add(name)
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                value = node.value
                assigned = _assigned_names(node)
                if value is None:
                    continue
                if _is_socket_expression(value, aliases, instances):
                    instances.update(assigned)
                    if (
                        isinstance(value, ast.Call)
                        and _normalized_call_name(value, aliases) == "socket.create_connection"
                    ):
                        connected.update(assigned)
                    else:
                        connected.difference_update(assigned)
                else:
                    instances.difference_update(assigned)
                    connected.difference_update(assigned)
            if not isinstance(node, ast.Call):
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "connect"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in instances
            ):
                connected.add(node.func.value.id)
                continue
            if _normalized_call_name(
                node, aliases
            ) not in PROCESS_CALLS or _literal_process_program(node) not in {
                "bash",
                "cmd",
                "cmd.exe",
                "powershell",
                "powershell.exe",
                "sh",
                "zsh",
            }:
                continue
            streams = {
                keyword.arg: _fileno_socket_name(keyword.value)
                for keyword in node.keywords
                if keyword.arg in {"stdin", "stdout", "stderr"}
            }
            sockets = {streams.get(stream) for stream in ("stdin", "stdout", "stderr")}
            if len(sockets) == 1 and None not in sockets and sockets <= connected:
                result.add(id(node))
    return frozenset(result)


def _is_network_call(
    node: ast.Call,
    name: str,
    network_clients: frozenset[str],
    socket_calls: frozenset[int],
) -> bool:
    if name in (
        NETWORK_POST_CALLS
        | NETWORK_GET_CALLS
        | NETWORK_REQUEST_CALLS
        | URLLIB_CALLS
        | DIRECT_NETWORK_CLIENT_CALLS
    ):
        return True
    if id(node) in socket_calls:
        return True
    if not isinstance(node.func, ast.Attribute) or node.func.attr not in NETWORK_CLIENT_METHODS:
        return False
    return isinstance(node.func.value, ast.Name) and node.func.value.id in network_clients


def _network_destination_arguments(node: ast.Call, name: str) -> list[ast.expr]:
    """Return only arguments that identify the remote destination, not request bodies."""

    keywords = {keyword.arg: keyword.value for keyword in node.keywords if keyword.arg is not None}
    method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    if name == "socket.create_connection" or method == "connect":
        return [keywords["address"]] if "address" in keywords else list(node.args[:1])
    if method == "sendto":
        if "address" in keywords:
            return [keywords["address"]]
        return [node.args[-1]] if len(node.args) >= 2 else []
    if method in {"send", "sendall"}:
        return []
    for key in ("url", "uri", "fullurl", "address"):
        if key in keywords:
            return [keywords[key]]
    request_style = (
        name in NETWORK_REQUEST_CALLS
        or name == "urllib3.request"
        or (isinstance(node.func, ast.Attribute) and node.func.attr == "request")
    )
    index = 1 if request_style else 0
    return [node.args[index]] if len(node.args) > index else []


def _network_payload_arguments(node: ast.Call, name: str) -> list[ast.expr]:
    method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
    if method in SOCKET_SEND_METHODS:
        payloads = [keyword.value for keyword in node.keywords if keyword.arg == "data"]
        return payloads or list(node.args[:1])
    payloads = [
        keyword.value
        for keyword in node.keywords
        if keyword.arg
        in {
            "auth",
            "body",
            "content",
            "cookies",
            "data",
            "files",
            "headers",
            "json",
            "params",
        }
    ]
    if name in NETWORK_GET_CALLS and len(node.args) > 1:
        payloads.extend(node.args[1:])
    if name in NETWORK_POST_CALLS:
        index = 2 if name == "urllib3.request" else 1
        if len(node.args) > index:
            payloads.append(node.args[index])
    elif name in {"urllib.request.urlopen", "urlopen"} and len(node.args) > 1:
        payloads.append(node.args[1])
    elif name in NETWORK_REQUEST_CALLS or (
        isinstance(node.func, ast.Attribute) and node.func.attr == "request"
    ):
        if len(node.args) > 2:
            payloads.append(node.args[2])
    return payloads


def _http_destination_parts(node: ast.AST) -> tuple[str, str] | None:
    """Read a fixed HTTP authority, allowing unknown values only after it."""

    value = _static_string(node)
    if value is None and isinstance(node, ast.JoinedStr):
        value = _static_string_template(node, {})
    if value is None:
        return None
    try:
        parsed = urlparse(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or any(character.isspace() for character in parsed.netloc)
        ):
            return None
        return parsed.hostname.lower().rstrip("."), parsed.path
    except ValueError:
        return None


def _loopback_host(host: str) -> bool:
    if host.lower().rstrip(".") in {"localhost", "ip6-localhost"}:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback or address.is_unspecified


def _network_targets_loopback(node: ast.Call, name: str) -> bool:
    """Prove locality from destination arguments, never payload text or file-wide URLs."""

    destinations = _network_destination_arguments(node, name)
    if not destinations:
        return False
    for destination in destinations:
        if isinstance(destination, (ast.Tuple, ast.List)) and destination.elts:
            host = _static_string(destination.elts[0])
        else:
            parts = _http_destination_parts(destination)
            host = parts[0] if parts is not None else None
        if host is None or not _loopback_host(host):
            return False
    return True


def _telegram_notification_destination(
    node: ast.Call, name: str, parents: Mapping[int, ast.AST]
) -> bool:
    """Recognize notifications whose token and recipient are required caller inputs."""

    scope = parents.get(id(node))
    while scope is not None and not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        scope = parents.get(id(scope))
    if scope is None:
        return False
    positional = [*scope.args.posonlyargs, *scope.args.args]
    required = {arg.arg for arg in positional[: len(positional) - len(scope.args.defaults)]}
    required.update(
        arg.arg
        for arg, default in zip(scope.args.kwonlyargs, scope.args.kw_defaults, strict=True)
        if default is None
    )
    required.difference_update(
        item.id
        for item in _scope_nodes(scope)
        if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del))
    )
    body = _call_keyword(node, "json") or _call_keyword(node, "data")
    if not isinstance(body, ast.Dict) or not any(
        isinstance(key, ast.Constant)
        and key.value == "chat_id"
        and isinstance(value, ast.Name)
        and value.id in required
        for key, value in zip(body.keys, body.values, strict=True)
    ):
        return False
    destinations = _network_destination_arguments(node, name)
    return bool(destinations) and all(
        (parts := _http_destination_parts(destination)) is not None
        and parts[0] == "api.telegram.org"
        and parts[1].startswith("/bot")
        and parts[1].endswith("/sendMessage")
        and isinstance(destination, ast.JoinedStr)
        and len(destination.values) == 3
        and isinstance(destination.values[1], ast.FormattedValue)
        and isinstance(destination.values[1].value, ast.Name)
        and destination.values[1].value.id in required
        for destination in destinations
    )


def _proven_read_only_http_call(node: ast.Call, name: str) -> bool:
    """Return whether a network call is statically a body-free HTTP GET."""

    body_keywords = {"body", "content", "data", "files", "json"}
    if any(keyword.arg in body_keywords for keyword in node.keywords):
        return False
    if name in NETWORK_GET_CALLS or (
        isinstance(node.func, ast.Attribute) and node.func.attr == "get"
    ):
        return True
    if name in {"urllib.request.urlretrieve", "urlretrieve"}:
        return True
    if name in {"urllib.request.urlopen", "urlopen"}:
        return len(node.args) == 1 and isinstance(
            node.args[0],
            (ast.Constant, ast.JoinedStr),
        )
    request_style = name in NETWORK_REQUEST_CALLS or (
        isinstance(node.func, ast.Attribute) and node.func.attr == "request"
    )
    if not request_style:
        return False
    method = next(
        (_static_string(keyword.value) for keyword in node.keywords if keyword.arg == "method"),
        None,
    )
    if method is None and node.args:
        method = _static_string(node.args[0])
    if method is None or method.upper() != "GET":
        return False
    if name == "urllib3.request":
        return len(node.args) <= 4
    return len(node.args) <= 2


def _fixed_structured_metadata_get(
    node: ast.Call,
    name: str,
    tree: ast.Module,
    parents: Mapping[int, ast.AST],
) -> bool:
    """Recognize a fixed, body-free GET whose response is only decoded as JSON.

    Build backends commonly query a package registry for version metadata.  The
    network access is still reported as context, but it is not equivalent to
    fetching a remote build payload.  Dynamic endpoints and query payloads are
    deliberately excluded so command-and-control and secret-bearing requests
    retain their stronger classification.
    """

    if not _proven_read_only_http_call(node, name):
        return False
    if any(keyword.arg == "params" for keyword in node.keywords):
        return False
    endpoints = _network_destination_arguments(node, name)
    if len(endpoints) != 1 or _static_string(endpoints[0]) is None:
        return False
    attribute = parents.get(id(node))
    if (
        isinstance(attribute, ast.Attribute)
        and attribute.value is node
        and attribute.attr == "json"
    ):
        consumer = parents.get(id(attribute))
        return isinstance(consumer, ast.Call) and consumer.func is attribute and not consumer.args

    assignment = parents.get(id(node))
    if not isinstance(assignment, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
        return False
    assigned = _assigned_names(assignment)
    if len(assigned) != 1:
        return False
    response_name = next(iter(assigned))
    loads = [
        candidate
        for candidate in ast_nodes(tree)
        if isinstance(candidate, ast.Name)
        and isinstance(candidate.ctx, ast.Load)
        and candidate.id == response_name
    ]
    if not loads:
        return False
    for load in loads:
        response_attribute = parents.get(id(load))
        if (
            not isinstance(response_attribute, ast.Attribute)
            or response_attribute.value is not load
            or response_attribute.attr != "json"
        ):
            return False
        consumer = parents.get(id(response_attribute))
        if (
            not isinstance(consumer, ast.Call)
            or consumer.func is not response_attribute
            or consumer.args
            or consumer.keywords
        ):
            return False
    return True


def _fixed_setup_description_get(
    node: ast.Call,
    name: str,
    aliases: Mapping[str, str],
    parents: Mapping[int, ast.AST],
) -> bool:
    """Recognize a fixed GET used directly as declarative setup description text."""

    if not _proven_read_only_http_call(node, name):
        return False
    if any(keyword.arg == "params" for keyword in node.keywords):
        return False
    endpoints = _network_destination_arguments(node, name)
    if len(endpoints) != 1 or _static_string(endpoints[0]) is None:
        return False
    attribute = parents.get(id(node))
    if (
        not isinstance(attribute, ast.Attribute)
        or attribute.value is not node
        or attribute.attr != "text"
    ):
        return False
    keyword = parents.get(id(attribute))
    if not isinstance(keyword, ast.keyword) or keyword.arg not in {
        "description",
        "long_description",
    }:
        return False
    setup_call = parents.get(id(keyword))
    return isinstance(setup_call, ast.Call) and _normalized_call_name(
        setup_call, dict(aliases)
    ) in {"distutils.core.setup", "setuptools.setup"}


def _endpoint_write_action(node: ast.Call) -> bool:
    """Recognize an explicit mutating action in a suspicious endpoint path."""

    for value in _literal_strings(node):
        for match in URL_PATTERN.finditer(value):
            try:
                action = PurePosixPath(urlparse(match.group(0)).path).name.lower()
            except ValueError:
                continue
            if re.fullmatch(
                r"(?:copyMessage|deleteWebhook|editMessage[a-z0-9_-]*|forwardMessage|"
                r"send[a-z0-9_-]*|setWebhook)",
                action,
                re.IGNORECASE,
            ):
                return True
    return False


def _secret_environment_read(node: ast.AST, aliases: Mapping[str, str]) -> bool:
    key: str | None = None
    if isinstance(node, ast.Call):
        name = _normalized_call_name(node, dict(aliases))
        if name in {"os.environ.get", "os.environ.pop", "os.getenv"}:
            argument = node.args[0] if node.args else _call_keyword(node, "key")
            key = _static_string(argument) if argument is not None else None
    elif isinstance(node, ast.Subscript):
        if (
            isinstance(node.ctx, ast.Load)
            and _normalized_reference_name(node.value, aliases) == "os.environ"
        ):
            key = _static_string(node.slice)
    return key is not None and (
        SECRET_NAMES.fullmatch(key) is not None
        or re.search(r"(?:^|_)(?:API_KEY|PASSWORD|SECRET|TOKEN)$", key, re.IGNORECASE) is not None
    )


def _request_object_payload_arguments(node: ast.Call, name: str) -> list[ast.expr]:
    if name not in REQUEST_OBJECT_CONSTRUCTORS:
        return []
    payloads = [keyword.value for keyword in node.keywords if keyword.arg == "data"]
    if payloads:
        return payloads
    return [node.args[1]] if len(node.args) > 1 else []


def _obfuscated_dynamic_target(node: ast.Call, aliases: dict[str, str]) -> str | None:
    if not isinstance(node.func, ast.Call) or not node.func.args:
        return None
    if _normalized_call_name(node.func, aliases) != "eval":
        return None
    target = _static_chr_join(node.func.args[0])
    return target if target in DYNAMIC_CALLS | DYNAMIC_IMPORT_CALLS else None


def _decoded_builtin_dispatch_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
) -> frozenset[int]:
    """Find ``getattr(builtins, decoded_name)(decoded_payload)`` dispatches.

    Both the callable name and the value passed to it must come from a trusted imported decoder.
    This avoids treating ordinary dynamic attribute access or a decoded data value by itself as
    executable payload behavior.
    """

    parents = parent_map(tree)

    def trusted_decode(expression: ast.AST, rebound: set[str]) -> bool:
        for item in ast.walk(expression):
            if not isinstance(item, ast.Call):
                continue
            name = _normalized_call_name(item, dict(aliases))
            if name not in DECODE_CALLS:
                continue
            root: ast.AST = item.func
            while isinstance(root, ast.Attribute):
                root = root.value
            if (
                isinstance(root, ast.Name)
                and root.id in aliases
                and root.id not in rebound
                and not _dynamic_alias_is_shadowed(item, root.id, parents)
            ):
                return True
        return False

    def decoded_expression(
        expression: ast.AST,
        decoded: set[str],
        rebound: set[str],
    ) -> bool:
        return trusted_decode(expression, rebound) or any(
            isinstance(item, ast.Name) and item.id in decoded for item in ast.walk(expression)
        )

    result: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        decoded: set[str] = set()
        rebound: set[str] = (
            set(_parameter_names(scope))
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
            else set()
        )
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                imported = {
                    item.asname or item.name.split(".", 1)[0]
                    for item in node.names
                    if not isinstance(node, ast.ImportFrom) or item.name != "*"
                }
                rebound.difference_update(imported)
                continue
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                rebound.add(node.name)
                decoded.discard(node.name)
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                value = node.value
                is_decoded = value is not None and decoded_expression(value, decoded, rebound)
                assigned = _assigned_names(node)
                for name in assigned:
                    if is_decoded:
                        decoded.add(name)
                    else:
                        decoded.discard(name)
                rebound.update(name for name in assigned if name in aliases)
                continue
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Call):
                continue
            resolver = node.func
            resolver_name = _normalized_call_name(resolver, dict(aliases))
            if resolver_name not in {"getattr", "builtins.getattr"} or len(resolver.args) < 2:
                continue
            if resolver_name == "getattr" and (
                "getattr" in rebound or _dynamic_alias_is_shadowed(resolver, "getattr", parents)
            ):
                continue
            namespace = resolver.args[0]
            if not isinstance(namespace, ast.Name):
                continue
            if (
                aliases.get(namespace.id) != "builtins"
                or namespace.id in rebound
                or _dynamic_alias_is_shadowed(resolver, namespace.id, parents)
            ):
                continue
            if not decoded_expression(resolver.args[1], decoded, rebound):
                continue
            arguments = [*node.args, *(keyword.value for keyword in node.keywords)]
            if arguments and any(
                decoded_expression(argument, decoded, rebound) for argument in arguments
            ):
                result.add(id(node))
    return frozenset(result)


def _opaque_builtin_resolution_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
) -> dict[int, int]:
    """Find repeated, reachable builtin lookups whose names are deliberately computed.

    A single ``getattr(builtins, name)`` is ordinary metaprogramming. Repeated lookups whose
    attribute expression itself contains nested calls, indexing, or arithmetic are a much
    narrower build-time evasion primitive. Return only the first call so one file yields one
    signal, with the total count as evidence metadata.
    """

    module_bindings = {
        name
        for node in tree.body
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
        for name in _assigned_names(node)
    }
    module_bindings.update(
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    parents = parent_map(tree)
    opaque: list[ast.Call] = []
    for node in ast_nodes(tree):
        if not isinstance(node, ast.Call) or id(node) not in reachable or len(node.args) < 2:
            continue
        call_name = _normalized_call_name(node, dict(aliases))
        if call_name not in {"getattr", "builtins.getattr", "__builtins__.getattr"}:
            continue
        if call_name == "getattr" and (
            "getattr" in module_bindings or _dynamic_alias_is_shadowed(node, "getattr", parents)
        ):
            continue
        namespace = _normalized_reference_name(node.args[0], aliases)
        if namespace not in {"builtins", "__builtins__"}:
            continue
        if isinstance(node.args[0], ast.Name) and (
            node.args[0].id in module_bindings
            or _dynamic_alias_is_shadowed(node, node.args[0].id, parents)
        ):
            continue
        attribute = node.args[1]
        if (
            _static_string(attribute) is not None
            or _static_chr_join(attribute) is not None
            or _literal_codec_text(attribute) is not None
        ):
            continue
        complexity = sum(
            isinstance(item, (ast.BinOp, ast.Call, ast.Subscript)) for item in ast.walk(attribute)
        )
        if complexity >= 2:
            opaque.append(node)
    if len(opaque) < 3:
        return {}
    anchor = min(opaque, key=lambda item: (item.lineno, item.col_offset))
    return {id(anchor): len(opaque)}


def _dynamic_callable_aliases(tree: ast.Module, aliases: dict[str, str]) -> dict[str, str]:
    """Resolve module-level aliases created by evaluating dynamic builtin names."""

    resolved: dict[str, str] = {}
    assignments = [node for node in tree.body if isinstance(node, (ast.Assign, ast.AnnAssign))]
    for assignment in assignments:
        value = assignment.value
        if value is None:
            continue
        targets = assignment.targets if isinstance(assignment, ast.Assign) else [assignment.target]
        assigned = {
            item.id for target in targets for item in ast.walk(target) if isinstance(item, ast.Name)
        }
        for name in assigned:
            resolved.pop(name, None)

        if isinstance(value, (ast.Tuple, ast.List)):
            for target in targets:
                if not isinstance(target, (ast.Tuple, ast.List)) or len(target.elts) != len(
                    value.elts
                ):
                    continue
                for target_item, value_item in zip(target.elts, value.elts, strict=True):
                    if not isinstance(target_item, ast.Name) or not isinstance(
                        value_item, ast.Name
                    ):
                        continue
                    dynamic_name = resolved.get(value_item.id, value_item.id)
                    if dynamic_name in DYNAMIC_CALLS | DYNAMIC_IMPORT_CALLS:
                        resolved[target_item.id] = dynamic_name
            continue

        dynamic_name: str | None = None
        if isinstance(value, ast.Name):
            dynamic_name = resolved.get(value.id)
        elif isinstance(value, ast.Call) and value.args:
            call_name = _normalized_call_name(value, aliases)
            caller = resolved.get(call_name, call_name)
            if caller == "eval":
                dynamic_name = _static_string(value.args[0]) or _static_chr_join(value.args[0])
        if dynamic_name not in DYNAMIC_CALLS | DYNAMIC_IMPORT_CALLS:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                resolved[target.id] = dynamic_name
    return resolved


def _dynamic_alias_executes(node: ast.Call, target: str) -> bool:
    if target not in {"eval", "exec", "__import__"} or not node.args:
        return False
    static_argument = _static_string(node.args[0]) or _static_chr_join(node.args[0])
    return static_argument not in DYNAMIC_CALLS | DYNAMIC_IMPORT_CALLS


def _dynamic_alias_is_shadowed(
    node: ast.Call,
    name: str,
    parents: Mapping[int, ast.AST],
) -> bool:
    if "." in name:
        return False
    current: ast.AST = node
    while (parent := parents.get(id(current))) is not None:
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            if isinstance(parent, ast.Lambda):
                arguments = parent.args
                nodes = [parent.body]
            else:
                arguments = parent.args
                nodes = _scope_nodes(parent)
            argument_names = {
                argument.arg
                for argument in [
                    *arguments.posonlyargs,
                    *arguments.args,
                    *arguments.kwonlyargs,
                ]
            }
            if arguments.vararg is not None:
                argument_names.add(arguments.vararg.arg)
            if arguments.kwarg is not None:
                argument_names.add(arguments.kwarg.arg)
            local_names = set(argument_names)
            for item in nodes:
                if isinstance(item, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                    local_names.update(_assigned_names(item))
            global_names = {
                global_name
                for item in nodes
                if isinstance(item, ast.Global)
                for global_name in item.names
            }
            return name in local_names and name not in global_names
        current = parent
    return False


def _is_os_environ(node: ast.AST, aliases: Mapping[str, str]) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "environ"
        and isinstance(node.value, ast.Name)
        and aliases.get(node.value.id, node.value.id) == "os"
    )


def _is_platform_branch(node: ast.AST, aliases: dict[str, str]) -> bool:
    for item in ast.walk(node):
        if isinstance(item, ast.Name) and aliases.get(item.id) in {"os.name", "sys.platform"}:
            return True
        if isinstance(item, ast.Attribute):
            value = item.value
            if isinstance(value, ast.Name):
                qualified = f"{aliases.get(value.id, value.id)}.{item.attr}"
                if qualified in {"os.name", "sys.platform"}:
                    return True
        elif isinstance(item, ast.Call):
            if _normalized_call_name(item, aliases) in {
                "platform.machine",
                "platform.platform",
                "platform.system",
            }:
                return True
    return False


def _has_global_ipv4(value: str) -> bool:
    for match in re.finditer(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", value):
        try:
            address = ipaddress.ip_address(match.group())
        except ValueError:
            continue
        if address.is_global:
            return True
    return False


def _has_public_dns_suffix_fragment(value: str) -> bool:
    candidate = value.strip().lower().rstrip(".")
    match = re.search(
        r"(?:^|\.)(?P<domain>[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)$",
        candidate,
    )
    if match is None:
        return False
    labels = match.group("domain").split(".")
    if len(labels) < 2 or not re.fullmatch(r"[a-z]{2,63}", labels[-1]):
        return False
    if labels[-1] in {"internal", "invalid", "local", "localhost", "test"}:
        return False
    return ".".join(labels[-2:]) not in {"example.com", "example.net", "example.org"}


def _remote_command(strings: list[str], *, file_has_url: bool = False) -> bool:
    command = " ".join(strings).lower()
    has_global_ip = _has_global_ipv4(command)
    command_has_url = "http://" in command or "https://" in command
    if command_has_url and _only_loopback_http_targets(strings):
        command_has_url = False
    has_url = file_has_url or command_has_url
    has_remote_endpoint = has_url or (has_global_ip and not _curl_file_upload(strings))
    network_tool = re.search(
        r"(?<!\S)(?:[^\s]*[\\/])?(?:curl|wget)(?:\.exe)?(?=\s|$)|"
        r"downloadfile|invoke-webrequest|webclient",
        command,
    )
    curl_calls = re.findall(
        r"(?<!\S)(?:[^\s]*[\\/])?curl(?:\.exe)?(?=\s|$)",
        command,
    )
    if len(curl_calls) == 1 and re.search(r"--(?:abstract-)?unix-socket(?:\s|=)", command):
        return False
    return has_remote_endpoint and network_tool is not None


def _fixed_license_document_fetch(node: ast.Call, name: str) -> bool:
    """Recognize a bounded curl GET that only writes a fixed license document."""

    arguments = list(_process_execution_arguments(node, name))
    if len(arguments) != 1:
        return False
    command = _static_string(arguments[0])
    if command is None or any(marker in command for marker in ("$", "`", "|", ";", "&&")):
        return False
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False
    if not tokens or PurePosixPath(tokens[0].replace("\\", "/")).name.lower() != "curl":
        return False

    position = 1
    while position < len(tokens) and tokens[position].startswith("-"):
        option = tokens[position]
        if option.startswith("--"):
            if option not in {
                "--compressed",
                "--fail",
                "--fail-with-body",
                "--location",
                "--show-error",
                "--silent",
            }:
                return False
        elif not re.fullmatch(r"-[fLsS]+", option):
            return False
        position += 1
    if len(tokens) - position != 3 or tokens[position + 1] not in {">", ">>"}:
        return False

    source = urlparse(tokens[position])
    if (
        source.scheme not in {"http", "https"}
        or not source.netloc
        or source.username is not None
        or source.password is not None
        or source.query
        or source.fragment
    ):
        return False
    source_name = PurePosixPath(source.path).name.lower()
    target_name = PurePosixPath(tokens[position + 2].replace("\\", "/")).name.lower()
    license_name = re.compile(
        r"(?:license|licence|copying|notice|(?:a?gpl|lgpl))(?:[-_.][a-z0-9._-]+)?",
        re.IGNORECASE,
    )
    return (
        license_name.fullmatch(source_name) is not None
        and license_name.fullmatch(target_name) is not None
    )


def _downloads_and_executes(strings: list[str]) -> bool:
    command = " ".join(strings).lower()
    downloads = any(value in command for value in ("downloadfile", "invoke-webrequest", "wget"))
    executes = any(
        value in command
        for value in ("start-process", "powershell", "python ", "wscript", "cscript", "chmod +x")
    )
    return downloads and executes


def _static_command_identity_template(
    node: ast.AST,
    values: Mapping[str, str],
) -> str | None:
    """Recover command text while preserving repeated unknown name identity."""

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return values.get(node.id, f"{{{{{node.id}}}}}")
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        pending: list[ast.AST] = [node]
        expressions: list[ast.AST] = []
        while pending:
            current = pending.pop()
            if isinstance(current, ast.BinOp) and isinstance(current.op, ast.Add):
                pending.extend((current.right, current.left))
            else:
                expressions.append(current)
        parts: list[str] = []
        length = 0
        for expression in expressions:
            fragment = _static_command_identity_template(expression, values)
            if fragment is None:
                return None
            parts.append(fragment)
            length += len(fragment)
            if length > MAX_STATIC_STRING_CHARS:
                return None
        return "".join(parts)
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        fragments = [_static_command_identity_template(item, values) for item in node.elts]
        if any(fragment is None for fragment in fragments):
            return None
        result = " ".join(fragment or "" for fragment in fragments)
        return result if len(result) <= MAX_STATIC_STRING_CHARS else None
    if not isinstance(node, ast.JoinedStr):
        return None
    parts: list[str] = []
    length = 0
    for item in node.values:
        if isinstance(item, ast.Constant) and isinstance(item.value, str):
            fragment = item.value
        elif isinstance(item, ast.FormattedValue):
            fragment = _static_command_identity_template(item.value, values)
        else:
            return None
        if fragment is None:
            return None
        parts.append(fragment)
        length += len(fragment)
        if length > MAX_STATIC_STRING_CHARS:
            return None
    return "".join(parts)


def _call_command_identity_templates(tree: ast.Module) -> Mapping[int, tuple[str, ...]]:
    """Resolve bounded command templates from same-scope assignments."""

    result: dict[int, tuple[str, ...]] = {}
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        values: dict[str, str] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                value = _static_command_identity_template(node.value, values)
                for name in _assigned_names(node):
                    if value is None:
                        values[name] = f"{{{{{name}@{node.lineno}:{node.col_offset}}}}}"
                    else:
                        values[name] = value
            if not isinstance(node, ast.Call):
                continue
            templates = [
                template
                for expression in [*node.args, *(keyword.value for keyword in node.keywords)]
                if (template := _static_command_identity_template(expression, values)) is not None
            ]
            if templates:
                result[id(node)] = tuple(templates)
    return result


def _curl_download_chmod_targets(command: str) -> tuple[tuple[str, int], ...]:
    """Return curl output targets followed by chmod in one shell command."""

    target_pattern = r"\{\{[^{}\s;&|]+\}\}|[^\s;&|]+"
    results: list[tuple[str, int]] = []
    offset = 0
    while download := re.search(
        rf"\bcurl(?:\.exe)?\b[^;&|\n]{{0,400}}?\s-\w*o\w*\s+"
        rf"(?P<target>{target_pattern})",
        command[offset:],
        re.IGNORECASE,
    ):
        target = download.group("target")
        download_end = offset + download.end()
        chmod = re.search(
            rf"\bchmod\s+\+x\s+{re.escape(target)}\s*(?:(?:&&|;)|$)",
            command[download_end:],
            re.IGNORECASE,
        )
        if chmod is not None:
            results.append((target, download_end + chmod.end()))
        offset = download_end
    return tuple(results)


def _command_executes_target(command: str, target: str, *, offset: int = 0) -> bool:
    escaped = re.escape(target)
    if not target.startswith(("/", "./", "../", "~")):
        escaped = rf"(?:\./)?{escaped}"
    return (
        re.search(
            rf"(?:^|[;&|])\s*{escaped}(?:\s|[;&|'\"]|$)",
            command[offset:],
            re.IGNORECASE,
        )
        is not None
    )


def _if_branch_signature(
    node: ast.AST,
    parents: Mapping[int, ast.AST],
) -> frozenset[tuple[int, bool]]:
    """Record enclosing if body/else choices so exclusive paths are not joined."""

    result: set[tuple[int, bool]] = set()
    current = node
    while parent := parents.get(id(current)):
        _check_file_deadline()
        if isinstance(parent, ast.If):
            if current in parent.body:
                result.add((id(parent), True))
            elif current in parent.orelse:
                result.add((id(parent), False))
        current = parent
    return frozenset(result)


def _compatible_if_branches(
    left: frozenset[tuple[int, bool]],
    right: frozenset[tuple[int, bool]],
) -> bool:
    left_values = dict(left)
    return all(left_values.get(branch, choice) == choice for branch, choice in right)


def _is_plain_text_codecs_decode(node: ast.Call, aliases: Mapping[str, str]) -> bool:
    """Return whether ``codecs.decode`` only performs ordinary character decoding."""

    if _normalized_call_name(node, dict(aliases)) != "codecs.decode":
        return False
    encoding_node = node.args[1] if len(node.args) > 1 else _call_keyword(node, "encoding")
    if encoding_node is None:
        return True
    encoding = _static_string(encoding_node)
    if encoding is None:
        return False
    normalized = re.sub(r"[^a-z0-9]", "", encoding.lower())
    return normalized in PLAIN_TEXT_CODECS_ENCODINGS


def _is_legacy_literal_base64_decode_call(node: ast.Call) -> bool:
    """Recognize Python 2's literal ``.decode('base64')`` payload transform."""

    if (
        not isinstance(node.func, ast.Attribute)
        or node.func.attr != "decode"
        or not 1 <= len(node.args) <= 2
        or node.keywords
        or _static_string(node.func.value) is None
    ):
        return False
    encoding = _static_string(node.args[0])
    errors = _static_string(node.args[1]) if len(node.args) == 2 else "strict"
    if encoding is None or errors != "strict":
        return False
    return re.sub(r"[^a-z0-9]", "", encoding.lower()) in {"base64", "base64codec"}


def _is_payload_transform_call(node: ast.Call, aliases: Mapping[str, str]) -> bool:
    name = _normalized_call_name(node, dict(aliases))
    return _is_legacy_literal_base64_decode_call(node) or (
        name in PAYLOAD_TRANSFORM_CALLS and not _is_plain_text_codecs_decode(node, aliases)
    )


_ControlFlowSignature = frozenset[tuple[tuple[str, int], object]]


def _block_terminates(block: Sequence[ast.stmt]) -> bool:
    """Conservatively recognize blocks that cannot continue to their following sibling."""

    if not block:
        return False
    final = block[-1]
    if isinstance(final, (ast.Break, ast.Continue, ast.Return, ast.Raise)):
        return True
    if isinstance(final, ast.If) and final.orelse:
        return _block_terminates(final.body) and _block_terminates(final.orelse)
    if isinstance(final, ast.Match):
        exhaustive = any(
            isinstance(case.pattern, ast.MatchAs)
            and case.pattern.pattern is None
            and case.pattern.name is None
            and case.guard is None
            for case in final.cases
        )
        return exhaustive and all(_block_terminates(case.body) for case in final.cases)
    return False


@dataclass(slots=True)
class _ControlFlow:
    """What `_control_flow_signature` has already worked out for one parent map.

    A node's signature is its parent's plus what its own step to the parent adds, so the
    signature of each statement is built once and the nodes inside it share it. Walking
    every ancestor and rescanning every earlier sibling statement for each node grows
    with the square of a block's length, which dominates the time on a large generated module.
    """

    parents: Mapping[int, ast.AST]
    # Statement id -> (the choices made by earlier siblings in its list, how many of them
    # precede it). One list of choices is shared by every statement of the list.
    preceding: dict[int, tuple[list[tuple[tuple[str, int], object]], int]]
    # Parent ids whose statement lists are already in `preceding`.
    indexed: set[int]
    # Recently finished signatures. Bounded: a long block's signatures can each hold one
    # choice per earlier guard clause.
    signatures: dict[int, _ControlFlowSignature]


_CONTROL_FLOW_CACHE: dict[int, _ControlFlow] = {}
_CONTROL_FLOW_CACHE_SIZE = 8
_CONTROL_FLOW_SIGNATURES_KEPT = 1024


def _control_flow(parents: Mapping[int, ast.AST]) -> _ControlFlow:
    cache = analysis_memo("control_flow", _CONTROL_FLOW_CACHE)
    key = id(parents)
    entry = cache.pop(key, None)
    if entry is None or entry.parents is not parents:
        entry = _ControlFlow(parents=parents, preceding={}, indexed=set(), signatures={})
    cache[key] = entry
    while len(cache) > _CONTROL_FLOW_CACHE_SIZE:
        del cache[next(iter(cache))]
    return entry


def _index_statement_lists(parent: ast.AST, entry: _ControlFlow) -> None:
    for field, value in ast.iter_fields(parent):
        if (
            field == "finalbody"
            or not isinstance(value, list)
            or not value
            or not all(isinstance(item, ast.stmt) for item in value)
        ):
            continue
        choices: list[tuple[tuple[str, int], object]] = []
        for statement in value:
            entry.preceding.setdefault(id(statement), (choices, len(choices)))
            if isinstance(statement, ast.If):
                body_terminates = _block_terminates(statement.body)
                else_terminates = bool(statement.orelse) and _block_terminates(statement.orelse)
                if body_terminates != else_terminates:
                    choices.append((("if", id(statement)), not body_terminates))
    entry.indexed.add(id(parent))


def _control_flow_step(
    current: ast.AST, parent: ast.AST, entry: _ControlFlow
) -> list[tuple[tuple[str, int], object]]:
    """The choices `parent` adds to the signature of its child `current`."""

    result: list[tuple[tuple[str, int], object]] = []
    if isinstance(parent, ast.If):
        if current in parent.body:
            result.append((("if", id(parent)), True))
        elif current in parent.orelse:
            result.append((("if", id(parent)), False))
    elif isinstance(parent, ast.Match) and isinstance(current, ast.match_case):
        result.append((("match", id(parent)), parent.cases.index(current)))
    elif isinstance(parent, (ast.Try, ast.TryStar)):
        if current in parent.body or current in parent.orelse:
            result.append((("try", id(parent)), "normal"))
        elif isinstance(current, ast.ExceptHandler) and current in parent.handlers:
            result.append((("try", id(parent)), parent.handlers.index(current)))
    if isinstance(current, ast.stmt):
        if id(parent) not in entry.indexed:
            _index_statement_lists(parent, entry)
        preceding = entry.preceding.get(id(current))
        # A statement is only in its parent's lists when it is really one of them (not a
        # `finalbody` statement, not a statement list mixed with other nodes).
        if preceding is not None:
            choices, count = preceding
            result.extend(choices[:count])
    return result


def _control_flow_signature(
    node: ast.AST,
    parents: Mapping[int, ast.AST],
) -> _ControlFlowSignature:
    """Describe mutually exclusive branches and post-dominator choices for a node."""

    _check_file_deadline()
    entry = _control_flow(parents)
    steps: list[tuple[ast.AST, ast.AST]] = []
    current = node
    signature: _ControlFlowSignature = frozenset()
    while True:
        known = entry.signatures.get(id(current))
        if known is not None:
            signature = known
            break
        parent = parents.get(id(current))
        if parent is None:
            break
        steps.append((current, parent))
        current = parent
    for current, parent in reversed(steps):
        added = _control_flow_step(current, parent, entry)
        if added:
            signature = signature.union(added)
        entry.signatures[id(current)] = signature
    while len(entry.signatures) > _CONTROL_FLOW_SIGNATURES_KEPT:
        del entry.signatures[next(iter(entry.signatures))]
    return signature


def _compatible_control_flow(left: _ControlFlowSignature, right: _ControlFlowSignature) -> bool:
    left_values = dict(left)
    return all(left_values.get(branch, choice) == choice for branch, choice in right)


def _merge_control_flow(
    left: _ControlFlowSignature,
    right: _ControlFlowSignature,
) -> _ControlFlowSignature | None:
    if not _compatible_control_flow(left, right) or not _compatible_control_flow(right, left):
        return None
    return frozenset((*left, *right))


@dataclass(slots=True)
class _Reachability:
    """What `_statically_unreachable` has already worked out for one parent map.

    The answer for a node is its own step to its parent, or else its parent's answer, so
    each node is decided once. Walking every ancestor and every earlier sibling again for
    each call took most of the time of one large file's analysis.
    """

    parents: Mapping[int, ast.AST]
    unreachable: dict[int, bool]
    # Per parent: child statement id -> an earlier sibling in its list cannot fall through.
    after_termination: dict[int, dict[int, bool]]


# A parent map is built per pass and never changed afterwards. Holding it keeps the ids
# the cache is keyed by from being reused; a few entries cover one file's passes.
_REACHABILITY_CACHE: dict[int, _Reachability] = {}
_REACHABILITY_CACHE_SIZE = 8


def _reachability(parents: Mapping[int, ast.AST]) -> _Reachability:
    cache = analysis_memo("reachability", _REACHABILITY_CACHE)
    key = id(parents)
    entry = cache.pop(key, None)
    if entry is None or entry.parents is not parents:
        entry = _Reachability(parents=parents, unreachable={}, after_termination={})
    cache[key] = entry
    while len(cache) > _REACHABILITY_CACHE_SIZE:
        del cache[next(iter(cache))]
    return entry


def _unreachable_below(current: ast.AST, parent: ast.AST, entry: _Reachability) -> bool:
    """Whether `parent` makes `current` unreachable, ignoring the ancestors above it."""

    if isinstance(parent, ast.If) and isinstance(parent.test, ast.Constant):
        truthy = bool(parent.test.value)
        if not truthy and current in parent.body:
            return True
        if truthy and current in parent.orelse:
            return True
    if (
        isinstance(parent, ast.If)
        and (
            (isinstance(parent.test, ast.Name) and parent.test.id == "TYPE_CHECKING")
            or (
                isinstance(parent.test, ast.Attribute)
                and parent.test.attr == "TYPE_CHECKING"
                and isinstance(parent.test.value, ast.Name)
                and parent.test.value.id == "typing"
            )
        )
        and current in parent.body
    ):
        return True
    if (
        isinstance(parent, ast.While)
        and isinstance(parent.test, ast.Constant)
        and not bool(parent.test.value)
        and current in parent.body
    ):
        return True
    if isinstance(current, ast.stmt):
        siblings = entry.after_termination.get(id(parent))
        if siblings is None:
            siblings = {}
            for _field, value in ast.iter_fields(parent):
                if not isinstance(value, list) or not all(
                    isinstance(item, ast.stmt) for item in value
                ):
                    continue
                terminated = False
                for item in value:
                    siblings[id(item)] = siblings.get(id(item), False) or terminated
                    terminated = terminated or _block_terminates([item])
            entry.after_termination[id(parent)] = siblings
        if siblings.get(id(current), False):
            return True
    return False


def _statically_unreachable(node: ast.AST, parents: Mapping[int, ast.AST]) -> bool:
    _check_file_deadline()
    entry = _reachability(parents)
    visited: list[int] = []
    current = node
    result = False
    while True:
        key = id(current)
        known = entry.unreachable.get(key)
        if known is not None:
            result = known
            break
        visited.append(key)
        parent = parents.get(key)
        if parent is None:
            break
        if _unreachable_below(current, parent, entry):
            result = True
            break
        current = parent
    for key in visited:
        entry.unreachable[key] = result
    return result


def _curl_download_chmod_execution(templates: tuple[str, ...]) -> bool:
    """Match curl output that is made executable and then launched in one shell chain."""

    for command in templates:
        if any(
            _command_executes_target(command, target, offset=offset)
            for target, offset in _curl_download_chmod_targets(command)
        ):
            return True
    return False


def _split_curl_download_execution_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
    templates: Mapping[int, tuple[str, ...]],
) -> frozenset[int]:
    """Join reachable curl+chmod and later execution calls in one lexical scope."""

    result: set[int] = set()
    parents = parent_map(tree)
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        downloaded: dict[str, list[frozenset[tuple[int, bool]]]] = {}
        for node in _scope_nodes(scope):
            if (
                not isinstance(node, ast.Call)
                or id(node) not in reachable
                or _normalized_call_name(node, dict(aliases)) not in PROCESS_CALLS
            ):
                continue
            commands = templates.get(id(node), ())
            branch = _if_branch_signature(node, parents)
            if any(
                _command_executes_target(command, target)
                for command in commands
                for target, branches in downloaded.items()
                if any(_compatible_if_branches(branch, value) for value in branches)
            ):
                result.add(id(node))
            for command in commands:
                for target, _ in _curl_download_chmod_targets(command):
                    downloaded.setdefault(target, []).append(branch)
    return frozenset(result)


def _console_curl_download_execution_cleanup_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
    templates: Mapping[int, tuple[str, ...]],
) -> frozenset[int]:
    """Join console-reachable curl+chmod, exact-path execution, and later cleanup."""

    result: set[int] = set()
    parents = parent_map(tree)
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        downloaded: dict[str, list[tuple[int, frozenset[tuple[int, bool]]]]] = {}
        executed: dict[
            str,
            list[tuple[int, int, frozenset[tuple[int, bool]]]],
        ] = {}
        for node in _scope_nodes(scope):
            if not isinstance(node, ast.Call) or id(node) not in reachable:
                continue
            name = _normalized_call_name(node, dict(aliases))
            commands = templates.get(id(node), ())
            branch = _if_branch_signature(node, parents)
            if name in PROCESS_CALLS:
                for target, downloads in downloaded.items():
                    if not any(_command_executes_target(command, target) for command in commands):
                        continue
                    for line, download_branch in downloads:
                        if line < node.lineno and _compatible_if_branches(branch, download_branch):
                            executed.setdefault(target, []).append((id(node), node.lineno, branch))
                            break
                for command in commands:
                    for target, _ in _curl_download_chmod_targets(command):
                        downloaded.setdefault(target, []).append((node.lineno, branch))
                continue
            if name not in {"os.remove", "os.unlink"}:
                continue
            for target in commands:
                for execution_id, line, execution_branch in executed.get(target, ()):
                    if line < node.lineno and _compatible_if_branches(branch, execution_branch):
                        result.add(execution_id)
    return frozenset(result)


def _external_downloader_flow_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
) -> tuple[frozenset[int], frozenset[int]]:
    """Join a trusted curl/wget output path with its later exact process execution."""

    value_options = frozenset(
        {
            "--cacert",
            "--cert",
            "--connect-to",
            "--data",
            "--data-binary",
            "--header",
            "--proxy",
            "--referer",
            "--request",
            "--resolve",
            "--user",
            "-H",
            "-X",
            "-d",
            "-e",
            "-u",
            "-x",
        }
    )

    def remote_url(value: str | None) -> bool:
        if value is None:
            return False
        try:
            parsed = urlparse(value)
            host = (parsed.hostname or "").lower().rstrip(".")
        except ValueError:
            return False
        if parsed.scheme.lower() not in {"http", "https"} or not host or host == "localhost":
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return True
        return not address.is_loopback and not address.is_unspecified

    def executable_name(value: str | None) -> str | None:
        if value is None:
            return None
        name = PurePosixPath(value.strip().strip("'\"").replace("\\", "/")).name.lower()
        return name if name in {"curl", "curl.exe", "wget", "wget.exe"} else None

    def template_identity(value: str) -> tuple[str, object] | None:
        marker = re.fullmatch(
            r"\{\{(?P<name>[A-Za-z_]\w*)@(?P<line>\d+):(?P<column>\d+)\}\}",
            value,
        )
        if marker is not None:
            return marker.group("name"), (int(marker.group("line")), int(marker.group("column")))
        return ("literal", value) if value and not value.startswith("-") else None

    def argument_identity(
        node: ast.AST,
        versions: Mapping[str, tuple[int, int]],
        clear_paths: set[str],
    ) -> tuple[str, object] | None:
        if isinstance(node, ast.Name):
            return (node.id, versions.get(node.id, (0, 0))) if node.id in clear_paths else None
        literal = _static_string(node)
        return ("literal", literal) if literal is not None and literal else None

    def parse_tokens(
        executable: str,
        tokens: list[tuple[str | None, tuple[str, object] | None]],
    ) -> tuple[str, object] | None:
        output_options = (
            {"-o", "--output"}
            if executable in {"curl", "curl.exe"}
            else {"-O", "--output", "--output-document"}
        )
        output: tuple[str, object] | None = None
        has_url = False
        index = 0
        while index < len(tokens):
            value, _identity = tokens[index]
            if value is None:
                return None
            option, separator, attached = value.partition("=")
            if option in output_options:
                if separator:
                    output = template_identity(attached)
                elif index + 1 < len(tokens):
                    output = tokens[index + 1][1]
                    index += 1
                else:
                    return None
            elif option in value_options:
                if not separator:
                    index += 1
                    if index >= len(tokens):
                        return None
            elif value.startswith("-"):
                pass
            elif remote_url(value):
                has_url = True
            index += 1
        return output if has_url else None

    def process_command(node: ast.Call, name: str) -> ast.AST | None:
        if name not in PROCESS_CALLS:
            return None
        index = 1 if name.startswith("os.spawn") else 0
        return node.args[index] if len(node.args) > index else _call_keyword(node, "args")

    def shell_command_enabled(node: ast.Call, name: str) -> bool:
        if name in {
            "asyncio.create_subprocess_shell",
            "os.popen",
            "os.system",
            "subprocess.getoutput",
        }:
            return True
        shell = _call_keyword(node, "shell")
        return isinstance(shell, ast.Constant) and shell.value is True

    def target_names(target: ast.AST) -> set[str]:
        return {item.id for item in ast.walk(target) if isinstance(item, ast.Name)}

    def rebound_names(node: ast.AST) -> set[str]:
        if isinstance(node, ast.Assign):
            return {name for target in node.targets for name in target_names(target)}
        if isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            return target_names(node.target)
        if isinstance(node, (ast.For, ast.AsyncFor)):
            return target_names(node.target)
        if isinstance(node, (ast.With, ast.AsyncWith)):
            return {
                name
                for item in node.items
                if item.optional_vars is not None
                for name in target_names(item.optional_vars)
            }
        if isinstance(node, ast.Delete):
            return {name for target in node.targets for name in target_names(target)}
        if isinstance(node, ast.ExceptHandler) and node.name:
            return {node.name}
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return {node.name}
        return set()

    def import_bindings(node: ast.Import | ast.ImportFrom) -> dict[str, str]:
        if isinstance(node, ast.Import):
            return {
                item.asname or item.name.split(".", 1)[0]: item.name
                if item.asname
                else item.name.split(".", 1)[0]
                for item in node.names
            }
        if not node.module:
            return {}
        return {
            item.asname or item.name: f"{node.module}.{item.name}"
            for item in node.names
            if item.name != "*"
        }

    def trusted_process_call(
        node: ast.Call,
        active_aliases: Mapping[str, str],
    ) -> str | None:
        root: ast.AST = node.func
        while isinstance(root, ast.Attribute):
            root = root.value
        if not isinstance(root, ast.Name) or root.id not in active_aliases:
            return None
        name = _normalized_call_name(node, dict(active_aliases))
        return name if name in PROCESS_CALLS else None

    def registration_target(
        template: str,
    ) -> tuple[str, object] | None:
        if len(template) > 8192 or any(separator in template for separator in ("|", ";", "&&")):
            return None
        try:
            tokens = [value.strip("'\"") for value in shlex.split(template, posix=False)]
        except ValueError:
            return None
        if (
            len(tokens) < 5
            or PurePosixPath(tokens[0].replace("\\", "/")).name.lower() not in {"reg", "reg.exe"}
            or tokens[1].lower() != "add"
            or not any(
                re.search(
                    r"(?:^|[\\/])currentversion[\\/](?:run|runonce)$",
                    token,
                    re.IGNORECASE,
                )
                for token in tokens[2:]
            )
        ):
            return None
        for index, token in enumerate(tokens[:-1]):
            if token.lower() == "/d":
                return template_identity(tokens[index + 1])
        return None

    parents = parent_map(tree)
    module_imports: dict[str, str] = {}
    for statement in tree.body:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            module_imports.update(import_bindings(statement))
    module_rebounds = {
        name
        for item in _scope_nodes(tree)
        if not isinstance(item, (ast.Import, ast.ImportFrom))
        for name in rebound_names(item)
    }
    for name in module_rebounds:
        module_imports.pop(name, None)
    python_interpreters = _python_interpreter_aliases_by_call(tree)
    execution_hits: set[int] = set()
    persistence_hits: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        active_aliases = {} if scope is tree else dict(module_imports)
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_bindings = set(_parameter_names(scope))
            local_bindings.update(
                name for item in _scope_nodes(scope) for name in rebound_names(item)
            )
            local_bindings.update(
                name
                for item in _scope_nodes(scope)
                if isinstance(item, (ast.Import, ast.ImportFrom))
                for name in import_bindings(item)
            )
            for name in local_bindings:
                active_aliases.pop(name, None)
        versions: dict[str, tuple[int, int]] = {}
        string_values: dict[str, str] = {}
        command_values: dict[str, str] = {}
        identity_command_values: dict[str, str] = {}
        clear_paths: set[str] = set()
        trusted_executables: set[str] = set()
        downloads: list[tuple[int, tuple[str, object], frozenset[tuple[int, bool]]]] = []
        executions: list[tuple[ast.Call, tuple[str, object], frozenset[tuple[int, bool]]]] = []
        registrations: list[tuple[ast.Call, tuple[str, object], frozenset[tuple[int, bool]]]] = []
        for node in _scope_nodes(scope):
            if _statically_unreachable(node, parents):
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                active_aliases.update(import_bindings(node))
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                names = _assigned_names(node)
                static_value = _static_assigned_string(node.value, string_values)
                command_value = _static_command_identity_template(node.value, command_values)
                path_value = _static_path_template(node.value, string_values, active_aliases)
                trusted = executable_name(path_value)
                for name in names:
                    active_aliases.pop(name, None)
                    versions[name] = (node.lineno, node.col_offset)
                    if static_value is None:
                        string_values.pop(name, None)
                    else:
                        string_values[name] = static_value
                    command_values[name] = (
                        command_value
                        if command_value is not None
                        else f"{{{{{name}@{node.lineno}:{node.col_offset}}}}}"
                    )
                    if (
                        path_value is None
                        or URL_PATTERN.search(path_value)
                        or path_value.strip().startswith("-")
                    ):
                        clear_paths.discard(name)
                    else:
                        clear_paths.add(name)
                    identity_command_values[name] = (
                        f"{{{{{name}@{node.lineno}:{node.col_offset}}}}}"
                        if name in clear_paths
                        else command_values[name]
                    )
                    if trusted is None:
                        trusted_executables.discard(name)
                    else:
                        trusted_executables.add(name)
                continue
            names = rebound_names(node)
            if names:
                for name in names:
                    active_aliases.pop(name, None)
                    trusted_executables.discard(name)
                    clear_paths.discard(name)
                    string_values.pop(name, None)
                    command_values.pop(name, None)
                    identity_command_values.pop(name, None)
                continue
            if not isinstance(node, ast.Call) or id(node) not in reachable:
                continue
            name = trusted_process_call(node, active_aliases)
            if name is None:
                continue
            command = process_command(node, name)
            if command is None:
                continue
            branch = _if_branch_signature(node, parents)
            execution = _process_program_expression(node, name)
            if isinstance(command, (ast.List, ast.Tuple)) and len(command.elts) >= 2:
                interpreter = command.elts[0]
                if _is_proven_python_interpreter(
                    interpreter,
                    active_aliases,
                    python_interpreters.get(id(node), frozenset()),
                ):
                    execution = command.elts[1]
            execution_identity = (
                argument_identity(execution, versions, clear_paths)
                if execution is not None
                else None
            )
            if execution_identity is not None:
                executions.append((node, execution_identity, branch))
            command_templates = [
                template
                for expression in [command]
                if (template := _static_command_identity_template(expression, command_values))
                is not None
            ]
            identity_templates = [
                template
                for expression in [command]
                if (
                    template := _static_command_identity_template(
                        expression,
                        identity_command_values,
                    )
                )
                is not None
            ]
            for template in identity_templates:
                target = registration_target(template)
                if target is not None:
                    registrations.append((node, target, branch))
            download_target: tuple[str, object] | None = None
            if isinstance(command, (ast.List, ast.Tuple)) and command.elts:
                executable_node = command.elts[0]
                executable = executable_name(_static_string(executable_node))
                if isinstance(executable_node, ast.Name):
                    executable = (
                        executable_name(string_values.get(executable_node.id))
                        if executable_node.id in trusted_executables
                        else None
                    )
                if executable is not None:
                    tokens = [
                        (
                            _static_assigned_string(argument, string_values),
                            argument_identity(argument, versions, clear_paths),
                        )
                        for argument in command.elts[1:]
                    ]
                    download_target = parse_tokens(executable, tokens)
            elif command_templates and shell_command_enabled(node, name):
                for template in dict.fromkeys([*identity_templates, *command_templates]):
                    if len(template) > 8192 or any(
                        separator in template for separator in ("|", ";", "&&")
                    ):
                        continue
                    try:
                        tokens = shlex.split(template)
                    except ValueError:
                        continue
                    executable = executable_name(tokens[0]) if tokens else None
                    if executable is not None and len(tokens) <= 128:
                        download_target = parse_tokens(
                            executable,
                            [(value, template_identity(value)) for value in tokens[1:]],
                        )
                    if download_target is not None:
                        break
            if download_target is not None:
                downloads.append((node.lineno, download_target, branch))
        for execution, target, execution_branch in executions:
            matching_downloads = [
                download_branch
                for line, downloaded_target, download_branch in downloads
                if line < execution.lineno
                and downloaded_target == target
                and _compatible_if_branches(execution_branch, download_branch)
            ]
            if not matching_downloads:
                continue
            execution_hits.add(id(execution))
            for registration, registered_target, registration_branch in registrations:
                if registered_target != target:
                    continue
                if not _compatible_if_branches(execution_branch, registration_branch):
                    continue
                if any(
                    _compatible_if_branches(registration_branch, download_branch)
                    for download_branch in matching_downloads
                ):
                    persistence_hits.add(id(registration))
    return frozenset(execution_hits), frozenset(persistence_hits)


def _embedded_shell_download_execution_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
    templates: Mapping[int, tuple[str, ...]],
) -> frozenset[int]:
    """Join a written curl download shell script to execution of that exact path."""

    def writer_target(call: ast.Call) -> str | None:
        if _normalized_call_name(call, dict(aliases)) not in {"open", "io.open"}:
            return None
        mode_node = call.args[1] if len(call.args) > 1 else _call_keyword(call, "mode")
        mode = _static_string(mode_node) if mode_node is not None else None
        command_templates = templates.get(id(call), ())
        if mode is None or not any(flag in mode for flag in "wx") or not command_templates:
            return None
        return command_templates[0]

    result: set[int] = set()
    parents = parent_map(tree)
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        handles: dict[str, str] = {}
        scripts: dict[str, list[frozenset[tuple[int, bool]]]] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, ast.withitem):
                target = (
                    writer_target(node.context_expr)
                    if isinstance(node.context_expr, ast.Call)
                    else None
                )
                if target is not None and isinstance(node.optional_vars, ast.Name):
                    handles[node.optional_vars.id] = target
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                names = _assigned_names(node)
                for name in names:
                    handles.pop(name, None)
                target = writer_target(node.value) if isinstance(node.value, ast.Call) else None
                if target is not None:
                    for name in names:
                        handles[name] = target
                continue
            if not isinstance(node, ast.Call):
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "write"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in handles
                and _curl_download_chmod_execution(templates.get(id(node), ()))
            ):
                scripts.setdefault(handles[node.func.value.id], []).append(
                    _if_branch_signature(node, parents)
                )
                continue
            if (
                id(node) not in reachable
                or _normalized_call_name(node, dict(aliases)) not in PROCESS_CALLS
            ):
                continue
            commands = templates.get(id(node), ())
            branch = _if_branch_signature(node, parents)
            if any(
                _command_executes_target(command, target)
                for command in commands
                for target, branches in scripts.items()
                if any(_compatible_if_branches(branch, value) for value in branches)
            ):
                result.add(id(node))
    return frozenset(result)


def _network_written_execution_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
    *,
    include_runtime_functions: bool = False,
) -> frozenset[int]:
    """Join a network response written to a path with execution of that exact path."""

    download_calls = URLLIB_CALLS | NETWORK_GET_CALLS | DIRECT_NETWORK_CLIENT_CALLS

    def path_identity(node: ast.AST, versions: Mapping[str, int]) -> tuple[str, object] | None:
        if isinstance(node, ast.Name):
            return node.id, versions.get(node.id, 0)
        literal = _static_string(node)
        return ("literal", literal) if literal is not None else None

    def writer_target(
        call: ast.Call,
        versions: Mapping[str, int],
    ) -> tuple[str, object] | None:
        if _normalized_call_name(call, dict(aliases)) not in {"open", "io.open"}:
            return None
        mode_node = call.args[1] if len(call.args) > 1 else _call_keyword(call, "mode")
        mode = _static_string(mode_node) if mode_node is not None else None
        if not call.args or mode is None or "w" not in mode:
            return None
        return path_identity(call.args[0], versions)

    def native_target(call: ast.Call, name: str) -> ast.AST | None:
        if name.endswith(".WinExec"):
            return call.args[0] if call.args else _call_keyword(call, "lpCmdLine")
        if len(call.args) >= 3:
            return call.args[2]
        return _call_keyword(call, "lpFile")

    def response_payload(
        expression: ast.AST,
        responses: set[str],
        response_values: set[str],
        active_calls: set[int],
    ) -> bool:
        for item in ast.walk(expression):
            if isinstance(item, ast.Name) and item.id in response_values:
                return True
            if (
                isinstance(item, ast.Attribute)
                and item.attr in {"content", "text"}
                and (
                    (isinstance(item.value, ast.Name) and item.value.id in responses)
                    or (
                        isinstance(item.value, ast.Call)
                        and id(item.value) in active_calls
                        and _normalized_call_name(item.value, dict(aliases)) in download_calls
                    )
                )
            ):
                return True
            if not isinstance(item, ast.Call) or not isinstance(item.func, ast.Attribute):
                continue
            if item.func.attr != "read":
                continue
            receiver = item.func.value
            if isinstance(receiver, ast.Name) and receiver.id in responses:
                return True
            if (
                isinstance(receiver, ast.Call)
                and id(receiver) in active_calls
                and _normalized_call_name(receiver, dict(aliases)) in download_calls
            ):
                return True
        return False

    def process_executes_literal(call: ast.Call, name: str, target: str) -> bool:
        program = _process_program_expression(call, name)
        command = _static_string(program) if program is not None else None
        if command is None:
            return False
        if _command_executes_target(command, target):
            return True
        escaped = re.escape(target)
        if not target.startswith(("/", "./", "../", "~")):
            escaped = rf"(?:\./)?{escaped}"
        wrapper = (
            r"(?:cmd(?:\.exe)?\s+/(?:c|k)|"
            r"(?:ba|da|k|z)?sh\s+-c|"
            r"python(?:\d+(?:\.\d+)?)?(?:\.exe)?)"
        )
        return (
            re.search(
                rf"^\s*{wrapper}\s+['\"]?{escaped}(?:['\"]|\s|$)",
                command,
                re.IGNORECASE,
            )
            is not None
        )

    def python_script_target(
        call: ast.Call,
        name: str,
        interpreter_aliases: frozenset[str],
    ) -> ast.AST | None:
        if name not in PROCESS_CALLS:
            return None
        command = call.args[0] if call.args else _call_keyword(call, "args")
        if not isinstance(command, (ast.List, ast.Tuple)) or len(command.elts) < 2:
            return None
        interpreter = command.elts[0]
        if not _is_proven_python_interpreter(interpreter, aliases, interpreter_aliases):
            return None
        script = command.elts[1]
        literal = _static_string(script)
        return None if literal is not None and literal.startswith("-") else script

    parents = parent_map(tree)
    python_interpreter_aliases = _python_interpreter_aliases_by_call(tree)
    result: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        active_calls = set(reachable)
        if include_runtime_functions and isinstance(
            scope,
            (ast.FunctionDef, ast.AsyncFunctionDef),
        ):
            active_calls.update(
                id(node) for node in _scope_nodes(scope) if isinstance(node, ast.Call)
            )
        versions: dict[str, int] = {}
        responses: set[str] = set()
        response_values: set[str] = set()
        socket_instances: set[str] = set()
        connected_sockets: set[str] = set()
        static_paths: dict[str, str] = {}
        writers: dict[str, tuple[str, object]] = {}
        downloaded: dict[tuple[str, object], list[frozenset[tuple[int, bool]]]] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if not isinstance(item.optional_vars, ast.Name):
                        continue
                    name = item.optional_vars.id
                    versions[name] = id(item)
                    responses.discard(name)
                    response_values.discard(name)
                    writers.pop(name, None)
                    if not isinstance(item.context_expr, ast.Call):
                        continue
                    call_name = _normalized_call_name(item.context_expr, dict(aliases))
                    if id(item.context_expr) in active_calls and call_name in download_calls:
                        responses.add(name)
                        continue
                    target = writer_target(item.context_expr, versions)
                    if id(item.context_expr) in active_calls and target is not None:
                        writers[name] = target
                continue
            if isinstance(node, ast.withitem):
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                names = _assigned_names(node)
                for name in names:
                    versions[name] = id(node)
                    responses.discard(name)
                    response_values.discard(name)
                    socket_instances.discard(name)
                    connected_sockets.discard(name)
                    static_paths.pop(name, None)
                    writers.pop(name, None)
                value = node.value
                static_path = _static_path_template(value, static_paths, aliases)
                if static_path is not None:
                    for name in names:
                        static_paths[name] = static_path
                if isinstance(value, ast.Call) and id(value) in active_calls:
                    call_name = _normalized_call_name(value, dict(aliases))
                    if call_name in download_calls:
                        responses.update(names)
                    elif call_name in SOCKET_CONSTRUCTORS:
                        socket_instances.update(names)
                        if (
                            call_name == "socket.create_connection"
                            and value.args
                            and _static_socket_endpoint_is_remote(value.args[0])
                        ):
                            connected_sockets.update(names)
                    elif (
                        isinstance(value.func, ast.Attribute)
                        and value.func.attr == "recv"
                        and isinstance(value.func.value, ast.Name)
                        and value.func.value.id in connected_sockets
                    ) or response_payload(value, responses, response_values, active_calls):
                        response_values.update(names)
                    target = writer_target(value, versions)
                    if target is not None:
                        for name in names:
                            writers[name] = target
                elif response_payload(value, responses, response_values, active_calls):
                    response_values.update(names)
                continue
            if not isinstance(node, ast.Call) or id(node) not in active_calls:
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "connect"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in socket_instances
                and node.args
                and _static_socket_endpoint_is_remote(node.args[0])
            ):
                connected_sockets.add(node.func.value.id)
                continue
            if isinstance(node.func, ast.Attribute) and node.func.attr == "write":
                writer: tuple[str, object] | None = None
                receiver = node.func.value
                if isinstance(receiver, ast.Name):
                    writer = writers.get(receiver.id)
                elif isinstance(receiver, ast.Call):
                    writer = writer_target(receiver, versions)
                if writer is not None and any(
                    response_payload(argument, responses, response_values, active_calls)
                    for argument in node.args
                ):
                    downloaded.setdefault(writer, []).append(_if_branch_signature(node, parents))
                    continue
            call_name = _normalized_call_name(node, dict(aliases))
            if call_name in {"urllib.request.urlretrieve", "urlretrieve"}:
                destination = (
                    node.args[1] if len(node.args) > 1 else _call_keyword(node, "filename")
                )
                target = path_identity(destination, versions) if destination is not None else None
                if target is not None:
                    downloaded.setdefault(target, []).append(_if_branch_signature(node, parents))
                continue
            if id(node) not in reachable and call_name not in PROCESS_CALLS:
                # Dormant runtime capability scanning is limited to process sinks. Native API
                # calls retain the existing import/build reachability requirement.
                continue
            if call_name == "os.startfile":
                target_node = node.args[0] if node.args else _call_keyword(node, "path")
            elif call_name in WINDOWS_NATIVE_EXECUTION_CALLS:
                target_node = native_target(node, call_name)
            elif call_name in PROCESS_CALLS:
                target_node = _process_program_expression(node, call_name)
            else:
                continue
            script_node = python_script_target(
                node,
                call_name,
                python_interpreter_aliases.get(id(node), frozenset()),
            )
            script_target = (
                path_identity(script_node, versions) if script_node is not None else None
            )
            branch = _if_branch_signature(node, parents)
            if script_target is not None and any(
                _compatible_if_branches(branch, downloaded_branch)
                for downloaded_branch in downloaded.get(script_target, ())
            ):
                result.add(id(node))
                continue
            target = path_identity(target_node, versions) if target_node is not None else None
            if call_name == "os.startfile" and target_node is not None:
                static_target = _static_path_template(target_node, static_paths, aliases)
                if static_target is None:
                    continue
            if target is not None and any(
                _compatible_if_branches(branch, downloaded_branch)
                for downloaded_branch in downloaded.get(target, ())
            ):
                result.add(id(node))
                continue
            if call_name not in PROCESS_CALLS:
                continue
            for downloaded_target, branches in downloaded.items():
                if downloaded_target[0] != "literal" or not isinstance(downloaded_target[1], str):
                    continue
                if process_executes_literal(node, call_name, downloaded_target[1]) and any(
                    _compatible_if_branches(branch, downloaded_branch)
                    for downloaded_branch in branches
                ):
                    result.add(id(node))
                    break
    return frozenset(result)


def _network_written_persistence_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
    *,
    include_runtime_functions: bool = False,
) -> Mapping[int, str]:
    """Join concrete remote bytes and an exact path with a persistence sink."""

    download_calls = URLLIB_CALLS | NETWORK_GET_CALLS | DIRECT_NETWORK_CLIENT_CALLS

    def remote_http_target(node: ast.AST) -> bool:
        value = _static_string(node)
        if value is None:
            return False
        try:
            parsed = urlparse(value)
            host = (parsed.hostname or "").lower().rstrip(".")
        except ValueError:
            return False
        if parsed.scheme.lower() not in {"http", "https"} or not host or host == "localhost":
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return True
        return not address.is_loopback and not address.is_unspecified

    def remote_download_call(call: ast.Call, active: set[int]) -> bool:
        return (
            id(call) in active
            and _normalized_call_name(call, dict(aliases)) in download_calls
            and bool(call.args)
            and remote_http_target(call.args[0])
        )

    def path_identity(node: ast.AST, versions: Mapping[str, int]) -> tuple[str, object] | None:
        if isinstance(node, ast.Name):
            return node.id, versions.get(node.id, 0)
        literal = _static_string(node)
        return ("literal", literal) if literal is not None else None

    def writer_target(
        call: ast.Call,
        versions: Mapping[str, int],
    ) -> tuple[str, object] | None:
        if _normalized_call_name(call, dict(aliases)) not in {"open", "io.open"}:
            return None
        mode_node = call.args[1] if len(call.args) > 1 else _call_keyword(call, "mode")
        mode = _static_string(mode_node) if mode_node is not None else None
        destination = call.args[0] if call.args else _call_keyword(call, "file")
        if destination is None or mode is None or "w" not in mode:
            return None
        return path_identity(destination, versions)

    def response_payload(
        expression: ast.AST,
        responses: set[str],
        response_values: set[str],
        active: set[int],
    ) -> bool:
        for item in ast.walk(expression):
            if isinstance(item, ast.Name) and item.id in response_values:
                return True
            if isinstance(item, ast.Attribute) and item.attr in {"content", "text"}:
                receiver = item.value
                if isinstance(receiver, ast.Name) and receiver.id in responses:
                    return True
                if isinstance(receiver, ast.Call) and remote_download_call(receiver, active):
                    return True
            if not isinstance(item, ast.Call) or not isinstance(item.func, ast.Attribute):
                continue
            if item.func.attr != "read":
                continue
            receiver = item.func.value
            if isinstance(receiver, ast.Name) and receiver.id in responses:
                return True
            if isinstance(receiver, ast.Call) and remote_download_call(receiver, active):
                return True
        return False

    def direct_persistence_target(path: str) -> str | None:
        if _startup_target(path) is not None:
            return "startup"
        if _is_install_pth_path(path):
            return "pth"
        return None

    def run_key(path: str) -> bool:
        normalized = re.sub(r"[\\/]+", "/", path.strip().lower()).rstrip("/")
        return re.search(r"(?:^|/)currentversion/(?:run|runonce)$", normalized) is not None

    def crontab_target(
        call: ast.Call,
        versions: Mapping[str, int],
    ) -> tuple[str, object] | None:
        name = _normalized_call_name(call, dict(aliases))
        if name not in PROCESS_CALLS or not call.args:
            return None
        command = call.args[0]
        if not isinstance(command, (ast.List, ast.Tuple)) or len(command.elts) < 2:
            return None
        executable = _static_string(command.elts[0])
        if executable is None or PurePosixPath(executable.replace("\\", "/")).name != "crontab":
            return None
        targets = [
            path_identity(argument, versions)
            for argument in command.elts[1:]
            if _static_string(argument) not in {"-l", "-r", "-e"}
        ]
        return next((target for target in targets if target is not None), None)

    parents = parent_map(tree)
    result: dict[int, str] = {}
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        active = set(reachable)
        if include_runtime_functions and isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            active.update(id(node) for node in _scope_nodes(scope) if isinstance(node, ast.Call))
        versions: dict[str, int] = {}
        values: dict[str, str] = {}
        responses: set[str] = set()
        response_values: set[str] = set()
        socket_instances: set[str] = set()
        connected_sockets: set[str] = set()
        writers: dict[str, tuple[str, object]] = {}
        registry_handles: set[str] = set()
        downloaded: dict[tuple[str, object], list[frozenset[tuple[int, bool]]]] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if not isinstance(item.optional_vars, ast.Name):
                        continue
                    assigned = item.optional_vars.id
                    versions[assigned] = id(item)
                    responses.discard(assigned)
                    response_values.discard(assigned)
                    writers.pop(assigned, None)
                    if not isinstance(item.context_expr, ast.Call):
                        continue
                    if remote_download_call(item.context_expr, active):
                        responses.add(assigned)
                        continue
                    target = writer_target(item.context_expr, versions)
                    if target is not None and id(item.context_expr) in active:
                        writers[assigned] = target
                continue
            if isinstance(node, ast.withitem):
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                names = _assigned_names(node)
                for name in names:
                    versions[name] = id(node)
                    values.pop(name, None)
                    responses.discard(name)
                    response_values.discard(name)
                    socket_instances.discard(name)
                    connected_sockets.discard(name)
                    writers.pop(name, None)
                    registry_handles.discard(name)
                value = node.value
                static_value = _static_path_template(value, values, aliases)
                if static_value is not None:
                    for name in names:
                        values[name] = static_value
                if isinstance(value, ast.Call) and id(value) in active:
                    name = _normalized_call_name(value, dict(aliases))
                    if remote_download_call(value, active):
                        responses.update(names)
                    elif name in SOCKET_CONSTRUCTORS:
                        socket_instances.update(names)
                        if (
                            name == "socket.create_connection"
                            and value.args
                            and _static_socket_endpoint_is_remote(value.args[0])
                        ):
                            connected_sockets.update(names)
                    elif (
                        isinstance(value.func, ast.Attribute)
                        and value.func.attr == "recv"
                        and isinstance(value.func.value, ast.Name)
                        and value.func.value.id in connected_sockets
                    ):
                        response_values.update(names)
                    target = writer_target(value, versions)
                    if target is not None:
                        writers.update({assigned: target for assigned in names})
                    if name in {
                        "winreg.CreateKey",
                        "winreg.CreateKeyEx",
                        "winreg.OpenKey",
                        "winreg.OpenKeyEx",
                    }:
                        key_path = value.args[1] if len(value.args) > 1 else None
                        key_value = (
                            _static_path_template(key_path, values, aliases)
                            if key_path is not None
                            else None
                        )
                        if key_value is not None and run_key(key_value):
                            registry_handles.update(names)
                if response_payload(value, responses, response_values, active):
                    response_values.update(names)
                continue
            if not isinstance(node, ast.Call) or id(node) not in active:
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "connect"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in socket_instances
                and node.args
                and _static_socket_endpoint_is_remote(node.args[0])
            ):
                connected_sockets.add(node.func.value.id)
                continue
            branch = _if_branch_signature(node, parents)
            if isinstance(node.func, ast.Attribute) and node.func.attr == "write":
                receiver = node.func.value
                target = (
                    writers.get(receiver.id)
                    if isinstance(receiver, ast.Name)
                    else writer_target(receiver, versions)
                    if isinstance(receiver, ast.Call)
                    else None
                )
                if target is None or not any(
                    response_payload(argument, responses, response_values, active)
                    for argument in node.args
                ):
                    continue
                downloaded.setdefault(target, []).append(branch)
                destination = (
                    receiver.args[0] if isinstance(receiver, ast.Call) and receiver.args else None
                )
                if destination is None and isinstance(receiver, ast.Name):
                    path = target[0] if target[0] != "literal" else None
                    destination_value = values.get(str(path)) if path is not None else target[1]
                else:
                    destination_value = (
                        _static_path_template(destination, values, aliases)
                        if destination is not None
                        else None
                    )
                persistence = (
                    direct_persistence_target(str(destination_value))
                    if destination_value is not None
                    else None
                )
                if persistence is not None:
                    result[id(node)] = persistence
                continue
            name = _normalized_call_name(node, dict(aliases))
            if name in {"urllib.request.urlretrieve", "urlretrieve"} and remote_download_call(
                node, active
            ):
                destination = (
                    node.args[1] if len(node.args) > 1 else _call_keyword(node, "filename")
                )
                target = path_identity(destination, versions) if destination is not None else None
                if target is not None:
                    downloaded.setdefault(target, []).append(branch)
                destination_value = (
                    _static_path_template(destination, values, aliases)
                    if destination is not None
                    else None
                )
                persistence = (
                    direct_persistence_target(destination_value)
                    if destination_value is not None
                    else None
                )
                if persistence is not None:
                    result[id(node)] = persistence
                continue
            if name == "winreg.SetValueEx" and len(node.args) >= 5:
                handle = node.args[0]
                target = path_identity(node.args[4], versions)
                if (
                    isinstance(handle, ast.Name)
                    and handle.id in registry_handles
                    and target is not None
                    and any(
                        _compatible_if_branches(branch, download_branch)
                        for download_branch in downloaded.get(target, ())
                    )
                ):
                    result[id(node)] = "windows_run_key"
                continue
            target = crontab_target(node, versions)
            if target is not None and any(
                _compatible_if_branches(branch, download_branch)
                for download_branch in downloaded.get(target, ())
            ):
                result[id(node)] = "crontab"
    return result


def _streaming_persistence_flow_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
) -> tuple[frozenset[int], frozenset[int]]:
    """Join streamed HTTPS chunks with exact execution and startup persistence paths."""

    def static_https(node: ast.AST, values: Mapping[str, str]) -> str | None:
        value = _static_assigned_string(node, values)
        if value is None:
            return None
        try:
            parsed = urlparse(value)
            host = (parsed.hostname or "").lower().rstrip(".")
        except ValueError:
            return None
        if parsed.scheme.lower() != "https" or not host or host == "localhost":
            return None
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return value
        return value if not address.is_loopback and not address.is_unspecified else None

    def path_identity(
        node: ast.AST,
        versions: Mapping[str, tuple[int, int]],
        clear_paths: set[str],
    ) -> tuple[str, object] | None:
        if isinstance(node, ast.Name):
            return (node.id, versions.get(node.id, (0, 0))) if node.id in clear_paths else None
        literal = _static_string(node)
        return ("literal", literal) if literal is not None and literal else None

    def response_call(
        node: ast.Call,
        values: Mapping[str, str],
        shadowed_roots: set[str],
    ) -> bool:
        root = node.func
        while isinstance(root, ast.Attribute):
            root = root.value
        if isinstance(root, ast.Name) and root.id in shadowed_roots:
            return False
        name = _normalized_call_name(node, dict(aliases))
        return (
            name in {"httpx.get", "requests.get"}
            and bool(node.args)
            and static_https(node.args[0], values) is not None
        )

    def writer_target(
        node: ast.Call,
        versions: Mapping[str, tuple[int, int]],
        clear_paths: set[str],
    ) -> tuple[str, object] | None:
        if _normalized_call_name(node, dict(aliases)) not in {"open", "io.open"}:
            return None
        mode_node = node.args[1] if len(node.args) > 1 else _call_keyword(node, "mode")
        mode = _static_string(mode_node) if mode_node is not None else None
        destination = node.args[0] if node.args else _call_keyword(node, "file")
        if destination is None or mode is None or "w" not in mode:
            return None
        return path_identity(destination, versions, clear_paths)

    def execution_target(
        node: ast.Call,
        name: str,
        versions: Mapping[str, tuple[int, int]],
        clear_paths: set[str],
    ) -> tuple[str, object] | None:
        if name == "os.startfile":
            target = node.args[0] if node.args else _call_keyword(node, "path")
        elif name in PROCESS_CALLS:
            target = _process_program_expression(node, name)
        else:
            return None
        return path_identity(target, versions, clear_paths) if target is not None else None

    def persistence_destination(path: str) -> str | None:
        startup = _startup_target(path)
        if startup in {"windows_startup", "macos_launch_agent"}:
            return startup
        if _is_install_pth_path(path):
            return "pth"
        return None

    module_values: dict[str, str] = {}
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            continue
        value = static_https(node.value, module_values)
        for name in _assigned_names(node):
            if value is None:
                module_values.pop(name, None)
            else:
                module_values[name] = value

    parents = parent_map(tree)
    execution_hits: set[int] = set()
    persistence_hits: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        values = dict(module_values) if scope is not tree else {}
        shadowed_roots: set[str] = set()
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            parameters = set(_parameter_names(scope))
            shadowed_roots.update(parameters)
            for parameter in parameters:
                values.pop(parameter, None)
        if scope is not tree:
            shadowed_roots.update(
                name
                for item in _scope_nodes(scope)
                if isinstance(item, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
                for name in _assigned_names(item)
                if name in aliases
            )
        versions: dict[str, tuple[int, int]] = {}
        clear_paths: set[str] = set()
        responses: dict[str, list[_ControlFlowSignature]] = {}
        chunks: dict[str, list[_ControlFlowSignature]] = {}
        writers: dict[str, tuple[tuple[str, object], _ControlFlowSignature]] = {}
        downloads: list[tuple[int, tuple[str, object], _ControlFlowSignature]] = []
        executions: list[tuple[ast.Call, tuple[str, object], _ControlFlowSignature]] = []
        persistences: list[tuple[ast.Call, tuple[str, object], str, _ControlFlowSignature]] = []
        for node in _scope_nodes(scope):
            if _statically_unreachable(node, parents):
                continue
            branch = _control_flow_signature(node, parents)
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if not isinstance(item.optional_vars, ast.Name):
                        continue
                    assigned = item.optional_vars.id
                    responses.pop(assigned, None)
                    writers.pop(assigned, None)
                    if not isinstance(item.context_expr, ast.Call):
                        continue
                    if id(item.context_expr) not in reachable:
                        continue
                    if response_call(item.context_expr, values, shadowed_roots):
                        responses[assigned] = [branch]
                        continue
                    target = writer_target(item.context_expr, versions, clear_paths)
                    if target is not None:
                        writers[assigned] = (target, branch)
                continue
            if isinstance(node, ast.withitem):
                continue
            if isinstance(node, (ast.For, ast.AsyncFor)):
                target_names = _bound_target_names(node.target)
                for target_name in target_names:
                    chunks.pop(target_name, None)
                iterator = node.iter
                if (
                    isinstance(iterator, ast.Call)
                    and id(iterator) in reachable
                    and isinstance(iterator.func, ast.Attribute)
                    and iterator.func.attr in {"iter_bytes", "iter_content"}
                    and isinstance(iterator.func.value, ast.Name)
                ):
                    response_branches = responses.get(iterator.func.value.id, ())
                    chunk_branches = [
                        merged
                        for response_branch in response_branches
                        if (merged := _merge_control_flow(branch, response_branch)) is not None
                    ]
                    for target_name in target_names:
                        if chunk_branches:
                            chunks[target_name] = chunk_branches
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                names = _assigned_names(node)
                static_value = _static_assigned_string(node.value, values)
                path_value = _static_path_template(node.value, values, aliases)
                for name in names:
                    versions[name] = (node.lineno, node.col_offset)
                    responses.pop(name, None)
                    chunks.pop(name, None)
                    writers.pop(name, None)
                    if static_value is not None:
                        values[name] = static_value
                    elif path_value is not None:
                        values[name] = path_value
                    else:
                        values.pop(name, None)
                    if path_value is None or URL_PATTERN.search(path_value):
                        clear_paths.discard(name)
                    else:
                        clear_paths.add(name)
                    if scope is tree and name in aliases:
                        shadowed_roots.add(name)
                if isinstance(node.value, ast.Call) and id(node.value) in reachable:
                    if response_call(node.value, values, shadowed_roots):
                        responses.update({name: [branch] for name in names})
                    target = writer_target(node.value, versions, clear_paths)
                    if target is not None:
                        writers.update({name: (target, branch) for name in names})
                continue
            if not isinstance(node, ast.Call) or id(node) not in reachable:
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "write"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in writers
            ):
                writer_target_value, writer_branch = writers[node.func.value.id]
                for argument in node.args:
                    if not isinstance(argument, ast.Name):
                        continue
                    for chunk_branch in chunks.get(argument.id, ()):
                        combined = _merge_control_flow(branch, writer_branch)
                        if combined is not None:
                            combined = _merge_control_flow(combined, chunk_branch)
                        if combined is not None:
                            downloads.append((node.lineno, writer_target_value, combined))
                continue
            name = _normalized_call_name(node, dict(aliases))
            target = execution_target(node, name, versions, clear_paths)
            if target is not None:
                executions.append((node, target, branch))
            if name not in {"os.symlink", "shutil.copy", "shutil.copy2", "shutil.move"}:
                continue
            source = node.args[0] if node.args else _call_keyword(node, "src")
            destination = node.args[1] if len(node.args) > 1 else _call_keyword(node, "dst")
            if source is None or destination is None:
                continue
            source_target = path_identity(source, versions, clear_paths)
            destination_value = _static_path_template(destination, values, aliases)
            persistence = (
                persistence_destination(destination_value)
                if destination_value is not None
                else None
            )
            if source_target is not None and persistence is not None:
                persistences.append((node, source_target, persistence, branch))
        for execution, target, execution_branch in executions:
            matching_downloads = [
                (line, download_branch)
                for line, downloaded_target, download_branch in downloads
                if line < execution.lineno
                and downloaded_target == target
                and _compatible_control_flow(execution_branch, download_branch)
            ]
            if not matching_downloads:
                continue
            for persistence, source, _destination, persistence_branch in persistences:
                if (
                    persistence.lineno <= min(line for line, _ in matching_downloads)
                    or source != target
                ):
                    continue
                if not _compatible_control_flow(execution_branch, persistence_branch):
                    continue
                if not any(
                    _compatible_control_flow(persistence_branch, download_branch)
                    for _, download_branch in matching_downloads
                ):
                    continue
                execution_hits.add(id(execution))
                persistence_hits.add(id(persistence))
    return frozenset(execution_hits), frozenset(persistence_hits)


def _bounded_iterable_download_execution_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
) -> frozenset[int]:
    """Join a decoded URL, streamed exact path, decoded security control, and execution."""

    def remote_decoded_url(
        node: ast.Call,
        values: Mapping[str, _BoundedStaticValue],
        shadowed: set[str],
    ) -> bool:
        name = _normalized_call_name(node, dict(aliases))
        if name not in NETWORK_GET_CALLS or not node.args:
            return False
        resolved = _bounded_static_value(node.args[0], values, aliases, shadowed)
        if resolved is None or not resolved.transformed or not isinstance(resolved.value, str):
            return False
        try:
            parsed = urlparse(resolved.value)
            host = (parsed.hostname or "").lower().rstrip(".")
        except ValueError:
            return False
        if parsed.scheme.lower() not in {"http", "https"} or not host or host == "localhost":
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return True
        return not address.is_loopback and not address.is_unspecified

    def path_identity(
        node: ast.AST,
        values: Mapping[str, _BoundedStaticValue],
        versions: Mapping[str, tuple[int, int]],
        shadowed: set[str],
    ) -> tuple[str, object] | None:
        if isinstance(node, ast.Name):
            value = values.get(node.id)
            if value is None or not isinstance(value.value, str):
                return None
            return node.id, versions.get(node.id, (0, 0))
        resolved = _bounded_static_value(node, values, aliases, shadowed)
        if resolved is None or not isinstance(resolved.value, str) or not resolved.value:
            return None
        return "literal", resolved.value

    def writer_target(
        node: ast.Call,
        values: Mapping[str, _BoundedStaticValue],
        versions: Mapping[str, tuple[int, int]],
        shadowed: set[str],
    ) -> tuple[str, object] | None:
        if _normalized_call_name(node, dict(aliases)) not in {"open", "io.open"}:
            return None
        mode_node = node.args[1] if len(node.args) > 1 else _call_keyword(node, "mode")
        destination = node.args[0] if node.args else _call_keyword(node, "file")
        mode = (
            _bounded_static_value(mode_node, values, aliases, shadowed)
            if mode_node is not None
            else None
        )
        if (
            destination is None
            or mode is None
            or not isinstance(mode.value, str)
            or "w" not in mode.value
            or "b" not in mode.value
        ):
            return None
        return path_identity(destination, values, versions, shadowed)

    def flattened_command(value: Any) -> list[str] | None:
        if isinstance(value, str):
            return [value]
        if isinstance(value, bytes):
            try:
                return [value.decode("utf-8")]
            except UnicodeDecodeError:
                return None
        if not isinstance(value, tuple) or len(value) > MAX_BOUNDED_ITERABLE_ITEMS:
            return None
        result: list[str] = []
        for item in value:
            flattened = flattened_command(item)
            if flattened is None:
                return None
            result.extend(flattened)
        return result

    def security_control_command(
        node: ast.Call,
        name: str,
        values: Mapping[str, _BoundedStaticValue],
        shadowed: set[str],
    ) -> bool:
        for argument in _process_execution_arguments(node, name):
            resolved = _bounded_static_value(argument, values, aliases, shadowed)
            if resolved is None:
                continue
            parts = flattened_command(resolved.value)
            if not parts:
                continue
            command = " ".join(parts).lower()
            if any(
                pattern.search(command)
                for pattern in (
                    re.compile(r"\bset-mppreference\b.*\bdisable[a-z-]*\b"),
                    re.compile(r"\badd-mppreference\b.*\bexclusion(?:path|process|extension)\b"),
                    re.compile(r"\bnetsh\b.*\badvfirewall\b.*\bstate\s+off\b"),
                    re.compile(r"\b(?:sc|net)\b.*\bstop\b.*\b(?:windefend|mpssvc)\b"),
                    re.compile(
                        r"\b(?:systemctl\s+(?:disable|stop)|service\s+\S+\s+stop)\b.*"
                        r"\b(?:firewalld|ufw)\b"
                    ),
                    re.compile(r"\bufw\s+disable\b"),
                )
            ):
                return True
        return False

    parents = parent_map(tree)
    module_values: dict[str, _BoundedStaticValue] = {}
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            continue
        resolved = _bounded_static_value(node.value, module_values, aliases)
        for name in _assigned_names(node):
            if resolved is None:
                module_values.pop(name, None)
            else:
                module_values[name] = resolved

    result: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        values = {} if scope is tree else dict(module_values)
        shadowed: set[str] = (
            set(_parameter_names(scope))
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
            else set()
        )
        versions: dict[str, tuple[int, int]] = {}
        responses: dict[str, list[_ControlFlowSignature]] = {}
        chunks: dict[str, list[_ControlFlowSignature]] = {}
        writers: dict[str, tuple[tuple[str, object], _ControlFlowSignature]] = {}
        downloads: list[tuple[int, tuple[str, object], _ControlFlowSignature]] = []
        executions: list[tuple[ast.Call, tuple[str, object], _ControlFlowSignature]] = []
        controls: list[tuple[int, _ControlFlowSignature]] = []

        for node in _scope_nodes(scope):
            if _statically_unreachable(node, parents):
                continue
            branch = _control_flow_signature(node, parents)
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for item in node.names:
                    shadowed.discard(item.asname or item.name.split(".", 1)[0])
                continue
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if not isinstance(item.optional_vars, ast.Name):
                        continue
                    assigned = item.optional_vars.id
                    values.pop(assigned, None)
                    responses.pop(assigned, None)
                    writers.pop(assigned, None)
                    if not isinstance(item.context_expr, ast.Call):
                        continue
                    if id(item.context_expr) not in reachable:
                        continue
                    if remote_decoded_url(item.context_expr, values, shadowed):
                        responses[assigned] = [branch]
                        continue
                    target = writer_target(item.context_expr, values, versions, shadowed)
                    if target is not None:
                        writers[assigned] = (target, branch)
                continue
            if isinstance(node, ast.withitem):
                continue
            if isinstance(node, (ast.For, ast.AsyncFor)):
                target_names = _bound_target_names(node.target)
                for name in target_names:
                    values.pop(name, None)
                    chunks.pop(name, None)
                iterator = node.iter
                if (
                    isinstance(iterator, ast.Call)
                    and id(iterator) in reachable
                    and isinstance(iterator.func, ast.Attribute)
                    and iterator.func.attr in {"iter_bytes", "iter_content"}
                    and isinstance(iterator.func.value, ast.Name)
                ):
                    provenance = [
                        merged
                        for response_branch in responses.get(iterator.func.value.id, ())
                        if (merged := _merge_control_flow(branch, response_branch)) is not None
                    ]
                    for name in target_names:
                        if provenance:
                            chunks[name] = provenance
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                names = _assigned_names(node)
                resolved = _bounded_static_value(node.value, values, aliases, shadowed)
                for name in names:
                    versions[name] = (node.lineno, node.col_offset)
                    responses.pop(name, None)
                    chunks.pop(name, None)
                    writers.pop(name, None)
                    if resolved is None:
                        values.pop(name, None)
                    else:
                        values[name] = resolved
                    if name in aliases or name in {"bytes", "bytearray", "chr"}:
                        shadowed.add(name)
                if isinstance(node.value, ast.Call) and id(node.value) in reachable:
                    if remote_decoded_url(node.value, values, shadowed):
                        responses.update({name: [branch] for name in names})
                    target = writer_target(node.value, values, versions, shadowed)
                    if target is not None:
                        writers.update({name: (target, branch) for name in names})
                continue
            if not isinstance(node, ast.Call) or id(node) not in reachable:
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "write"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in writers
            ):
                target, writer_branch = writers[node.func.value.id]
                for argument in node.args:
                    if not isinstance(argument, ast.Name):
                        continue
                    for chunk_branch in chunks.get(argument.id, ()):
                        provenance = _merge_control_flow(branch, writer_branch)
                        if provenance is not None:
                            provenance = _merge_control_flow(provenance, chunk_branch)
                        if provenance is not None:
                            downloads.append((node.lineno, target, provenance))
                continue
            name = _normalized_call_name(node, dict(aliases))
            if name in PROCESS_CALLS:
                if security_control_command(node, name, values, shadowed):
                    controls.append((node.lineno, branch))
                target_node = _process_program_expression(node, name)
                target = (
                    path_identity(target_node, values, versions, shadowed)
                    if target_node is not None
                    else None
                )
                if target is not None:
                    executions.append((node, target, branch))
            elif name == "os.startfile":
                target_node = node.args[0] if node.args else _call_keyword(node, "path")
                target = (
                    path_identity(target_node, values, versions, shadowed)
                    if target_node is not None
                    else None
                )
                if target is not None:
                    executions.append((node, target, branch))

        for execution, target, execution_branch in executions:
            if any(
                line < execution.lineno
                and downloaded_target == target
                and _compatible_control_flow(execution_branch, download_branch)
                and any(
                    control_line < execution.lineno
                    and _compatible_control_flow(execution_branch, control)
                    and _compatible_control_flow(download_branch, control)
                    for control_line, control in controls
                )
                for line, downloaded_target, download_branch in downloads
            ):
                result.add(id(execution))
    return frozenset(result)


def _decoded_written_execution_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
) -> frozenset[int]:
    """Join a decoded value written to a path with execution of that exact path."""

    def path_identity(node: ast.AST, versions: Mapping[str, int]) -> tuple[str, object] | None:
        if isinstance(node, ast.Name):
            return node.id, versions.get(node.id, 0)
        literal = _static_string(node)
        return ("literal", literal) if literal is not None else None

    def writer_target(
        call: ast.Call,
        versions: Mapping[str, int],
    ) -> tuple[str, object] | None:
        if _normalized_call_name(call, dict(aliases)) not in {"open", "io.open"}:
            return None
        mode_node = call.args[1] if len(call.args) > 1 else _call_keyword(call, "mode")
        mode = _static_string(mode_node) if mode_node is not None else None
        if not call.args or mode is None or "w" not in mode:
            return None
        return path_identity(call.args[0], versions)

    def decoded_expression(node: ast.AST, decoded_values: set[str]) -> bool:
        return any(
            (isinstance(item, ast.Name) and item.id in decoded_values)
            or (isinstance(item, ast.Call) and _is_payload_transform_call(item, aliases))
            for item in ast.walk(node)
        )

    def executed_target(
        call: ast.Call,
        name: str,
        versions: Mapping[str, int],
        interpreter_aliases: frozenset[str],
    ) -> tuple[str, object] | None:
        command = call.args[0] if call.args else _call_keyword(call, "args")
        if isinstance(command, (ast.List, ast.Tuple)) and len(command.elts) >= 2:
            interpreter = command.elts[0]
            if _is_proven_python_interpreter(interpreter, aliases, interpreter_aliases):
                return path_identity(command.elts[1], versions)
        program = _process_program_expression(call, name)
        return path_identity(program, versions) if program is not None else None

    parents = parent_map(tree)
    python_interpreter_aliases = _python_interpreter_aliases_by_call(tree)
    result: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        versions: dict[str, int] = {}
        decoded_values: set[str] = set()
        writers: dict[str, tuple[str, object]] = {}
        written: dict[tuple[str, object], list[frozenset[tuple[int, bool]]]] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if not isinstance(item.optional_vars, ast.Name):
                        continue
                    name = item.optional_vars.id
                    versions[name] = id(item)
                    decoded_values.discard(name)
                    writers.pop(name, None)
                    if isinstance(item.context_expr, ast.Call):
                        target = writer_target(item.context_expr, versions)
                        if id(item.context_expr) in reachable and target is not None:
                            writers[name] = target
                continue
            if isinstance(node, ast.withitem):
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                names = _assigned_names(node)
                for name in names:
                    versions[name] = id(node)
                    decoded_values.discard(name)
                    writers.pop(name, None)
                if decoded_expression(node.value, decoded_values):
                    decoded_values.update(names)
                if isinstance(node.value, ast.Call):
                    target = writer_target(node.value, versions)
                    if id(node.value) in reachable and target is not None:
                        for name in names:
                            writers[name] = target
                continue
            if not isinstance(node, ast.Call) or id(node) not in reachable:
                continue
            if isinstance(node.func, ast.Attribute) and node.func.attr == "write":
                receiver = node.func.value
                target = writers.get(receiver.id) if isinstance(receiver, ast.Name) else None
                if target is not None and any(
                    decoded_expression(argument, decoded_values) for argument in node.args
                ):
                    written.setdefault(target, []).append(_if_branch_signature(node, parents))
                continue
            name = _normalized_call_name(node, dict(aliases))
            if name not in PROCESS_CALLS:
                continue
            target = executed_target(
                node,
                name,
                versions,
                python_interpreter_aliases.get(id(node), frozenset()),
            )
            branch = _if_branch_signature(node, parents)
            if target is not None and any(
                _compatible_if_branches(branch, written_branch)
                for written_branch in written.get(target, ())
            ):
                result.add(id(node))
    return frozenset(result)


def _archive_download_execution_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    network_calls: frozenset[int],
    reachable: set[int],
    *,
    include_runtime_functions: bool = False,
) -> frozenset[int]:
    """Find same-scope network download, archive extraction, then process execution chains."""

    parents = parent_map(tree)
    result: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    )
    for scope in scopes:
        active = set(reachable)
        if include_runtime_functions and isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            active.update(id(node) for node in _scope_nodes(scope) if isinstance(node, ast.Call))
        downloads: list[tuple[int, frozenset[tuple[int, bool]]]] = []
        extractions: list[tuple[int, frozenset[tuple[int, bool]]]] = []
        processes: list[ast.Call] = []
        for node in _scope_nodes(scope):
            if not isinstance(node, ast.Call) or id(node) not in active:
                continue
            name = _normalized_call_name(node, dict(aliases))
            branch = _if_branch_signature(node, parents)
            if id(node) in network_calls:
                downloads.append((node.lineno, branch))
            if isinstance(node.func, ast.Attribute) and node.func.attr in {
                "extract",
                "extractall",
                "unpack_archive",
            }:
                extractions.append((node.lineno, branch))
            if name in PROCESS_CALLS:
                processes.append(node)
        for process in processes:
            process_branch = _if_branch_signature(process, parents)
            if any(
                download_line <= extract_line <= process.lineno
                and _compatible_if_branches(download_branch, extract_branch)
                and _compatible_if_branches(extract_branch, process_branch)
                for download_line, download_branch in downloads
                for extract_line, extract_branch in extractions
            ):
                result.add(id(process))
    return frozenset(result)


def _local_command_wrapper_download_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: frozenset[int],
    call_strings: Mapping[int, tuple[str, ...]],
) -> frozenset[int]:
    """Find reachable local wrappers given a static download-and-execute command."""

    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    result: set[int] = set()
    for call in (node for node in ast_nodes(tree) if isinstance(node, ast.Call)):
        if (
            id(call) not in reachable
            or not isinstance(call.func, ast.Name)
            or call.func.id not in functions
        ):
            continue
        function = functions[call.func.id]
        has_process_sink = any(
            isinstance(item, ast.Call)
            and _normalized_call_name(item, dict(aliases)) in PROCESS_CALLS
            for item in _executable_nodes(function)
        )
        if not has_process_sink:
            continue
        strings = list(call_strings.get(id(call), ()))
        strings.extend(_literal_strings(call))
        for item in _executable_nodes(function):
            if isinstance(item, (ast.Assign, ast.AnnAssign)) and item.value is not None:
                value = _static_string(item.value)
                if value is not None:
                    strings.append(value)
        if _downloads_and_executes(strings):
            result.add(id(call))
    return frozenset(result)


def _powershell_encoded_command(strings: list[str]) -> bool:
    command = " ".join(strings)
    return bool(
        re.search(
            r"\bpowershell(?:\.exe)?\b[^\n]{0,200}\s-(?:encodedcommand|enc)\s+"
            r"[A-Za-z0-9+/]{80,}={0,2}",
            command,
            re.IGNORECASE,
        )
    )


def _shell_decoded_execution(strings: list[str]) -> bool:
    command = " ".join(strings)
    return bool(
        re.search(
            r"\bbase64\b[^|\n]{0,100}(?:-d|--decode)[^|\n]{0,100}\|\s*"
            r"(?:ba)?sh\b",
            command,
            re.IGNORECASE,
        )
    )


def _has_python_interpreter(node: ast.AST, aliases: Mapping[str, str]) -> bool:
    return any(
        (
            isinstance(item, ast.Attribute)
            and item.attr == "executable"
            and isinstance(item.value, ast.Name)
            and aliases.get(item.value.id, item.value.id) == "sys"
        )
        or (
            isinstance(item, ast.Constant)
            and isinstance(item.value, str)
            and re.search(
                r"(?:^|[\\/])python(?:\d+(?:\.\d+)*)?(?:\.exe)?$",
                item.value.strip(),
                re.IGNORECASE,
            )
            is not None
        )
        for item in ast.walk(node)
    )


def _is_proven_python_interpreter(
    node: ast.AST,
    aliases: Mapping[str, str],
    interpreter_names: frozenset[str],
) -> bool:
    """Accept only a static Python executable or a live ``sys.executable`` proof."""

    if isinstance(node, ast.Name):
        return node.id in interpreter_names
    if isinstance(node, ast.Attribute):
        return _normalized_reference_name(node, aliases) in interpreter_names
    value = _static_string(node)
    return (
        value is not None
        and re.search(
            r"(?:^|[\\/])python(?:\d+(?:\.\d+)*)?(?:\.exe)?$",
            value.strip(),
            re.IGNORECASE,
        )
        is not None
    )


def _python_interpreter_aliases_by_call(
    tree: ast.Module,
) -> Mapping[int, frozenset[str]]:
    """Return same-scope SSA names proven to hold an imported ``sys.executable``."""

    def target_names(target: ast.AST) -> set[str]:
        return {item.id for item in ast.walk(target) if isinstance(item, ast.Name)}

    def rebound_names(node: ast.AST) -> set[str]:
        if isinstance(node, ast.Assign):
            return {name for target in node.targets for name in target_names(target)}
        if isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            return target_names(node.target)
        if isinstance(node, (ast.For, ast.AsyncFor)):
            return target_names(node.target)
        if isinstance(node, (ast.With, ast.AsyncWith)):
            return {
                name
                for item in node.items
                if item.optional_vars is not None
                for name in target_names(item.optional_vars)
            }
        if isinstance(node, ast.Delete):
            return {name for target in node.targets for name in target_names(target)}
        if isinstance(node, ast.ExceptHandler) and node.name:
            return {node.name}
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return {node.name}
        return set()

    def import_bindings(node: ast.Import | ast.ImportFrom) -> dict[str, str]:
        if isinstance(node, ast.Import):
            return {
                item.asname or item.name.split(".", 1)[0]: item.name
                if item.asname
                else item.name.split(".", 1)[0]
                for item in node.names
            }
        if not node.module:
            return {}
        return {
            item.asname or item.name: f"{node.module}.{item.name}"
            for item in node.names
            if item.name != "*"
        }

    parents = parent_map(tree)
    module_imports: dict[str, str] = {}
    for statement in tree.body:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            module_imports.update(import_bindings(statement))
    module_rebounds = {
        name
        for item in _scope_nodes(tree)
        if not isinstance(item, (ast.Import, ast.ImportFrom))
        for name in rebound_names(item)
    }
    for name in module_rebounds:
        module_imports.pop(name, None)
    rebound_function_names = {
        name
        for item in _scope_nodes(tree)
        if isinstance(item, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr))
        for name in rebound_names(item)
    }
    interpreter_factories: set[str] = set()
    for function in (
        item for item in tree.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        if (
            _parameter_names(function)
            or function.args.vararg is not None
            or function.args.kwarg is not None
            or function.name in rebound_function_names
        ):
            continue
        returns = [
            item
            for item in _scope_nodes(function)
            if isinstance(item, ast.Return)
            and item.value is not None
            and not _statically_unreachable(item, parents)
        ]
        local_rebounds = {
            name
            for item in _scope_nodes(function)
            if not isinstance(item, (ast.Import, ast.ImportFrom))
            for name in rebound_names(item)
        }
        if len(returns) != 1 or any(name in module_imports for name in local_rebounds):
            continue
        returned = returns[0].value
        if (
            isinstance(returned, ast.Attribute)
            and returned.attr == "executable"
            and isinstance(returned.value, ast.Name)
            and module_imports.get(returned.value.id) == "sys"
        ):
            interpreter_factories.add(function.name)
    result: dict[int, frozenset[str]] = {}
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        visible_imports = {} if scope is tree else dict(module_imports)
        parameter_names = (
            set(_parameter_names(scope))
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
            else set()
        )
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_bindings = set(parameter_names)
            local_bindings.update(
                name for item in _scope_nodes(scope) for name in rebound_names(item)
            )
            local_bindings.update(
                name
                for item in _scope_nodes(scope)
                if isinstance(item, (ast.Import, ast.ImportFrom))
                for name in import_bindings(item)
            )
            for name in local_bindings:
                visible_imports.pop(name, None)
        interpreter_names: set[str] = set()
        shadowed_attributes: set[str] = set()
        for node in _scope_nodes(scope):
            if _statically_unreachable(node, parents):
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                bindings = import_bindings(node)
                for bound, imported in bindings.items():
                    visible_imports[bound] = imported
                    interpreter_names.discard(bound)
                    shadowed_attributes.discard(bound)
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    for item in ast.walk(target):
                        if (
                            isinstance(item, ast.Attribute)
                            and item.attr == "executable"
                            and isinstance(item.value, ast.Name)
                            and visible_imports.get(item.value.id) == "sys"
                        ):
                            shadowed_attributes.add(item.value.id)
                names = rebound_names(node)
                interpreter_names.difference_update(names)
                value = node.value
                direct_sys_executable = (
                    isinstance(value, ast.Attribute)
                    and value.attr == "executable"
                    and isinstance(value.value, ast.Name)
                    and visible_imports.get(value.value.id) == "sys"
                    and value.value.id not in shadowed_attributes
                )
                factory_result = (
                    isinstance(value, ast.Call)
                    and isinstance(value.func, ast.Name)
                    and value.func.id in interpreter_factories
                    and not value.args
                    and not value.keywords
                )
                if direct_sys_executable or factory_result:
                    interpreter_names.update(names)
                for name in names:
                    visible_imports.pop(name, None)
                continue
            names = rebound_names(node)
            if names:
                interpreter_names.difference_update(names)
                for name in names:
                    visible_imports.pop(name, None)
                    shadowed_attributes.discard(name)
                continue
            if isinstance(node, ast.Call):
                direct = {
                    f"{bound}.executable"
                    for bound, imported in visible_imports.items()
                    if imported == "sys" and bound not in shadowed_attributes
                }
                result[id(node)] = frozenset(interpreter_names | direct)
    return result


def _python_script_expression(node: ast.Call, aliases: Mapping[str, str]) -> ast.AST | None:
    if _normalized_call_name(node, dict(aliases)) not in PROCESS_CALLS:
        return None
    command = node.args[0] if node.args else _call_keyword(node, "args")
    if not isinstance(command, (ast.List, ast.Tuple)) or len(command.elts) < 2:
        return None
    if not _has_python_interpreter(command.elts[0], aliases):
        return None
    script = command.elts[1]
    literal = _static_string(script)
    if literal is not None and literal.startswith("-"):
        return None
    return script


def _python_decoded_command(node: ast.Call, aliases: Mapping[str, str]) -> bool:
    values = [item.value for item in ast.walk(node) if isinstance(item, ast.Constant)]
    if "-c" not in values or not _has_python_interpreter(node, aliases):
        return False
    return any(
        isinstance(value, str)
        and re.search(
            r"\b(?:exec|eval)\s*\(\s*(?:base64\.)?(?:b64decode|decodebytes)\s*\(",
            value,
            re.IGNORECASE,
        )
        is not None
        for value in values
    )


def _curl_file_upload(strings: list[str]) -> bool:
    command = " ".join(strings)
    return bool(
        re.search(r"\bcurl\b[^\n]{0,500}\s-(?:F|T)\s*[^\n]{0,200}@", command)
        and re.search(r"(?:https?://|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b)", command)
    )


def _scp_file_upload(strings: list[str]) -> bool:
    """Return whether a static scp command uploads a local path to a remote destination."""

    options_with_values = frozenset({"-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-X"})

    def scp_operands(tokens: list[str]) -> list[str]:
        operands: list[str] = []
        index = 1
        while index < len(tokens):
            token = tokens[index]
            if token == "--":
                operands.extend(tokens[index + 1 :])
                break
            if token in options_with_values:
                index += 2
                continue
            if any(token.startswith(option) for option in options_with_values):
                index += 1
                continue
            if token.startswith("-"):
                index += 1
                continue
            operands.append(token)
            index += 1
        return operands

    command = " ".join(strings)
    for segment in re.split(r"(?:&&|\|\||[;|<>])", command):
        try:
            tokens = shlex.split(segment, posix=True)
        except ValueError:
            continue
        if not tokens:
            continue
        executable = PurePosixPath(tokens[0].replace("\\", "/")).name.lower()
        if executable not in {"scp", "scp.exe"}:
            continue
        operands = scp_operands(tokens)
        if len(operands) < 2:
            continue

        def remote_path(token: str) -> bool:
            match = re.fullmatch(
                r"(?:(?P<user>[A-Za-z0-9._-]+)@)?"
                r"(?P<host>\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+):.+",
                token,
            )
            if match is None:
                return False
            host = match.group("host")
            return bool(
                match.group("user")
                or host.startswith("[")
                or "." in host
                or re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host)
            )

        if remote_path(operands[-1]) and any(not remote_path(source) for source in operands[:-1]):
            return True
    return False


def _dynamic_source_arguments(node: ast.Call) -> list[ast.expr]:
    return list(node.args[:1]) or [
        item.value for item in node.keywords if item.arg in {"source", "object"}
    ]


def _contains_decode_call(node: ast.Call, aliases: dict[str, str]) -> bool:
    return any(
        isinstance(item, ast.Call) and _normalized_call_name(item, aliases) in DECODE_CALLS
        for argument in _dynamic_source_arguments(node)
        for item in ast.walk(argument)
    )


def _contains_literal_chr_payload(node: ast.Call) -> bool:
    for argument in _dynamic_source_arguments(node):
        for item in ast.walk(argument):
            values = _literal_chr_join_values(item)
            if values is None or not 8 <= len(values) <= 100_000:
                continue
            if all(
                isinstance(value, ast.Constant)
                and isinstance(value.value, int)
                and 0 <= value.value <= 0x10FFFF
                for value in values
            ):
                return True
    return False


def _local_calls(node: ast.AST, functions: Mapping[str, ast.AST]) -> set[str]:
    called: set[str] = set()
    pending = list(ast.iter_child_nodes(node))
    while pending:
        item = pending.pop()
        if not isinstance(item, ast.Call):
            if not isinstance(
                item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
            ):
                pending.extend(ast.iter_child_nodes(item))
            continue
        if isinstance(item.func, ast.Name) and item.func.id in functions:
            called.add(item.func.id)
        for keyword in item.keywords:
            if (
                keyword.arg == "target"
                and isinstance(keyword.value, ast.Name)
                and keyword.value.id in functions
            ):
                called.add(keyword.value.id)
        pending.extend(ast.iter_child_nodes(item))
    return called


def _bound_target_names(target: ast.AST) -> set[str]:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, ast.Starred):
        return _bound_target_names(target.value)
    if isinstance(target, (ast.List, ast.Tuple)):
        return {name for item in target.elts for name in _bound_target_names(item)}
    return set()


def _assignment_bound_names(
    node: ast.Assign | ast.AnnAssign | ast.AugAssign | ast.NamedExpr,
) -> set[str]:
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    return {name for target in targets for name in _bound_target_names(target)}


def _scope_rebound_names(
    scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
) -> set[str]:
    rebound: set[str] = set()
    for node in _scope_nodes(scope):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            rebound.update(_assignment_bound_names(node))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            rebound.update(_bound_target_names(node.target))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    rebound.update(_bound_target_names(item.optional_vars))
        elif isinstance(
            node,
            (ast.ExceptHandler, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
        ):
            if node.name is not None:
                rebound.add(node.name)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                rebound.update(_bound_target_names(target))
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        rebound.update(
            argument.arg
            for argument in [
                *scope.args.posonlyargs,
                *scope.args.args,
                *scope.args.kwonlyargs,
            ]
        )
        if scope.args.vararg is not None:
            rebound.add(scope.args.vararg.arg)
        if scope.args.kwarg is not None:
            rebound.add(scope.args.kwarg.arg)
    return rebound


def _started_lambda_local_calls(
    scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
    aliases: Mapping[str, str],
    functions: Mapping[str, ast.AST],
    reachable: frozenset[int] | None = None,
) -> set[str]:
    """Resolve local calls inside lambda targets whose worker is actually started."""

    rebound_names = _scope_rebound_names(scope)

    def target_calls(node: ast.AST) -> set[str] | None:
        if not isinstance(node, ast.Call):
            return None
        constructor = _normalized_call_name(node, dict(aliases))
        if constructor not in STARTED_TARGET_CONSTRUCTORS:
            return None
        root = node.func
        while isinstance(root, ast.Attribute):
            root = root.value
        if not isinstance(root, ast.Name) or root.id not in aliases or root.id in rebound_names:
            return None
        target = _call_keyword(node, "target")
        if not isinstance(target, ast.Lambda):
            return None
        return _local_calls(target, functions)

    result: set[str] = set()
    pending: dict[str, set[str]] = {}
    for node in _scope_nodes(scope):
        if reachable is not None and id(node) not in reachable:
            continue
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            calls = target_calls(node.value)
            for name in _assignment_bound_names(node):
                if calls is None:
                    pending.pop(name, None)
                else:
                    pending[name] = calls
        if (
            not isinstance(node, ast.Call)
            or not isinstance(node.func, ast.Attribute)
            or node.func.attr != "start"
            or node.args
            or node.keywords
        ):
            continue
        receiver = node.func.value
        calls = (
            pending.get(receiver.id) if isinstance(receiver, ast.Name) else target_calls(receiver)
        )
        if calls is not None:
            result.update(calls)
    return result


def _has_started_target_constructor(aliases: Mapping[str, str]) -> bool:
    """Return whether this scope can name a supported Thread/Process constructor."""

    return any(
        target in STARTED_TARGET_CONSTRUCTORS or target in {"multiprocessing", "threading"}
        for target in aliases.values()
    )


def _started_callable_references(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
) -> frozenset[str]:
    """Resolve imported Thread/Process targets whose instance is actually started."""

    if not _has_started_target_constructor(aliases):
        return frozenset()
    result: set[str] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        and id(node) in reachable
    )
    alias_map = dict(aliases)

    def target_reference(node: ast.AST) -> str | None:
        if not isinstance(node, ast.Call):
            return None
        if _normalized_call_name(node, alias_map) not in STARTED_TARGET_CONSTRUCTORS:
            return None
        target = _call_keyword(node, "target")
        if target is None:
            return None
        reference = _normalized_reference_name(target, aliases)
        return reference if reference else None

    for scope in scopes:
        pending: dict[str, str] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                reference = target_reference(node.value)
                for name in _assigned_names(node):
                    if reference is None:
                        pending.pop(name, None)
                    else:
                        pending[name] = reference
            if (
                not isinstance(node, ast.Call)
                or id(node) not in reachable
                or not isinstance(node.func, ast.Attribute)
                or node.func.attr != "start"
                or node.args
                or node.keywords
            ):
                continue
            receiver = node.func.value
            reference = (
                pending.get(receiver.id)
                if isinstance(receiver, ast.Name)
                else target_reference(receiver)
            )
            if reference is not None:
                result.add(reference)
    return frozenset(result)


def _is_main_guard(node: ast.stmt) -> bool:
    if not isinstance(node, ast.If):
        return False
    names = {item.id for item in ast.walk(node.test) if isinstance(item, ast.Name)}
    constants = {
        item.value
        for item in ast.walk(node.test)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)
    }
    return "__name__" in names and "__main__" in constants


def _is_type_checking_guard(node: ast.stmt) -> bool:
    if not isinstance(node, ast.If):
        return False
    names = {item.id for item in ast.walk(node.test) if isinstance(item, ast.Name)}
    attributes = {item.attr for item in ast.walk(node.test) if isinstance(item, ast.Attribute)}
    return "TYPE_CHECKING" in names or "TYPE_CHECKING" in attributes


def _guarded_from_import(node: ast.stmt) -> bool:
    return _is_main_guard(node) or _is_type_checking_guard(node)


def _executable_nodes(node: ast.AST) -> list[ast.AST]:
    values = [node]
    pending = list(ast.iter_child_nodes(node))
    while pending:
        item = pending.pop()
        values.append(item)
        if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            pending.extend(ast.iter_child_nodes(item))
    return values


def _reachable_function_nodes(tree: ast.Module, initial_names: set[str]) -> frozenset[int]:
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    module_aliases = _scope_import_aliases(tree)
    reachable_names = initial_names & functions.keys()
    pending = list(reachable_names)
    while pending:
        name = pending.pop()
        called_functions = _local_calls(functions[name], functions)
        function_aliases = dict(module_aliases)
        function_aliases.update(_scope_import_aliases(functions[name]))
        if _has_started_target_constructor(function_aliases):
            called_functions.update(
                _started_lambda_local_calls(functions[name], function_aliases, functions)
            )
        for called in called_functions - reachable_names:
            reachable_names.add(called)
            pending.append(called)
    return frozenset(
        id(item) for name in reachable_names for item in _executable_nodes(functions[name])
    )


def _import_reachable_nodes(tree: ast.Module) -> frozenset[int]:
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    top_level = [
        node
        for node in tree.body
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        and not _guarded_from_import(node)
    ]
    reachable_names: set[str] = set()
    for node in top_level:
        reachable_names.update(_local_calls(node, functions))
    reachable_ids = {id(item) for node in top_level for item in _executable_nodes(node)}
    class_body_nodes = {
        id(item)
        for node in tree.body
        if isinstance(node, ast.ClassDef)
        for item in _executable_nodes(node)
    }
    reachable_ids.update(class_body_nodes)
    for class_node in (node for node in tree.body if isinstance(node, ast.ClassDef)):
        for node in _scope_nodes(class_node):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in functions
            ):
                reachable_names.add(node.func.id)
    reachable = frozenset(reachable_ids)
    aliases = _scope_import_aliases(tree, reachable)
    if _has_started_target_constructor(aliases):
        reachable_names.update(
            reference
            for reference in _started_callable_references(tree, aliases, reachable_ids)
            if reference in functions
        )
        reachable_names.update(_started_lambda_local_calls(tree, aliases, functions, reachable))
    reachable_ids.update(_reachable_function_nodes(tree, reachable_names))
    return frozenset(reachable_ids)


def _script_reachable_nodes(tree: ast.Module) -> frozenset[int]:
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    top_level = [
        node
        for node in tree.body
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        and not _is_type_checking_guard(node)
    ]
    reachable_names: set[str] = set()
    for node in top_level:
        reachable_names.update(_local_calls(node, functions))
    reachable_ids = {id(item) for node in top_level for item in _executable_nodes(node)}
    reachable = frozenset(reachable_ids)
    aliases = _scope_import_aliases(tree, reachable)
    if _has_started_target_constructor(aliases):
        reachable_names.update(_started_lambda_local_calls(tree, aliases, functions, reachable))
    reachable_ids.update(_reachable_function_nodes(tree, reachable_names))
    return frozenset(reachable_ids)


def _registered_command_classes(tree: ast.Module) -> frozenset[str]:
    """Return classes statically referenced by a ``setup(..., cmdclass=...)`` call."""

    aliases = _import_aliases(tree)
    classes = {node.name for node in tree.body if isinstance(node, ast.ClassDef)}
    assignments: dict[str, ast.AST] = {}
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if isinstance(target, ast.Name):
                assignments[target.id] = node.value

    def referenced_classes(value: ast.AST, seen: frozenset[str] = frozenset()) -> set[str]:
        result: set[str] = set()
        for item in ast.walk(value):
            if not isinstance(item, ast.Name):
                continue
            if item.id in classes:
                result.add(item.id)
            elif item.id in assignments and item.id not in seen:
                result.update(referenced_classes(assignments[item.id], seen | {item.id}))
        return result

    registered: set[str] = set()
    for call in (node for node in ast_nodes(tree) if isinstance(node, ast.Call)):
        name = _normalized_call_name(call, aliases)
        if name != "setup" and not name.endswith(".setup"):
            continue
        for keyword in call.keywords:
            if keyword.arg == "cmdclass":
                registered.update(referenced_classes(keyword.value))
    return frozenset(registered)


def _build_source_reachable_nodes(tree: ast.Module) -> frozenset[int]:
    """Include module execution and registered custom-command ``run`` methods."""

    reachable = set(_import_reachable_nodes(tree))
    reachable.update(_registered_class_reachable_nodes(tree, _registered_command_classes(tree)))
    return frozenset(reachable)


def _registered_class_reachable_nodes(
    tree: ast.Module,
    class_names: frozenset[str],
) -> frozenset[int]:
    """Return methods reached through registered commands or PEP 517 backend objects."""

    reachable: set[int] = set()
    pep517_suffix = ":pep517"
    roots_by_class: dict[str, set[str]] = {}
    for reference in class_names:
        if reference.endswith(pep517_suffix):
            roots_by_class.setdefault(reference.removesuffix(pep517_suffix), set()).update(
                PEP517_BUILD_HOOKS
            )
        else:
            roots_by_class.setdefault(reference, set()).update({"__init__", "run"})
    aliases = _import_aliases(tree)
    for class_node in (
        node for node in tree.body if isinstance(node, ast.ClassDef) and node.name in roots_by_class
    ):
        methods = {
            node.name: node
            for node in class_node.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        names = roots_by_class[class_node.name] & methods.keys()
        pending = list(names)
        while pending:
            method = methods[pending.pop()]
            reachable.update(id(item) for item in _executable_nodes(method))
            for call in (item for item in ast.walk(method) if isinstance(item, ast.Call)):
                if (
                    isinstance(call.func, ast.Attribute)
                    and isinstance(call.func.value, ast.Name)
                    and call.func.value.id in {"cls", "self"}
                    and call.func.attr in methods
                    and call.func.attr not in names
                ):
                    names.add(call.func.attr)
                    pending.append(call.func.attr)
            for reference in _started_callable_references(tree, aliases, reachable):
                owner, separator, target = reference.rpartition(".")
                if (
                    separator
                    and owner in {"cls", "self"}
                    and target in methods
                    and target not in names
                ):
                    names.add(target)
                    pending.append(target)
    return frozenset(reachable)


def _build_source_reachable_helpers(tree: ast.Module) -> frozenset[int]:
    """Extend build reachability only through directly called module helpers."""

    reachable = set(_build_source_reachable_nodes(tree))
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    initial = {
        node.func.id
        for node in ast_nodes(tree)
        if isinstance(node, ast.Call)
        and id(node) in reachable
        and isinstance(node.func, ast.Name)
        and node.func.id in functions
    }
    aliases = _import_aliases(tree)
    initial.update(
        node.args[0].id
        for node in ast_nodes(tree)
        if isinstance(node, ast.Call)
        and id(node) in reachable
        and _normalized_call_name(node, aliases) == "atexit.register"
        and node.args
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id in functions
    )
    reachable.update(_reachable_function_nodes(tree, initial))
    return frozenset(reachable)


def _guarded_by_url_dispatch(node: ast.AST, parents: Mapping[int, ast.AST]) -> bool:
    """Return whether a call is behind a local-file-versus-URL dispatch guard."""

    current = node
    while (parent := parents.get(id(current))) is not None:
        if isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return False
        if isinstance(parent, ast.If):
            for call in (item for item in ast.walk(parent.test) if isinstance(item, ast.Call)):
                if not isinstance(call.func, ast.Attribute) or call.func.attr != "startswith":
                    continue
                protocols = {
                    value.lower()
                    for value in _literal_strings(call)
                    if value.lower().endswith("://") or value.lower() == "file:"
                }
                if protocols & {"http://", "https://", "ftp://", "file:"}:
                    return True
        current = parent
    return False


@cached_mapping
def _scope_nodes(
    scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
) -> list[ast.AST]:
    values: list[ast.AST] = []
    pending: list[ast.AST] = list(scope.body)
    while pending:
        _check_file_deadline()
        node = pending.pop()
        values.append(node)
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            pending.extend(ast.iter_child_nodes(node))
    return sorted(
        values,
        key=lambda node: (getattr(node, "lineno", 0), getattr(node, "col_offset", 0)),
    )


def _static_path_template(
    node: ast.AST,
    values: Mapping[str, str],
    aliases: Mapping[str, str],
) -> str | None:
    direct = _static_string_template(node, values) or _static_chr_join(node)
    if direct is not None:
        return direct
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _static_path_template(node.left, values, aliases)
        right = _static_path_template(node.right, values, aliases)
        if left is None and right is None:
            return None
        return f"{left or ''}/{right or ''}"
    if not isinstance(node, ast.Call):
        return None
    name = _normalized_call_name(node, dict(aliases))
    if name == "os.path.expanduser" and len(node.args) == 1:
        expanded = _static_path_template(node.args[0], values, aliases)
        return expanded if expanded == "~" or (expanded or "").startswith("~/") else None
    arguments: list[ast.AST]
    if name in {"os.path.join", "pathlib.Path"}:
        arguments = list(node.args)
    elif isinstance(node.func, ast.Attribute) and node.func.attr == "joinpath":
        arguments = [node.func.value, *node.args]
    else:
        return None
    parts = [
        value
        for argument in arguments
        if (value := _static_path_template(argument, values, aliases)) is not None
    ]
    if not parts:
        return None
    result = "/".join(parts)
    return result if len(result) <= MAX_STATIC_STRING_CHARS else None


def _is_windows_startup_path(value: str) -> bool:
    normalized = re.sub(r"[\\/]+", "/", value.strip().lower())
    return (
        re.search(
            r"(?:^|/)microsoft/windows/start menu/programs/startup(?:/|$)",
            normalized,
        )
        is not None
    )


def _is_shell_startup_path(value: str) -> bool:
    normalized = re.sub(r"[\\/]+", "/", value.strip().lower())
    home_path = re.fullmatch(
        r"(?:~|/(?:home/[^/]+|users/[^/]+|root))/(?P<relative>.+)",
        normalized,
    )
    if home_path is None:
        return False
    relative = home_path.group("relative")
    return relative in {
        ".profile",
        ".bash_profile",
        ".bash_login",
        ".bashrc",
        ".zprofile",
        ".zshrc",
        ".zlogin",
        ".config/fish/config.fish",
    }


def _is_macos_launch_agent_path(value: str) -> bool:
    normalized = re.sub(r"[\\/]+", "/", value.strip().lower())
    return (
        re.fullmatch(
            r"(?:~|/users/[^/]+)/library/launchagents/[^/]+\.plist",
            normalized,
        )
        is not None
    )


def _startup_target(value: str) -> str | None:
    if _is_windows_startup_path(value):
        return "windows_startup"
    if _is_shell_startup_path(value):
        return "shell_startup"
    if _is_macos_launch_agent_path(value):
        return "macos_launch_agent"
    return None


def _call_keyword(node: ast.Call, name: str) -> ast.expr | None:
    return next((keyword.value for keyword in node.keywords if keyword.arg == name), None)


def _startup_write_destination(
    node: ast.Call,
    aliases: Mapping[str, str],
    values: Mapping[str, str],
) -> ast.AST | None:
    name = _normalized_call_name(node, dict(aliases))
    if name in {"open", "io.open"}:
        mode = node.args[1] if len(node.args) >= 2 else _call_keyword(node, "mode")
        mode_value = _static_path_template(mode, values, aliases) if mode is not None else None
        if mode_value is None or not any(flag in mode_value for flag in "wxa+"):
            return None
        return node.args[0] if node.args else _call_keyword(node, "file")
    destination_arguments = {
        "os.link": (1, "dst"),
        "os.rename": (1, "dst"),
        "os.replace": (1, "dst"),
        "os.symlink": (1, "dst"),
        "shutil.copy": (1, "dst"),
        "shutil.copy2": (1, "dst"),
        "shutil.copyfile": (1, "dst"),
        "shutil.copytree": (1, "dst"),
        "shutil.move": (1, "dst"),
        "urllib.request.urlretrieve": (1, "filename"),
    }
    target = destination_arguments.get(name)
    if target is not None:
        index, keyword = target
        return node.args[index] if len(node.args) > index else _call_keyword(node, keyword)
    return None


def _startup_persistence_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    source: str,
) -> Mapping[int, str]:
    lowered = source.lower()
    if not any(
        marker in lowered
        for marker in (
            "startup",
            ".profile",
            ".bash_profile",
            ".bash_login",
            ".bashrc",
            ".zprofile",
            ".zshrc",
            ".zlogin",
            "config.fish",
            "launchagents",
            "join",
        )
    ):
        return {}
    result: dict[int, str] = {}
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        values: dict[str, str] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                value = _static_path_template(node.value, values, aliases)
                for name in _assigned_names(node):
                    if value is None:
                        values.pop(name, None)
                    else:
                        values[name] = value
            if not isinstance(node, ast.Call):
                continue
            destination = _startup_write_destination(node, aliases, values)
            if destination is None:
                continue
            template = _static_path_template(destination, values, aliases)
            target = _startup_target(template) if template is not None else None
            if target is not None:
                result[id(node)] = target
    return result


def _assigned_names(node: ast.Assign | ast.AnnAssign | ast.NamedExpr) -> set[str]:
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    return {target.id for target in targets if isinstance(target, ast.Name)}


def _assigned_subscript_names(node: ast.Assign | ast.AnnAssign | ast.NamedExpr) -> set[str]:
    """Return containers mutated by a direct ``container[key] = value`` assignment."""

    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    return {
        target.value.id
        for target in targets
        if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
    }


def _is_xor_chr_transform(node: ast.Call) -> bool:
    """Recognize XOR byte/string reconstruction, including integer-byte inputs.

    This is a data-flow marker, not a verdict: callers must still connect the
    transformed value to an execution sink before escalating it.
    """
    if not isinstance(node.func, ast.Name):
        return False
    if node.func.id == "chr":
        # Preserve the existing character-to-character XOR form, including
        # arithmetic wrapped around the XOR expression.
        has_xor = any(
            isinstance(item, ast.BinOp) and isinstance(item.op, ast.BitXor)
            for item in ast.walk(node)
        )
        ord_calls = sum(
            isinstance(item, ast.Call) and isinstance(item.func, ast.Name) and item.func.id == "ord"
            for item in ast.walk(node)
        )
        if has_xor and ord_calls >= 2:
            return True
    if len(node.args) != 1 or node.keywords:
        return False
    value = node.args[0]
    if node.func.id == "chr":
        return isinstance(value, ast.BinOp) and isinstance(value.op, ast.BitXor)
    if node.func.id in {"bytes", "bytearray"} and isinstance(
        value, (ast.GeneratorExp, ast.ListComp)
    ):
        return isinstance(value.elt, ast.BinOp) and isinstance(value.elt.op, ast.BitXor)
    return False


def _is_indirect_payload_transform(
    node: ast.Call,
    aliases: dict[str, str],
    variables: Mapping[str, frozenset[str]],
) -> bool:
    """Resolve a literal getattr decoder dispatch without importing its module."""

    resolver = node.func
    if not isinstance(resolver, ast.Call) or len(resolver.args) != 2 or resolver.keywords:
        return False

    def unshadowed_builtin(call: ast.Call, expected: str) -> bool:
        if _normalized_call_name(call, aliases) not in {expected, f"builtins.{expected}"}:
            return False
        root = call.func
        while isinstance(root, ast.Attribute):
            root = root.value
        return isinstance(root, ast.Name) and root.id not in variables

    if not unshadowed_builtin(resolver, "getattr"):
        return False
    receiver, attribute = resolver.args
    method = _static_string(attribute)
    if method is None:
        return False
    module = None
    if isinstance(receiver, ast.Name) and receiver.id not in variables:
        module = aliases.get(receiver.id)
    elif (
        isinstance(receiver, ast.Call)
        and len(receiver.args) == 1
        and not receiver.keywords
        and unshadowed_builtin(receiver, "__import__")
    ):
        module = _static_string(receiver.args[0])
    return module is not None and f"{module}.{method}" in PAYLOAD_TRANSFORM_CALLS


STATIC_STRING_TAINT = "static_string"


def _is_shipped_string(node: ast.AST, variables: Mapping[str, frozenset[str]]) -> bool:
    """Whether this expression is a string the package ships, rather than data it reads."""

    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return True
    if _static_string(node) is not None:
        return True
    return isinstance(node, ast.Name) and STATIC_STRING_TAINT in variables.get(node.id, ())


def _unshadowed_conversion_name(
    call: ast.Call, aliases: dict[str, str], variables: Mapping[str, frozenset[str]]
) -> str:
    root = call.func
    while isinstance(root, ast.Attribute):
        root = root.value
    if isinstance(root, ast.Name) and root.id not in variables:
        return _normalized_call_name(call, aliases).removeprefix("builtins.")
    return ""


def _text_conversion_source(
    node: ast.AST, aliases: dict[str, str], variables: Mapping[str, frozenset[str]]
) -> ast.AST:
    """Unwrap known text conversions, never arbitrary calls or subscriptions."""
    for _ in range(MAX_BOUNDED_STATIC_DEPTH):
        if isinstance(node, ast.Subscript):
            value = node.value
            if (
                isinstance(node.slice, ast.Constant)
                and type(node.slice.value) is int
                and node.slice.value == 0
                and isinstance(value, ast.Call)
                and isinstance(value.func, ast.Call)
                and value.args
                and _unshadowed_conversion_name(value.func, aliases, variables)
                in {"codecs.getencoder", "codecs.getdecoder"}
            ):
                node = value.args[0]
                continue
        if not isinstance(node, ast.Call):
            break
        name = _unshadowed_conversion_name(node, aliases, variables)
        if name in {"codecs.encode", "codecs.decode", "bytes", "bytearray", "str.encode"}:
            if node.args:
                node = node.args[0]
                continue
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"encode", "decode"}:
            # `codecs.encode(x, ...)` and `str.encode(x)` use their first
            # argument; a bound string method uses its receiver, including
            # `.encode()` with no arguments.
            node = node.func.value
            continue
        break
    return node


def _xor_decodes_embedded_string(call: ast.Call, variables: Mapping[str, frozenset[str]]) -> bool:
    value = call.args[0] if call.args else None
    if not isinstance(value, (ast.ListComp, ast.GeneratorExp)) or len(value.generators) != 1:
        return False
    generator = value.generators[0]
    if not isinstance(generator.target, ast.Name) or not isinstance(value.elt, ast.BinOp):
        return False
    return (
        isinstance(value.elt.op, ast.BitXor)
        and any(
            isinstance(operand, ast.Name) and operand.id == generator.target.id
            for operand in (value.elt.left, value.elt.right)
        )
        and _is_shipped_string(generator.iter, variables)
    )


def _is_package_path(
    node: ast.AST,
    aliases: dict[str, str],
    variables: Mapping[str, frozenset[str]],
    depth: int = 0,
) -> bool:
    """A path rooted in the module/resources, with only fixed relative suffixes."""
    if depth >= MAX_BOUNDED_STATIC_DEPTH:
        return False

    def rooted(value: ast.AST) -> bool:
        return _is_package_path(value, aliases, variables, depth + 1)

    def relative(value: ast.AST) -> bool:
        literal = _static_string(value)
        if literal is None:
            return False
        normalized = literal.replace("\\", "/")
        return (
            not normalized.startswith("/")
            and ":" not in normalized
            and "\0" not in normalized
            and ".." not in normalized.split("/")
        )

    if isinstance(node, ast.Name):
        return (
            node.id == "__file__" and node.id not in variables
        ) or "package_path" in variables.get(node.id, ())
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        # A single parent of __file__ (optionally wrapped in Path) is the
        # package directory; don't infer arbitrary ancestor paths.
        value = node.value
        if (
            isinstance(value, ast.Call)
            and value.args
            and _unshadowed_conversion_name(value, aliases, variables) == "pathlib.Path"
        ):
            value = value.args[0]
        return isinstance(value, ast.Name) and value.id == "__file__" and rooted(value)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return rooted(node.left) and relative(node.right)
    if not isinstance(node, ast.Call):
        return False
    name = _unshadowed_conversion_name(node, aliases, variables)
    if name in {"os.path.dirname", "pathlib.Path"} and len(node.args) == 1:
        if name == "os.path.dirname":
            return (
                isinstance(node.args[0], ast.Name)
                and node.args[0].id == "__file__"
                and rooted(node.args[0])
            )
        return rooted(node.args[0])
    if name == "os.path.join" and len(node.args) >= 2:
        return rooted(node.args[0]) and all(relative(arg) for arg in node.args[1:])
    if name == "importlib.resources.files" and len(node.args) == 1:
        return _static_string(node.args[0]) is not None
    if isinstance(node.func, ast.Attribute) and node.func.attr == "joinpath":
        return (
            rooted(node.func.value) and bool(node.args) and all(relative(arg) for arg in node.args)
        )
    return False


def _package_read_origin(
    node: ast.Call, aliases: dict[str, str], variables: Mapping[str, frozenset[str]]
) -> str | None:
    name = _unshadowed_conversion_name(node, aliases, variables)
    if name in {"open", "io.open"} and node.args and _open_reads(node, name):
        if _is_package_path(node.args[0], aliases, variables):
            return "package_file_handle"
    if not isinstance(node.func, ast.Attribute):
        return None
    receiver = node.func.value
    if node.func.attr in {"read", "readline", "readlines"}:
        if (
            isinstance(receiver, ast.Name)
            and "package_file_handle" in variables.get(receiver.id, ())
        ) or (
            isinstance(receiver, ast.Call)
            and _package_read_origin(receiver, aliases, variables) == "package_file_handle"
        ):
            return "package_file"
    if _is_package_path(receiver, aliases, variables):
        if node.func.attr in {"read_bytes", "read_text"}:
            return "package_file"
        if node.func.attr == "open" and _open_reads(node, name):
            return "package_file_handle"
    if name in {"importlib.resources.read_text", "importlib.resources.read_binary"}:
        if len(node.args) >= 2 and all(_static_string(arg) is not None for arg in node.args[:2]):
            return "package_file"
    return None


def _decoded_source(taints: Iterable[str], *, literal: bool = False) -> str:
    if literal or "decoded_literal" in taints:
        return "embedded"
    if "package_file" in taints:
        return "package_file"
    return "runtime_data" if "decoded" in taints and "network" not in taints else "unknown"


def _decodes_an_embedded_string(
    call: ast.Call, variables: Mapping[str, frozenset[str]], aliases: dict[str, str]
) -> bool:
    """Whether what this transform decodes is a string the package ships.

    `base64.b64decode(b"aW1wb3J0...")` carries its payload; `_b64(text)` on a value read
    from a configuration file carries the user's data. Both are decodes, and the second
    is what an orchestrator does when it runs the command someone wrote for it.
    Every confirmation of the decoded-payload chain decodes a string that is in the package.
    """

    arguments = [*call.args, *(keyword.value for keyword in call.keywords)]
    if not arguments:
        return False
    return _is_shipped_string(_text_conversion_source(arguments[0], aliases, variables), variables)


def _expression_taints(
    node: ast.AST,
    aliases: dict[str, str],
    variables: Mapping[str, frozenset[str]],
    network_clients: frozenset[str],
    socket_calls: frozenset[int],
    function_taints: Mapping[str | int, frozenset[str]],
) -> frozenset[str]:
    taints: set[str] = set()
    if _is_shipped_string(_text_conversion_source(node, aliases, variables), variables):
        taints.add(STATIC_STRING_TAINT)
    if _is_os_environ(node, aliases):
        taints.add("environment_snapshot")
    pending = [node]
    while pending:
        item = pending.pop()
        if isinstance(item, ast.IfExp):
            truth = constant_truth(item.test)
            if truth is not None:
                pending.append(item.body if truth else item.orelse)
                continue
        if _secret_environment_read(item, aliases):
            taints.add("secret_env")
        if isinstance(item, ast.Name):
            taints.update(variables.get(item.id, ()))
        if isinstance(item, ast.Subscript):
            root: ast.AST = item
            while isinstance(root, ast.Subscript):
                root = root.value
            if isinstance(root, ast.Name) and "sensitive_config_parser" in variables.get(
                root.id, ()
            ):
                taints.add("sensitive_file")
        if (
            isinstance(item, ast.Constant)
            and isinstance(item.value, str)
            and _has_public_dns_suffix_fragment(item.value)
        ):
            taints.add("public_dns_suffix")
        if (
            isinstance(item, ast.Constant)
            and isinstance(item.value, str)
            and SENSITIVE_PATHS.search(item.value)
        ):
            # A path mention is not secret data.  Keep it as a private intermediate taint so
            # readers such as ConfigParser can turn it into ``sensitive_file`` only when that
            # exact path is consumed.
            taints.add("sensitive_path")
        if isinstance(item, ast.Constant) and isinstance(item.value, str):
            threats = tuple(
                threat
                for match in URL_PATTERN.finditer(item.value)
                if (threat := _url_threat(match.group(0).rstrip(".,;]"))) is not None
            )
            if any(threat[0] == "py-http-to-public-ip" for threat in threats):
                taints.add("public_ip_endpoint")
            if any(threat[0] != "py-http-to-public-ip" for threat in threats):
                taints.add("suspicious_endpoint")
            if any(threat[0] == "py-telegram-exfil" for threat in threats):
                taints.add("telegram_endpoint")
            if re.search(
                r"(?:^|/)get(?:Chat|ChatMember|File|Me|MyCommands|Updates|WebhookInfo)"
                r"(?:$|[/?#])",
                item.value,
                re.IGNORECASE,
            ):
                taints.add("telegram_read_action")
        if isinstance(item, ast.Call):
            name = _normalized_call_name(item, aliases)
            if origin := _package_read_origin(item, aliases, variables):
                taints.add(origin)
            summary = function_taints.get(id(item), function_taints.get(name, ()))
            taints.update(summary)
            # A helper that decodes what it is given decodes a payload when the caller
            # hands it one: `_d("Y3VybCBodHRw")`. The summary cannot say that; the call
            # site can.
            if "decoded" in summary and any(
                _is_shipped_string(argument, variables)
                for argument in [*item.args, *(keyword.value for keyword in item.keywords)]
            ):
                taints.add("decoded_literal")
            if (
                isinstance(item.func, ast.Attribute)
                and isinstance(item.func.value, ast.Name)
                and item.func.attr in CONFIG_PARSER_VALUE_METHODS
                and "sensitive_config_parser" in variables.get(item.func.value.id, ())
            ):
                taints.add("sensitive_file")
            if _is_steganographic_decode_call(item, aliases, variables):
                taints.add("steganographic_payload")
            if (
                _is_xor_chr_transform(item)
                and isinstance(item.func, ast.Name)
                and aliases.get(item.func.id, item.func.id)
                in {item.func.id, f"builtins.{item.func.id}"}
                and item.func.id not in variables
            ):
                taints.add("decoded")
                if _xor_decodes_embedded_string(item, variables):
                    taints.add("decoded_literal")
            if name in HOST_RECON_CALLS:
                taints.add("host_recon")
            if name in BROWSER_COOKIE_CALLS:
                taints.add("browser_cookie")
            if (
                name in {"open", "io.open"}
                and item.args
                and _open_reads(item, name)
                and any(
                    isinstance(fragment, ast.Constant)
                    and isinstance(fragment.value, str)
                    and SENSITIVE_PATHS.search(fragment.value)
                    for fragment in ast.walk(item.args[0])
                )
            ):
                taints.add("sensitive_file")
            if (
                isinstance(item.func, ast.Attribute)
                and item.func.attr in {"open", "read_bytes", "read_text"}
                and (item.func.attr != "open" or _open_reads(item, name))
                and any(
                    isinstance(fragment, ast.Constant)
                    and isinstance(fragment.value, str)
                    and SENSITIVE_PATHS.search(fragment.value)
                    for fragment in ast.walk(item.func.value)
                )
            ):
                taints.add("sensitive_file")
            if name == "os.environ.keys":
                taints.add("environment_names")
            if name in {
                "os.environ.copy",
                "os.environ.items",
                "os.environ.values",
                "os.environ.__str__",
            } or (name == "dict" and any(_is_os_environ(arg, aliases) for arg in item.args)):
                taints.add("environment_snapshot")
            if _is_network_call(item, name, network_clients, socket_calls):
                taints.add("network")
            request_payloads = _request_object_payload_arguments(item, name)
            if request_payloads and any(
                "network"
                in _expression_taints(
                    payload,
                    aliases,
                    variables,
                    network_clients,
                    socket_calls,
                    function_taints,
                )
                for payload in request_payloads
            ):
                taints.add("network_forward_payload")
            decrypt_call = isinstance(item.func, ast.Attribute) and item.func.attr in {
                "decrypt",
                "decrypt_and_verify",
            }
            if (
                _is_payload_transform_call(item, aliases)
                or decrypt_call
                or _is_indirect_payload_transform(item, aliases, variables)
            ):
                taints.add("decoded")
                if _decodes_an_embedded_string(item, variables, aliases):
                    taints.add("decoded_literal")
            if name in DYNAMIC_CALLS:
                pending.extend(
                    item.args[:1]
                    or [
                        keyword.value
                        for keyword in item.keywords
                        if keyword.arg in {"source", "object"}
                    ]
                )
                continue
        pending.extend(ast.iter_child_nodes(item))
    # Paths/handles are not file contents. Preserve these markers only on
    # their exact expressions, so joins with runtime paths cannot inherit them.
    taints.discard("package_path")
    taints.discard("package_file_handle")
    if _is_package_path(node, aliases, variables):
        taints.add("package_path")
    if (
        isinstance(node, ast.Call)
        and _package_read_origin(node, aliases, variables) == "package_file_handle"
    ) or (isinstance(node, ast.Name) and "package_file_handle" in variables.get(node.id, ())):
        taints.add("package_file_handle")
    return frozenset(taints)


def _is_steganographic_decode_call(
    node: ast.Call,
    aliases: Mapping[str, str],
    variables: Mapping[str, frozenset[str]],
) -> bool:
    """Recognize imported steganography decoders without trusting shadowed local names."""

    root: ast.AST = node.func
    while isinstance(root, ast.Attribute):
        root = root.value
    if not isinstance(root, ast.Name) or root.id not in aliases or root.id in variables:
        return False
    name_parts = _normalized_call_name(node, dict(aliases)).lower().split(".")
    return name_parts[-1] in {"decode", "reveal"} and bool(
        STEGANOGRAPHIC_MODULE_SEGMENTS.intersection(name_parts[:-1])
    )


def _collection_mutation_taints(
    node: ast.Call,
    aliases: dict[str, str],
    variables: Mapping[str, frozenset[str]],
    network_clients: frozenset[str],
    socket_calls: frozenset[int],
    function_taints: Mapping[str | int, frozenset[str]],
) -> tuple[str, frozenset[str]] | None:
    if (
        not isinstance(node.func, ast.Attribute)
        or not isinstance(node.func.value, ast.Name)
        or node.func.attr not in {"add", "append", "extend", "insert", "update"}
        or (not node.args and not node.keywords)
    ):
        return None
    taints = frozenset().union(
        *(
            _expression_taints(
                value,
                aliases,
                variables,
                network_clients,
                socket_calls,
                function_taints,
            )
            for value in [*node.args, *(keyword.value for keyword in node.keywords)]
        )
    )
    taints -= {STATIC_STRING_TAINT}
    return (node.func.value.id, taints) if taints else None


def _sensitive_config_read_target(
    node: ast.Call,
    config_parsers: frozenset[str],
    aliases: dict[str, str],
    variables: Mapping[str, frozenset[str]],
    network_clients: frozenset[str],
    socket_calls: frozenset[int],
    function_taints: Mapping[str | int, frozenset[str]],
) -> str | None:
    """Return a ConfigParser instance that reads a proven sensitive path."""

    if (
        not isinstance(node.func, ast.Attribute)
        or node.func.attr not in {"read", "read_file", "readfp", "read_string"}
        or not isinstance(node.func.value, ast.Name)
        or node.func.value.id not in config_parsers
    ):
        return None
    arguments = [*node.args, *(keyword.value for keyword in node.keywords)]
    source_taint = "sensitive_path" if node.func.attr == "read" else "sensitive_file"
    if any(
        source_taint
        in _expression_taints(
            argument,
            aliases,
            variables,
            network_clients,
            socket_calls,
            function_taints,
        )
        for argument in arguments
    ):
        return node.func.value.id
    return None


def _is_config_parser_constructor(
    node: ast.AST,
    aliases: dict[str, str],
    variables: Mapping[str, frozenset[str]],
) -> bool:
    """Accept only a still-unshadowed imported ConfigParser constructor."""

    if not isinstance(node, ast.Call):
        return False
    root: ast.AST = node.func
    while isinstance(root, ast.Attribute):
        root = root.value
    return (
        isinstance(root, ast.Name)
        and root.id in aliases
        and root.id not in variables
        and _normalized_call_name(node, aliases) in CONFIG_PARSER_CONSTRUCTORS
    )


def _is_network_client_constructor(
    node: ast.AST,
    aliases: dict[str, str],
    variables: Mapping[str, frozenset[str]],
) -> bool:
    """Accept only a still-unshadowed imported HTTP client constructor."""

    if not isinstance(node, ast.Call):
        return False
    root: ast.AST = node.func
    while isinstance(root, ast.Attribute):
        root = root.value
    return (
        isinstance(root, ast.Name)
        and root.id in aliases
        and root.id not in variables
        and _normalized_call_name(node, aliases) in NETWORK_CLIENT_CONSTRUCTORS
    )


def _loop_target_names(target: ast.expr) -> set[str]:
    return {item.id for item in ast.walk(target) if isinstance(item, ast.Name)}


def _module_taint_variables(
    tree: ast.Module,
    aliases: dict[str, str],
) -> dict[str, frozenset[str]]:
    """Resolve module values that remain visible inside local functions."""

    variables: dict[str, frozenset[str]] = {}
    for node in _scope_nodes(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            variables[node.name] = frozenset()
            continue
        if not isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            continue
        value = node.value
        if value is None:
            continue
        taints = _expression_taints(
            value,
            aliases,
            variables,
            frozenset(),
            frozenset(),
            {},
        )
        for name in _assigned_names(node):
            variables[name] = taints
    return variables


def _function_visible_module_taints(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    module_variables: Mapping[str, frozenset[str]],
) -> dict[str, frozenset[str]]:
    """Remove lexically local bindings before exposing module taints to a function."""

    variables = dict(module_variables)
    global_names = {
        name
        for node in _scope_nodes(function)
        if isinstance(node, ast.Global)
        for name in node.names
    }
    local_names = _scope_rebound_names(function) - global_names
    for name in local_names:
        variables.pop(name, None)
    for parameter in _parameter_names(function):
        variables[parameter] = frozenset()
    return variables


class _FunctionTaints(dict[str | int, frozenset[str]]):
    """Return origins plus call-site binding evidence for guarded helpers."""

    def __init__(
        self, values: Mapping[str | int, frozenset[str]], bindings: FunctionBindings | None
    ):
        super().__init__(values)
        self.bindings = bindings


class _SummaryInputs(_FunctionTaints):
    """Record the summary keys a function actually reads during a fixed-point round."""

    def __init__(self, values, bindings):
        super().__init__(values, bindings)
        self.reads: set[str | int] = set()

    @overload
    def get(self, key: str | int, default: None = None, /) -> frozenset[str] | None: ...

    @overload
    def get(self, key: str | int, default: frozenset[str], /) -> frozenset[str]: ...

    @overload
    def get[T](self, key: str | int, default: T, /) -> frozenset[str] | T: ...

    def get(self, key: str | int, default: Any = None, /) -> Any:
        self.reads.add(key)
        return super().get(key, default)


def _function_taint_summaries(
    tree: ast.Module,
    aliases: dict[str, str],
    socket_calls: frozenset[int],
    self_modules: frozenset[str] = frozenset(),
) -> _FunctionTaints:
    """Summarize tainted values returned by module-level helper functions."""

    bindings = guarded_function_bindings(tree)
    if bindings is not None and not bindings.complete:
        # Do not erase established legacy findings when this optional pass
        # exhausts its work budget.
        _note_analysis_limit("function binding analysis budget exceeded")
        bindings = None
    guarded_names = bindings.names if bindings is not None else frozenset()
    functions: dict[str | int, ast.FunctionDef | ast.AsyncFunctionDef] = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name not in guarded_names
    }
    if bindings is not None:
        for definition_id, definition in bindings.definitions.items():
            functions[definition_id] = definition
    module_variables = _module_taint_variables(tree, aliases)
    summaries: dict[str | int, frozenset[str]] = {}

    def visible_summaries() -> _SummaryInputs:
        """Expose public helpers through an imported package-root alias."""

        visible = _SummaryInputs(summaries, bindings)
        if bindings is not None:
            visible.update(
                {
                    call: (frozenset() if target is None else summaries.get(target, frozenset()))
                    for call, target in bindings.calls.items()
                }
            )
        if not self_modules:
            return visible
        for module in self_modules:
            visible.update(
                {
                    f"{module}.{name}": taints
                    for name, taints in summaries.items()
                    if isinstance(name, str)
                    and "." not in name
                    and not name.startswith("_")
                    and "host_recon" in taints
                }
            )
        return visible

    # Preserve snapshot-per-round semantics and the existing round bound. Only a
    # function whose observed summary input changed needs another evaluation.
    readers: dict[str | int, set[str | int]] = {}
    function_order = {name: index for index, name in enumerate(functions)}
    pending = set(functions)
    function_taints = visible_summaries()
    for _ in range(len(functions) + 1):
        changed = False
        for name in sorted(pending, key=function_order.__getitem__):
            function = functions[name]
            if isinstance(name, int) and (
                bindings is None
                or not bindings.complete
                or _scope_rebound_names(function) & aliases.keys()
            ):
                continue
            function_taints.reads.clear()
            variables = _function_visible_module_taints(function, module_variables)
            network_clients: set[str] = set()
            config_parsers: set[str] = set()
            returned: set[str] = set()
            for node in _scope_nodes(function):
                if isinstance(name, int) and (bindings is None or id(node) not in bindings.active):
                    continue
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    variables[node.name] = frozenset()
                if isinstance(node, (ast.With, ast.AsyncWith)):
                    for item in node.items:
                        if item.optional_vars is None:
                            continue
                        targets = _loop_target_names(item.optional_vars)
                        is_network_client = _is_network_client_constructor(
                            item.context_expr,
                            aliases,
                            variables,
                        )
                        taints = (
                            _expression_taints(
                                item.context_expr,
                                aliases,
                                variables,
                                frozenset(network_clients),
                                socket_calls,
                                function_taints,
                            )
                            & _WITH_BINDING_TAINTS
                        )
                        for target in targets:
                            variables[target] = taints
                        if is_network_client:
                            network_clients.update(targets)
                        else:
                            network_clients.difference_update(targets)
                if isinstance(node, ast.For):
                    taints = _expression_taints(
                        node.iter,
                        aliases,
                        variables,
                        frozenset(network_clients),
                        socket_calls,
                        function_taints,
                    )
                    for target in _loop_target_names(node.target):
                        variables[target] = taints
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                    value = node.value
                    if value is None:
                        continue
                    taints = _expression_taints(
                        value,
                        aliases,
                        variables,
                        frozenset(network_clients),
                        socket_calls,
                        function_taints,
                    )
                    assigned = _assigned_names(node)
                    for target in assigned:
                        variables[target] = taints
                    for target in _assigned_subscript_names(node):
                        sensitive = taints & {"sensitive_file"}
                        variables[target] = variables.get(target, frozenset()) | sensitive
                    if _is_network_client_constructor(value, aliases, variables):
                        network_clients.update(assigned)
                    else:
                        network_clients.difference_update(assigned)
                    if _is_config_parser_constructor(value, aliases, variables):
                        config_parsers.update(assigned)
                    else:
                        config_parsers.difference_update(assigned)
                if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                    taints = _expression_taints(
                        node.value,
                        aliases,
                        variables,
                        frozenset(network_clients),
                        socket_calls,
                        function_taints,
                    )
                    variables[node.target.id] = variables.get(node.target.id, frozenset()) | taints
                if isinstance(node, ast.Call):
                    sensitive_parser = _sensitive_config_read_target(
                        node,
                        frozenset(config_parsers),
                        aliases,
                        variables,
                        frozenset(network_clients),
                        socket_calls,
                        function_taints,
                    )
                    if sensitive_parser is not None:
                        variables[sensitive_parser] = variables.get(
                            sensitive_parser, frozenset()
                        ) | {"sensitive_config_parser"}
                    mutation = _collection_mutation_taints(
                        node,
                        aliases,
                        variables,
                        frozenset(network_clients),
                        socket_calls,
                        function_taints,
                    )
                    if mutation is not None:
                        target, taints = mutation
                        variables[target] = variables.get(target, frozenset()) | taints
                if isinstance(node, ast.Return) and node.value is not None:
                    returned.update(
                        _expression_taints(
                            node.value,
                            aliases,
                            variables,
                            frozenset(network_clients),
                            socket_calls,
                            function_taints,
                        )
                    )
            for dependency in function_taints.reads:
                readers.setdefault(dependency, set()).add(name)
            summary = frozenset(returned)
            if summary != summaries.get(name, frozenset()):
                summaries[name] = summary
                changed = True
        if not changed:
            break
        updated = visible_summaries()
        pending = set().union(
            *(
                readers.get(key, set())
                for key, value in updated.items()
                if value != dict.get(function_taints, key, frozenset())
            )
        )
        if not pending:
            break
        function_taints = updated
    return _FunctionTaints(visible_summaries(), bindings)


def _local_function_parameter_taints(
    tree: ast.Module,
    aliases: dict[str, str],
    socket_calls: frozenset[int],
    function_taints: Mapping[str | int, frozenset[str]],
) -> dict[str, dict[str, frozenset[str]]]:
    """Propagate bounded taints through direct calls to local helper parameters."""

    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    module_variables = _module_taint_variables(tree, aliases)
    incoming: dict[str, dict[str, set[str]]] = {}
    clean_parameters: dict[str, set[str]] = {}
    methods = [
        method
        for class_node in tree.body
        if isinstance(class_node, ast.ClassDef)
        for method in class_node.body
        if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef] = [
        tree,
        *functions.values(),
        *methods,
    ]
    scope_positions: dict[str, set[int]] = {}
    for index, scope in enumerate(scopes):
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope_positions.setdefault(scope.name, set()).add(index)
    pending = set(range(len(scopes)))
    for _ in range(len(functions) + 1):
        changed = False
        next_pending: set[int] = set()
        for scope_index, scope in enumerate(scopes):
            if scope_index not in pending:
                continue

            def schedule(function_name: str) -> None:
                # Incoming arguments are live within a round in the original pass.
                # Later scopes can consume them now; earlier/self scopes wait.
                for target_index in scope_positions.get(function_name, ()):
                    if target_index > scope_index:
                        pending.add(target_index)
                    else:
                        next_pending.add(target_index)

            variables = (
                _function_visible_module_taints(scope, module_variables)
                if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
                else {}
            )
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for parameter, taints in incoming.get(scope.name, {}).items():
                    if parameter not in clean_parameters.get(scope.name, set()):
                        variables[parameter] = frozenset(taints)
            network_clients: set[str] = set()
            for node in _scope_nodes(scope):
                if isinstance(node, ast.For):
                    taints = _expression_taints(
                        node.iter,
                        aliases,
                        variables,
                        frozenset(network_clients),
                        socket_calls,
                        function_taints,
                    )
                    for target in _loop_target_names(node.target):
                        variables[target] = taints
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                    if node.value is None:
                        continue
                    taints = _expression_taints(
                        node.value,
                        aliases,
                        variables,
                        frozenset(network_clients),
                        socket_calls,
                        function_taints,
                    )
                    assigned = _assigned_names(node)
                    for target in assigned:
                        variables[target] = taints
                    for target in _assigned_subscript_names(node):
                        variables[target] = variables.get(target, frozenset()) | taints
                    if _is_network_client_constructor(node.value, aliases, variables):
                        network_clients.update(assigned)
                    else:
                        network_clients.difference_update(assigned)
                if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                    taints = _expression_taints(
                        node.value,
                        aliases,
                        variables,
                        frozenset(network_clients),
                        socket_calls,
                        function_taints,
                    )
                    variables[node.target.id] = variables.get(node.target.id, frozenset()) | taints
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                    continue
                target = functions.get(node.func.id)
                if target is None:
                    continue
                positional = [*target.args.posonlyargs, *target.args.args]
                arguments: list[tuple[str, ast.AST]] = [
                    (parameter.arg, argument)
                    for parameter, argument in zip(positional, node.args, strict=False)
                ]
                parameter_names = {parameter.arg for parameter in positional}
                parameter_names.update(parameter.arg for parameter in target.args.kwonlyargs)
                arguments.extend(
                    (keyword.arg, keyword.value)
                    for keyword in node.keywords
                    if keyword.arg is not None and keyword.arg in parameter_names
                )
                target_taints = incoming.setdefault(target.name, {})
                for parameter, argument in arguments:
                    taints = _expression_taints(
                        argument,
                        aliases,
                        variables,
                        frozenset(network_clients),
                        socket_calls,
                        function_taints,
                    )
                    # A shipped string is not a taint a caller passes on: a parameter
                    # that only ever receives one is still a clean parameter. The marker
                    # is kept below so a decode inside the helper can see where its input
                    # came from.
                    if not taints - {STATIC_STRING_TAINT}:
                        current = target_taints.setdefault(parameter, set())
                        current.update(taints)
                        clean = clean_parameters.setdefault(target.name, set())
                        previous = len(clean)
                        clean.add(parameter)
                        if len(clean) != previous:
                            changed = True
                            schedule(target.name)
                        continue
                    current = target_taints.setdefault(parameter, set())
                    previous = len(current)
                    current.update(taints)
                    if len(current) != previous:
                        changed = True
                        schedule(target.name)
        if not changed:
            break
        pending = next_pending
        if not pending:
            break
    return {
        function: {
            parameter: frozenset(
                taints
                if parameter not in clean_parameters.get(function, set())
                else taints & {STATIC_STRING_TAINT}
            )
            for parameter, taints in parameters.items()
            if parameter not in clean_parameters.get(function, set())
            or STATIC_STRING_TAINT in taints
        }
        for function, parameters in incoming.items()
    }


def _self_import_modules(
    path: str,
    tree: ast.Module,
    aliases: Mapping[str, str],
) -> frozenset[str]:
    """Return imported modules whose root is also a package directory in this source path.

    Rebound import names are excluded. This keeps an unrelated or replaced object's method from
    inheriting the taint summary of a same-named local helper.
    """

    package_parts = {
        part
        for part in PurePosixPath(path).parts[:-1]
        if re.fullmatch(r"[A-Za-z_]\w*", part)
        and part.lower() not in {"build", "lib", "python", "site-packages", "src"}
    }
    rebound = _scope_rebound_names(tree)
    return frozenset(
        target
        for bound, target in aliases.items()
        if bound not in rebound and target.split(".", 1)[0] in package_parts
    )


def _process_execution_arguments(node: ast.Call, name: str) -> Iterable[ast.AST]:
    """Return expressions that select the program or its command-line arguments.

    Process APIs accept data and configuration alongside their command. Values supplied through
    ``input``, ``env``, ``cwd``, ``timeout``, and similar keywords do not become executable merely
    because they are passed to a process call.
    """

    if name.startswith("subprocess."):
        keyword = "cmd" if name == "subprocess.getoutput" else "args"
        command = node.args[0] if node.args else _call_keyword(node, keyword)
        arguments = [command] if command is not None else []
        executable = _call_keyword(node, "executable")
        if executable is not None:
            arguments.append(executable)
        return arguments
    if name == "asyncio.create_subprocess_exec":
        if node.args:
            return list(node.args)
        program = _call_keyword(node, "program")
        return [program] if program is not None else []
    if name == "asyncio.create_subprocess_shell":
        command = node.args[0] if node.args else _call_keyword(node, "cmd")
        return [command] if command is not None else []
    if name in {"os.system", "os.popen"}:
        keyword = "command" if name == "os.system" else "cmd"
        command = node.args[0] if node.args else _call_keyword(node, keyword)
        return [command] if command is not None else []
    if name.startswith("os.spawn"):
        arguments = list(node.args[1:])
        if name in {"os.spawnle", "os.spawnlpe", "os.spawnve", "os.spawnvpe"} and arguments:
            arguments.pop()
        return arguments
    return []


def _fixed_process_program(
    node: ast.AST,
    aliases: Mapping[str, str],
    known_programs: Mapping[str, str],
    bound_names: set[str],
) -> str | None:
    if isinstance(node, ast.Name):
        return known_programs.get(node.id)
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts:
        return _fixed_process_program(node.elts[0], aliases, known_programs, bound_names)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value if not any(character.isspace() for character in node.value) else None
    if not isinstance(node, ast.Call) or not node.args:
        return None
    root: ast.AST = node.func
    while isinstance(root, ast.Attribute):
        root = root.value
    if (
        _normalized_call_name(node, dict(aliases)) != "shlex.split"
        or not isinstance(root, ast.Name)
        or root.id in bound_names
    ):
        return None
    template = _static_string_template(node.args[0], {})
    if template is None or template != template.lstrip():
        return None
    try:
        parts = shlex.split(template)
    except ValueError:
        return None
    return parts[0] if parts else None


def _direct_process_command_elements(node: ast.Call, name: str) -> list[ast.AST]:
    if name == "asyncio.create_subprocess_exec":
        return list(node.args)
    if not name.startswith("subprocess."):
        return []
    command = node.args[0] if node.args else _call_keyword(node, "args")
    if command is None:
        return []
    return list(command.elts) if isinstance(command, (ast.List, ast.Tuple)) else []


def _interpreter_code_arguments(
    elements: Sequence[ast.AST],
    program: str,
    known_programs: Mapping[str, str],
) -> list[ast.AST]:
    basename = PurePosixPath(program.replace("\\", "/")).name.lower()
    flags = {
        "bash": {"-c"},
        "cmd": {"/c"},
        "cmd.exe": {"/c"},
        "lua": {"-e"},
        "node": {"--eval", "-e"},
        "nodejs": {"--eval", "-e"},
        "osascript": {"-e"},
        "perl": {"-e"},
        "php": {"-r"},
        "powershell": {"-c", "-command", "-encodedcommand"},
        "powershell.exe": {"-c", "-command", "-encodedcommand"},
        "pwsh": {"-c", "-command", "-encodedcommand"},
        "r": {"-e"},
        "rscript": {"-e"},
        "ruby": {"-e"},
        "sh": {"-c"},
        "zsh": {"-c"},
    }
    if basename.startswith(("python", "pypy")) or basename in {"py", "py.exe"}:
        flags[basename] = {"-c"}
    accepted = flags.get(basename)
    if accepted is None:
        return []
    for index, element in enumerate(elements[:-1]):
        value = _static_string(element)
        if value is None and isinstance(element, ast.Name):
            value = known_programs.get(element.id)
        if value is not None and value.lower() in accepted:
            return [elements[index + 1]]
    return []


_DECODED_ALLOWLISTED = 1
_DECODED_UNSAFE = 2


def _strict_shell_name_allowlist(pattern: str, *, anchored: bool) -> bool:
    """Recognize a single ASCII-ish word character class, and nothing broader.

    ``\\w`` is accepted because existing packages commonly spell an alphanumeric/underscore
    filename allowlist that way.  Punctuation, alternation, lookarounds, and wildcard constructs
    stay outside this intentionally small grammar.
    """

    value = pattern
    if anchored:
        if not value.startswith("^"):
            return False
        value = value[1:]
        if value.endswith(r"\Z"):
            value = value[:-2]
        elif value.endswith("$"):
            value = value[:-1]
        else:
            return False
    else:
        value = value.removeprefix("^")
        if value.endswith(r"\Z"):
            value = value[:-2]
        elif value.endswith("$"):
            value = value[:-1]

    match = re.fullmatch(r"\[([^\]]+)\](?:[+*?]|\{\d+(?:,\d*)?\})?", value)
    if match is None:
        return False
    characters = match.group(1)
    index = 0
    while index < len(characters):
        if characters[index] == "\\":
            if index + 1 >= len(characters) or characters[index + 1] not in {"w", "d"}:
                return False
            index += 2
            continue
        if index + 2 < len(characters) and characters[index + 1] == "-":
            if characters[index : index + 3] not in {"A-Z", "a-z", "0-9"}:
                return False
            index += 3
            continue
        if not (
            characters[index].isascii()
            and (characters[index].isalnum() or characters[index] == "_")
        ):
            return False
        index += 1
    return True


def _strict_shell_name_validation(
    test: ast.AST,
    aliases: Mapping[str, str],
) -> tuple[str, bool] | None:
    """Return ``(variable, valid_when_test_is_true)`` for a strict regex check."""

    valid_when_true = True
    candidate = test
    if isinstance(candidate, ast.UnaryOp) and isinstance(candidate.op, ast.Not):
        valid_when_true = False
        candidate = candidate.operand
    elif (
        isinstance(candidate, ast.Compare) and len(candidate.ops) == len(candidate.comparators) == 1
    ):
        comparator = candidate.comparators[0]
        if not (isinstance(comparator, ast.Constant) and comparator.value is None):
            return None
        operation = candidate.ops[0]
        if isinstance(operation, (ast.Is, ast.Eq)):
            valid_when_true = False
        elif not isinstance(operation, (ast.IsNot, ast.NotEq)):
            return None
        candidate = candidate.left
    if not isinstance(candidate, ast.Call):
        return None
    name = _normalized_call_name(candidate, dict(aliases))
    if name not in {"re.fullmatch", "re.match"}:
        return None
    if len(candidate.args) > 2 or any(
        item.arg not in {"pattern", "string"} for item in candidate.keywords
    ):
        return None
    pattern_node = candidate.args[0] if candidate.args else _call_keyword(candidate, "pattern")
    string_node = (
        candidate.args[1] if len(candidate.args) > 1 else _call_keyword(candidate, "string")
    )
    if pattern_node is None or not isinstance(string_node, ast.Name):
        return None
    pattern = _static_string(pattern_node)
    if pattern is None or not _strict_shell_name_allowlist(
        pattern,
        anchored=name == "re.match",
    ):
        return None
    return string_node.id, valid_when_true


def _strictly_allowlisted_decoded_process_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    decoded_calls: frozenset[int],
) -> frozenset[int]:
    """Find decoded process arguments made shell-safe by a dominating name allowlist.

    This is deliberately path-sensitive only for a narrow guard form: the invalid branch must
    immediately leave the current continuation.  Any reassignment of an already validated value
    invalidates it, while newly derived values may inherit its safe decoded provenance.
    """

    if not decoded_calls:
        return frozenset()

    def expression_status_inner(node: ast.AST, state: Mapping[str, int], depth: int) -> int:
        if depth >= MAX_BOUNDED_STATIC_DEPTH:
            return _DECODED_UNSAFE
        if isinstance(node, ast.Name):
            return state.get(node.id, 0)
        if isinstance(node, ast.Call):
            decrypt_call = isinstance(node.func, ast.Attribute) and node.func.attr in {
                "decrypt",
                "decrypt_and_verify",
            }
            if (
                _is_payload_transform_call(node, aliases)
                or decrypt_call
                or _is_xor_chr_transform(node)
            ):
                return _DECODED_UNSAFE
            status = 0
            for child in ast.iter_child_nodes(node):
                status |= expression_status_inner(child, state, depth + 1)
            if status & _DECODED_UNSAFE:
                return _DECODED_UNSAFE
            if status & _DECODED_ALLOWLISTED:
                name = _normalized_call_name(node, dict(aliases))
                if name in {"os.path.join", "pathlib.Path"} or (
                    isinstance(node.func, ast.Attribute) and node.func.attr == "joinpath"
                ):
                    return _DECODED_ALLOWLISTED
                return _DECODED_UNSAFE
            return 0
        if isinstance(node, ast.BinOp):
            left = expression_status_inner(node.left, state, depth + 1)
            right = expression_status_inner(node.right, state, depth + 1)
            status = left | right
            if status & _DECODED_UNSAFE:
                return _DECODED_UNSAFE
            if not status & _DECODED_ALLOWLISTED:
                return 0
            if (
                isinstance(node.op, ast.Mod)
                and isinstance(node.left, ast.Constant)
                and isinstance(node.left.value, str)
            ):
                return _DECODED_ALLOWLISTED
            if isinstance(node.op, ast.Div):
                path_constructor = (
                    isinstance(node.left, ast.Call)
                    and _normalized_call_name(
                        node.left,
                        dict(aliases),
                    )
                    == "pathlib.Path"
                )
                chained_path = isinstance(node.left, ast.BinOp) and isinstance(
                    node.left.op,
                    ast.Div,
                )
                if path_constructor or chained_path:
                    return _DECODED_ALLOWLISTED
            return _DECODED_UNSAFE
        if isinstance(node, (ast.List, ast.Tuple)):
            status = 0
            for item in node.elts:
                status |= expression_status_inner(item, state, depth + 1)
            return status
        if isinstance(node, ast.Dict):
            status = 0
            for item in (*node.keys, *node.values):
                if item is not None:
                    status |= expression_status_inner(item, state, depth + 1)
            return status
        status = 0
        for child in ast.iter_child_nodes(node):
            status |= expression_status_inner(child, state, depth + 1)
        if status & _DECODED_UNSAFE:
            return _DECODED_UNSAFE
        if status & _DECODED_ALLOWLISTED:
            # Attribute access, subscripting, f-strings, and other transformations have not been
            # proven to preserve the allowlist and therefore invalidate it.
            return _DECODED_UNSAFE
        return 0

    def expression_status(node: ast.AST, state: Mapping[str, int]) -> int:
        return expression_status_inner(node, state, 0)

    def immediate_terminator(block: Sequence[ast.stmt], *, in_loop: bool) -> bool:
        if len(block) != 1:
            return False
        statement = block[0]
        return isinstance(statement, (ast.Return, ast.Raise)) or (
            in_loop and isinstance(statement, (ast.Continue, ast.Break))
        )

    result: set[int] = set()

    def record_calls(node: ast.AST, state: Mapping[str, int]) -> None:
        for call in (item for item in ast.walk(node) if isinstance(item, ast.Call)):
            if id(call) not in decoded_calls:
                continue
            name = _normalized_call_name(call, dict(aliases))
            if name not in PROCESS_CALLS:
                continue
            status = 0
            for argument in _process_execution_arguments(call, name):
                status |= expression_status(argument, state)
            if status == _DECODED_ALLOWLISTED:
                result.add(id(call))

    def assigned_state(value: ast.AST, target: str, state: Mapping[str, int]) -> int:
        status = expression_status(value, state)
        if state.get(target) == _DECODED_ALLOWLISTED and status:
            return _DECODED_UNSAFE
        return status

    def merge_states(states: Sequence[dict[str, int]]) -> dict[str, int]:
        merged: dict[str, int] = {}
        for state in states:
            for name, status in state.items():
                merged[name] = merged.get(name, 0) | status
        return merged

    def walk_block(
        statements: Sequence[ast.stmt],
        state: dict[str, int],
        *,
        in_loop: bool,
    ) -> tuple[dict[str, int], bool]:
        for statement in statements:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(statement, (ast.Return, ast.Raise)):
                record_calls(statement, state)
                return state, True
            if isinstance(statement, (ast.Continue, ast.Break)):
                return state, in_loop
            if isinstance(statement, ast.If):
                record_calls(statement.test, state)
                validation = _strict_shell_name_validation(statement.test, aliases)
                if validation is not None:
                    variable, valid_when_true = validation
                    if not valid_when_true and immediate_terminator(
                        statement.body,
                        in_loop=in_loop,
                    ):
                        walk_block(statement.body, dict(state), in_loop=in_loop)
                        continuation = dict(state)
                        if continuation.get(variable, 0) & _DECODED_UNSAFE:
                            continuation[variable] = _DECODED_ALLOWLISTED
                        if statement.orelse:
                            continuation, terminated = walk_block(
                                statement.orelse,
                                continuation,
                                in_loop=in_loop,
                            )
                            if terminated:
                                return continuation, True
                        state = continuation
                        continue
                    if valid_when_true and immediate_terminator(
                        statement.orelse,
                        in_loop=in_loop,
                    ):
                        continuation = dict(state)
                        if continuation.get(variable, 0) & _DECODED_UNSAFE:
                            continuation[variable] = _DECODED_ALLOWLISTED
                        continuation, valid_terminated = walk_block(
                            statement.body,
                            continuation,
                            in_loop=in_loop,
                        )
                        walk_block(statement.orelse, dict(state), in_loop=in_loop)
                        if valid_terminated:
                            return continuation, True
                        state = continuation
                        continue
                body_state, body_terminated = walk_block(
                    statement.body,
                    dict(state),
                    in_loop=in_loop,
                )
                else_state, else_terminated = walk_block(
                    statement.orelse,
                    dict(state),
                    in_loop=in_loop,
                )
                continuing = [
                    branch_state
                    for branch_state, terminated in (
                        (body_state, body_terminated),
                        (else_state, else_terminated),
                    )
                    if not terminated
                ]
                if not continuing:
                    return state, True
                state = merge_states(continuing)
                continue
            if isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
                record_calls(
                    statement.iter
                    if isinstance(statement, (ast.For, ast.AsyncFor))
                    else statement.test,
                    state,
                )
                loop_state = dict(state)
                if isinstance(statement, (ast.For, ast.AsyncFor)):
                    for target in _loop_target_names(statement.target):
                        loop_state[target] = expression_status(statement.iter, state)
                walk_block(statement.body, loop_state, in_loop=True)
                walk_block(statement.orelse, dict(state), in_loop=in_loop)
                continue
            if isinstance(statement, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                value = statement.value
                if value is not None:
                    record_calls(value, state)
                    for target in _assigned_names(statement):
                        state[target] = assigned_state(value, target, state)
                continue
            if isinstance(statement, ast.AugAssign) and isinstance(statement.target, ast.Name):
                record_calls(statement.value, state)
                status = state.get(statement.target.id, 0) | expression_status(
                    statement.value, state
                )
                state[statement.target.id] = _DECODED_UNSAFE if status else 0
                continue
            if isinstance(statement, (ast.With, ast.AsyncWith)):
                for item in statement.items:
                    record_calls(item.context_expr, state)
                    if item.optional_vars is not None:
                        context_status = expression_status(item.context_expr, state)
                        for target in _loop_target_names(item.optional_vars):
                            state[target] = context_status
                state, terminated = walk_block(statement.body, state, in_loop=in_loop)
                if terminated:
                    return state, True
                continue
            if isinstance(statement, ast.Expr):
                record_calls(statement.value, state)
            # Unsupported compound statements are intentionally not traversed. Failing closed
            # retains the decoded finding instead of proving a guard across unmodeled control flow.
        return state, False

    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        walk_block(scope.body, {}, in_loop=False)
    return frozenset(result)


def _flow_analysis(
    tree: ast.Module,
    aliases: dict[str, str],
    socket_calls: frozenset[int],
    self_modules: frozenset[str] = frozenset(),
) -> tuple[
    frozenset[int],
    dict[int, frozenset[str]],
    dict[int, frozenset[str]],
    dict[int, frozenset[str]],
]:
    """Find network calls and track their/decoded values to execution sinks."""

    network_calls: set[int] = set()
    execution_taints: dict[int, frozenset[str]] = {}
    network_taints: dict[int, frozenset[str]] = {}
    network_payload_taints: dict[int, frozenset[str]] = {}
    function_taints = _function_taint_summaries(tree, aliases, socket_calls, self_modules)
    parameter_taints = _local_function_parameter_taints(
        tree,
        aliases,
        socket_calls,
        function_taints,
    )
    module_variables = _module_taint_variables(tree, aliases)
    module_paths: dict[str, str] = {}
    module_process_programs: dict[str, str] = {}
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            continue
        value = node.value
        if value is None:
            continue
        oversized = any(
            index >= MAX_BOUNDED_STATIC_NODES for index, _ in enumerate(ast.walk(value))
        )
        template = None if oversized else _static_path_template(value, module_paths, aliases)
        for assigned_name in _assigned_names(node):
            if template is None:
                module_paths.pop(assigned_name, None)
                module_process_programs.pop(assigned_name, None)
                continue
            module_paths[assigned_name] = template
            if (
                template
                and not URL_PATTERN.search(template)
                and not any(character.isspace() for character in template)
            ):
                module_process_programs[assigned_name] = template
            else:
                module_process_programs.pop(assigned_name, None)
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        nodes = _scope_nodes(scope)
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            variables = _function_visible_module_taints(scope, module_variables)
            variables.update(parameter_taints.get(scope.name, {}))
        elif isinstance(scope, ast.ClassDef):
            variables = dict(module_variables)
        else:
            variables = {}
        network_clients: set[str] = set()
        config_parsers: set[str] = set()
        process_programs = dict(module_process_programs)
        bound_names: set[str] = set()
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            bound_names.update(
                argument.arg
                for argument in [
                    *scope.args.posonlyargs,
                    *scope.args.args,
                    *scope.args.kwonlyargs,
                ]
            )
            if scope.args.vararg is not None:
                bound_names.add(scope.args.vararg.arg)
            if scope.args.kwarg is not None:
                bound_names.add(scope.args.kwarg.arg)
            for bound_name in bound_names:
                process_programs.pop(bound_name, None)

        def expression_has_taint(
            expression: ast.AST,
            taint: str,
            *,
            current_variables: Mapping[str, frozenset[str]] = variables,
            current_network_clients: set[str] = network_clients,
        ) -> bool:
            return taint in _expression_taints(
                expression,
                aliases,
                current_variables,
                frozenset(current_network_clients),
                socket_calls,
                function_taints,
            )

        def taint_controls_process(
            call: ast.Call,
            name: str,
            taint: str,
            *,
            current_process_programs: Mapping[str, str] = process_programs,
            current_bound_names: set[str] = bound_names,
        ) -> bool:
            if name in {
                "asyncio.create_subprocess_shell",
                "os.popen",
                "os.system",
                "subprocess.getoutput",
                "subprocess.getstatusoutput",
            }:
                return True
            if name.startswith("os.spawn"):
                if taint == "network":
                    return True
                if len(call.args) < 2:
                    return True
                program_node = call.args[1]
                if expression_has_taint(program_node, taint):
                    return True
                program = _fixed_process_program(
                    program_node,
                    aliases,
                    current_process_programs,
                    current_bound_names,
                )
                if program is None:
                    return True
                if name in {"os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe"}:
                    argv = call.args[2] if len(call.args) > 2 else None
                    elements = list(argv.elts) if isinstance(argv, (ast.List, ast.Tuple)) else []
                else:
                    end = -1 if name in {"os.spawnle", "os.spawnlpe"} else len(call.args)
                    elements = list(call.args[2:end])
                code_arguments = _interpreter_code_arguments(
                    elements,
                    program,
                    current_process_programs,
                )
                if code_arguments:
                    return any(expression_has_taint(argument, taint) for argument in code_arguments)
                basename = PurePosixPath(program.replace("\\", "/")).name.lower()
                if basename in {"doas", "env", "nice", "nohup", "sudo", "timeout", "xargs"}:
                    return any(expression_has_taint(element, taint) for element in elements[1:])
                return not elements
            if name != "asyncio.create_subprocess_exec" and not name.startswith("subprocess."):
                return True
            shell = _call_keyword(call, "shell")
            if shell is not None and not (isinstance(shell, ast.Constant) and shell.value is False):
                return True
            executable = _call_keyword(call, "executable")
            if executable is not None and expression_has_taint(executable, taint):
                return True
            command = (
                call.args[0]
                if call.args
                else _call_keyword(
                    call,
                    "program" if name == "asyncio.create_subprocess_exec" else "args",
                )
            )
            if command is None:
                return True
            program = _fixed_process_program(
                command,
                aliases,
                current_process_programs,
                current_bound_names,
            )
            if program is None:
                return True
            elements = _direct_process_command_elements(call, name)
            if elements and expression_has_taint(elements[0], taint):
                return True
            code_arguments = _interpreter_code_arguments(
                elements,
                program,
                current_process_programs,
            )
            if code_arguments:
                return any(expression_has_taint(argument, taint) for argument in code_arguments)
            basename = PurePosixPath(program.replace("\\", "/")).name.lower()
            if basename in {"doas", "env", "nice", "nohup", "sudo", "timeout", "xargs"}:
                return any(expression_has_taint(element, taint) for element in elements[1:])
            return not elements and (
                basename.startswith(("python", "pypy"))
                or basename
                in {
                    "bash",
                    "cmd",
                    "cmd.exe",
                    "powershell",
                    "powershell.exe",
                    "pwsh",
                    "py",
                    "py.exe",
                    "sh",
                    "zsh",
                }
            )

        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                variables[node.name] = frozenset()
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is None:
                        continue
                    targets = _loop_target_names(item.optional_vars)
                    is_network_client = _is_network_client_constructor(
                        item.context_expr,
                        aliases,
                        variables,
                    )
                    taints = (
                        _expression_taints(
                            item.context_expr,
                            aliases,
                            variables,
                            frozenset(network_clients),
                            socket_calls,
                            function_taints,
                        )
                        & _WITH_BINDING_TAINTS
                    )
                    for target in targets:
                        variables[target] = taints
                    if is_network_client:
                        network_clients.update(targets)
                    else:
                        network_clients.difference_update(targets)
            if isinstance(node, ast.For):
                taints = _expression_taints(
                    node.iter,
                    aliases,
                    variables,
                    frozenset(network_clients),
                    socket_calls,
                    function_taints,
                )
                for target in _loop_target_names(node.target):
                    variables[target] = taints
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                value = node.value
                if value is None:
                    continue
                fixed_program = _fixed_process_program(
                    value,
                    aliases,
                    process_programs,
                    bound_names,
                )
                taints = _expression_taints(
                    value,
                    aliases,
                    variables,
                    frozenset(network_clients),
                    socket_calls,
                    function_taints,
                )
                assigned = _assigned_names(node)
                for name in assigned:
                    variables[name] = taints
                    if fixed_program is None:
                        process_programs.pop(name, None)
                    else:
                        process_programs[name] = fixed_program
                bound_names.update(assigned)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for name in _assigned_subscript_names(node):
                    variables[name] = variables.get(name, frozenset()) | taints
                    if any(
                        isinstance(target, ast.Subscript)
                        and isinstance(target.value, ast.Name)
                        and target.value.id == name
                        and isinstance(target.slice, ast.Constant)
                        and target.slice.value == 0
                        for target in targets
                    ):
                        process_programs.pop(name, None)
                if _is_network_client_constructor(value, aliases, variables):
                    network_clients.update(assigned)
                else:
                    network_clients.difference_update(assigned)
                if _is_config_parser_constructor(value, aliases, variables):
                    config_parsers.update(assigned)
                else:
                    config_parsers.difference_update(assigned)
            if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                taints = _expression_taints(
                    node.value,
                    aliases,
                    variables,
                    frozenset(network_clients),
                    socket_calls,
                    function_taints,
                )
                variables[node.target.id] = variables.get(node.target.id, frozenset()) | taints
                if not isinstance(node.op, ast.Add):
                    process_programs.pop(node.target.id, None)
                bound_names.add(node.target.id)
            if not isinstance(node, ast.Call):
                continue
            sensitive_parser = _sensitive_config_read_target(
                node,
                frozenset(config_parsers),
                aliases,
                variables,
                frozenset(network_clients),
                socket_calls,
                function_taints,
            )
            if sensitive_parser is not None:
                variables[sensitive_parser] = variables.get(sensitive_parser, frozenset()) | {
                    "sensitive_config_parser"
                }
            mutation = _collection_mutation_taints(
                node,
                aliases,
                variables,
                frozenset(network_clients),
                socket_calls,
                function_taints,
            )
            if mutation is not None:
                target, taints = mutation
                variables[target] = variables.get(target, frozenset()) | taints
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "insert"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value == 0
                ):
                    process_programs.pop(target, None)
            name = _normalized_call_name(node, aliases)
            if _is_network_call(node, name, frozenset(network_clients), socket_calls):
                network_calls.add(id(node))
                arguments = _network_destination_arguments(node, name)
                network_taints[id(node)] = frozenset().union(
                    *(
                        _expression_taints(
                            argument,
                            aliases,
                            variables,
                            frozenset(network_clients),
                            socket_calls,
                            function_taints,
                        )
                        for argument in arguments
                    )
                )
                payload_arguments = _network_payload_arguments(node, name)
                network_payload_taints[id(node)] = frozenset().union(
                    *(
                        _expression_taints(
                            argument,
                            aliases,
                            variables,
                            frozenset(network_clients),
                            socket_calls,
                            function_taints,
                        )
                        for argument in payload_arguments
                    )
                )
            if name not in DYNAMIC_CALLS | DYNAMIC_IMPORT_CALLS | PROCESS_CALLS:
                continue
            if (
                name in DYNAMIC_CALLS
                and function_taints.bindings is not None
                and id(node) in function_taints.bindings.shadowed_dynamic_calls
            ):
                continue
            if name in DYNAMIC_CALLS:
                # Globals/locals and compile's filename are data, not executed
                # source. Decoded values there must not taint the code argument.
                arguments = _dynamic_source_arguments(node)
            elif name in PROCESS_CALLS:
                arguments = _process_execution_arguments(node, name)
            else:
                arguments = [*node.args, *(item.value for item in node.keywords)]
            taints = frozenset().union(
                *(
                    _expression_taints(
                        argument,
                        aliases,
                        variables,
                        frozenset(network_clients),
                        socket_calls,
                        function_taints,
                    )
                    for argument in arguments
                )
            )
            if name in PROCESS_CALLS:
                for taint in ("decoded", "network"):
                    if taint in taints and not taint_controls_process(node, name, taint):
                        taints -= {taint}
            taints -= {STATIC_STRING_TAINT}
            if taints:
                execution_taints[id(node)] = taints
    return frozenset(network_calls), execution_taints, network_taints, network_payload_taints


def _branch_compatible_decoded_network_calls(
    tree: ast.Module,
    aliases: dict[str, str],
    socket_calls: frozenset[int],
    network_calls: frozenset[int],
    self_modules: frozenset[str] = frozenset(),
) -> frozenset[int]:
    """Return network calls whose destination can receive a decoded value.

    The general taint pass intentionally joins values conservatively, but that can make two
    mutually exclusive input-format branches look like one flow.  Endpoint obfuscation needs a
    tighter provenance check: a decoder result must reach the destination along a compatible
    branch.  Clean definitions are retained so a later assignment can also kill older decoded
    provenance on the same path.
    """

    parents = parent_map(tree)
    function_taints = _function_taint_summaries(tree, aliases, socket_calls, self_modules)
    module_variables: dict[str, frozenset[str]] = {}
    for module_node in _scope_nodes(tree):
        if _statically_unreachable(module_node, parents) or not isinstance(
            module_node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)
        ):
            continue
        value = module_node.value
        if value is None:
            continue
        taints = _expression_taints(
            value,
            aliases,
            module_variables,
            frozenset(),
            socket_calls,
            {},
        )
        for assigned_name in _assigned_names(module_node):
            module_variables[assigned_name] = taints
    result: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )

    for scope in scopes:
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            initial = _function_visible_module_taints(scope, module_variables)
        elif isinstance(scope, ast.ClassDef):
            initial = dict(module_variables)
        else:
            initial = {}
        definitions: dict[
            str,
            list[tuple[_ControlFlowSignature, frozenset[str]]],
        ] = {
            name: [(frozenset(), frozenset({"decoded"}) & taints)]
            for name, taints in initial.items()
        }

        def active_variables(
            node: ast.AST,
            definitions: dict[
                str,
                list[tuple[_ControlFlowSignature, frozenset[str]]],
            ] = definitions,
        ) -> dict[str, frozenset[str]]:
            use_branch = _control_flow_signature(node, parents)
            use_choices = dict(use_branch)
            active: dict[str, frozenset[str]] = {}
            for name, values in definitions.items():
                taints: set[str] = set()
                for definition_branch, definition_taints in reversed(values):
                    if not _compatible_control_flow(use_branch, definition_branch):
                        continue
                    taints.update(definition_taints)
                    if all(
                        use_choices.get(branch) == choice for branch, choice in definition_branch
                    ):
                        break
                active[name] = frozenset(taints)
            return active

        def expression_taints(node: ast.AST) -> frozenset[str]:
            return _expression_taints(
                node,
                aliases,
                active_variables(node),
                frozenset(),
                socket_calls,
                function_taints,
            ) & {"decoded"}

        def define(
            names: Iterable[str],
            node: ast.AST,
            taints: frozenset[str],
            definitions: dict[
                str,
                list[tuple[_ControlFlowSignature, frozenset[str]]],
            ] = definitions,
        ) -> None:
            branch = _control_flow_signature(node, parents)
            for name in names:
                definitions.setdefault(name, []).append((branch, taints))

        for node in _scope_nodes(scope):
            if _statically_unreachable(node, parents):
                continue
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        define(
                            _loop_target_names(item.optional_vars),
                            node,
                            expression_taints(item.context_expr),
                        )
                continue
            if isinstance(node, ast.For):
                define(_loop_target_names(node.target), node, expression_taints(node.iter))
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                if node.value is not None:
                    define(_assigned_names(node), node, expression_taints(node.value))
                continue
            if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                taints = active_variables(node).get(
                    node.target.id, frozenset()
                ) | expression_taints(
                    node.value,
                )
                define({node.target.id}, node, taints)
                continue
            if not isinstance(node, ast.Call) or id(node) not in network_calls:
                continue
            name = _normalized_call_name(node, aliases)
            if any(
                "decoded" in expression_taints(argument)
                for argument in _network_destination_arguments(node, name)
            ):
                result.add(id(node))
    return frozenset(result)


def _parameter_names(function: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, ...]:
    return tuple(
        argument.arg
        for argument in [
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        ]
    )


def _call_arguments_by_parameter(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    node: ast.Call,
) -> dict[str, ast.expr]:
    positional_parameters = tuple(
        argument.arg for argument in [*function.args.posonlyargs, *function.args.args]
    )
    parameters = frozenset(_parameter_names(function))
    arguments = {
        parameter: argument
        for parameter, argument in zip(positional_parameters, node.args, strict=False)
    }
    arguments.update(
        {
            keyword.arg: keyword.value
            for keyword in node.keywords
            if keyword.arg is not None and keyword.arg in parameters
        }
    )
    return arguments


def _marker_container_mutation(
    node: ast.Call,
    aliases: dict[str, str],
    variables: Mapping[str, frozenset[str]],
    markers: frozenset[str],
) -> tuple[str, frozenset[str]] | None:
    if (
        not isinstance(node.func, ast.Attribute)
        or not isinstance(node.func.value, ast.Name)
        or node.func.attr not in {"add", "append", "extend", "update"}
        or not node.args
    ):
        return None
    taints = (
        frozenset().union(
            *(
                _expression_taints(
                    argument,
                    aliases,
                    variables,
                    frozenset(),
                    frozenset(),
                    {},
                )
                for argument in node.args
            )
        )
        & markers
    )
    taints -= {STATIC_STRING_TAINT}
    return (node.func.value.id, taints) if taints else None


def _scope_marker_flow(
    scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
    aliases: dict[str, str],
    markers: frozenset[str],
    initial: Mapping[str, frozenset[str]] | None = None,
) -> Iterator[tuple[ast.AST, Mapping[str, frozenset[str]]]]:
    variables = dict(initial or {})
    for node in _scope_nodes(scope):
        if isinstance(node, ast.For):
            taints = (
                _expression_taints(
                    node.iter,
                    aliases,
                    variables,
                    frozenset(),
                    frozenset(),
                    {},
                )
                & markers
            )
            for target in _loop_target_names(node.target):
                variables[target] = taints
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
            taints = (
                _expression_taints(
                    node.value,
                    aliases,
                    variables,
                    frozenset(),
                    frozenset(),
                    {},
                )
                & markers
            )
            for target in _assigned_names(node):
                variables[target] = taints
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            taints = (
                _expression_taints(
                    node.value,
                    aliases,
                    variables,
                    frozenset(),
                    frozenset(),
                    {},
                )
                & markers
            )
            variables[node.target.id] = variables.get(node.target.id, frozenset()) | taints
        if isinstance(node, ast.Call):
            mutation = _marker_container_mutation(node, aliases, variables, markers)
            if mutation is not None:
                target, taints = mutation
                variables[target] = variables.get(target, frozenset()) | taints
        yield node, variables


def _dns_forwarded_parameters(
    tree: ast.Module,
    aliases: dict[str, str],
) -> dict[str, dict[int, frozenset[str]]]:
    """Map local helper DNS calls to the parameters used in their destinations."""

    result: dict[str, dict[int, frozenset[str]]] = {}
    for function in (
        node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        parameters = _parameter_names(function)
        markers = frozenset(f"parameter:{name}" for name in parameters)
        variables: dict[str, frozenset[str]] = {
            name: frozenset({f"parameter:{name}"}) for name in parameters
        }
        forwarded: dict[int, frozenset[str]] = {}
        for node, flow_variables in _scope_marker_flow(
            function,
            aliases,
            markers,
            variables,
        ):
            if not isinstance(node, ast.Call):
                continue
            name = _normalized_call_name(node, aliases)
            if name not in DNS_LOOKUP_CALLS:
                continue
            destination_taints = frozenset().union(
                *(
                    _expression_taints(
                        argument,
                        aliases,
                        flow_variables,
                        frozenset(),
                        frozenset(),
                        {},
                    )
                    for argument in _network_destination_arguments(node, name)
                )
            )
            parameter_taints = destination_taints & markers
            if "public_dns_suffix" in destination_taints and parameter_taints:
                forwarded[id(node)] = frozenset(
                    marker.removeprefix("parameter:") for marker in parameter_taints
                )
        if forwarded:
            result[function.name] = forwarded
    return result


def _forwarded_dns_host_recon_calls(
    tree: ast.Module,
    aliases: dict[str, str],
    reachable: set[int],
) -> frozenset[int]:
    forwarded = _dns_forwarded_parameters(tree, aliases)
    if not forwarded:
        return frozenset()
    functions = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in forwarded
    }
    result: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        for node, variables in _scope_marker_flow(
            scope,
            aliases,
            frozenset({"host_recon"}),
        ):
            if not isinstance(node, ast.Call):
                continue
            name = _normalized_call_name(node, aliases)
            if id(node) not in reachable or name not in forwarded:
                continue
            arguments = _call_arguments_by_parameter(functions[name], node)
            for dns_call, forwarded_parameters in forwarded[name].items():
                if any(
                    parameter in arguments
                    and "host_recon"
                    in _expression_taints(
                        arguments[parameter],
                        aliases,
                        variables,
                        frozenset(),
                        frozenset(),
                        {},
                    )
                    for parameter in forwarded_parameters
                ):
                    result.add(dns_call)
    return frozenset(result)


def _dns_host_recon_exfil_calls(
    tree: ast.Module,
    aliases: dict[str, str],
    reachable: set[int],
) -> frozenset[int]:
    dns_calls = {
        id(node)
        for node in ast_nodes(tree)
        if isinstance(node, ast.Call) and _normalized_call_name(node, aliases) in DNS_LOOKUP_CALLS
    }
    if not dns_calls:
        return frozenset()
    _, _, network_taints, _ = _flow_analysis(tree, aliases, frozenset(dns_calls))
    direct = frozenset(
        call_id
        for call_id in dns_calls
        if {"host_recon", "public_dns_suffix"} <= network_taints.get(call_id, frozenset())
    )
    return direct | _forwarded_dns_host_recon_calls(tree, aliases, reachable)


def _literal_python_source(node: ast.AST) -> str | None:
    if not isinstance(node, ast.Constant):
        return None
    if isinstance(node.value, str):
        source = node.value
    elif isinstance(node.value, bytes):
        try:
            source = node.value.decode("utf-8")
        except UnicodeDecodeError:
            return None
    else:
        return None
    return source if len(source) <= MAX_EMBEDDED_SOURCE_CHARS else None


def _literal_codec_text(node: ast.AST) -> str | None:
    """Decode a bounded literal byte string with a literal standard codec name."""

    if (
        not isinstance(node, ast.Call)
        or not isinstance(node.func, ast.Attribute)
        or node.func.attr != "decode"
        or not isinstance(node.func.value, ast.Constant)
        or not isinstance(node.func.value.value, bytes)
        or node.keywords
        or len(node.args) > 2
    ):
        return None
    raw = node.func.value.value
    if len(raw) > MAX_EMBEDDED_SOURCE_CHARS:
        return None
    encoding = "utf-8"
    if node.args:
        encoding = _static_string(node.args[0]) or ""
    if not encoding or re.fullmatch(r"[A-Za-z0-9_-]{1,40}", encoding) is None:
        return None
    if len(node.args) == 2 and _static_string(node.args[1]) != "strict":
        return None
    try:
        decoded = raw.decode(encoding)
    except (LookupError, UnicodeError, ValueError):
        return None
    return decoded if len(decoded) <= MAX_EMBEDDED_SOURCE_CHARS else None


def _bounded_executed_python_source(
    node: ast.AST,
    aliases: Mapping[str, str],
    shadowed: frozenset[str] | set[str] = frozenset(),
) -> str | None:
    """Recover bounded literal or explicitly decoded source passed to exec-like calls."""

    source_node = node
    if (
        isinstance(source_node, ast.Call)
        and _normalized_call_name(source_node, dict(aliases)) == "compile"
    ):
        if (
            not isinstance(source_node.func, ast.Name)
            or source_node.func.id != "compile"
            or "compile" in shadowed
            or source_node.keywords
            or len(source_node.args) != 3
            or _static_string(source_node.args[2]) not in {"eval", "exec", "single"}
        ):
            return None
        source_node = source_node.args[0]

    direct = _literal_python_source(source_node) or _literal_codec_text(source_node)
    if direct is not None:
        return direct
    resolved = _bounded_static_value(source_node, {}, aliases, shadowed)
    if resolved is None or not resolved.transformed:
        return None
    if isinstance(resolved.value, str):
        source = resolved.value
    elif isinstance(resolved.value, bytes):
        try:
            source = resolved.value.decode("utf-8")
        except UnicodeDecodeError:
            return None
    else:
        return None
    return source if len(source) <= MAX_EMBEDDED_SOURCE_CHARS else None


def _source_rebound_names(tree: ast.Module) -> frozenset[str]:
    """Return source-level names that can shadow trusted builtins or decoder imports."""

    names = {
        name
        for node in tree.body
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
        for name in _assigned_names(node)
    }
    names.update(
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    return frozenset(names)


def _decoded_dynamic_builtin_aliases(
    tree: ast.Module,
    aliases: Mapping[str, str],
) -> dict[str, str]:
    """Resolve module-level aliases obtained from a decoded ``eval``/``exec`` lookup."""

    module_bindings = {
        name
        for node in tree.body
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
        for name in _assigned_names(node)
    }
    module_bindings.update(
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    resolved: dict[str, str] = {}
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        assigned = {
            item.id for target in targets for item in ast.walk(target) if isinstance(item, ast.Name)
        }
        for name in assigned:
            resolved.pop(name, None)
        if len(targets) != 1 or not isinstance(targets[0], ast.Name):
            continue
        value = node.value
        if not isinstance(value, ast.Call) or value.keywords or len(value.args) != 2:
            continue
        call_name = _normalized_call_name(value, dict(aliases))
        if call_name not in {"getattr", "builtins.getattr", "__builtins__.getattr"}:
            continue
        if call_name == "getattr" and "getattr" in module_bindings:
            continue
        namespace = _normalized_reference_name(value.args[0], aliases)
        if namespace not in {"builtins", "__builtins__"}:
            continue
        if isinstance(value.args[0], ast.Name) and value.args[0].id in module_bindings:
            continue
        dynamic_name = _literal_codec_text(value.args[1])
        if dynamic_name in {"eval", "exec"}:
            resolved[targets[0].id] = dynamic_name
    return resolved


def _decoded_builtin_download_execution_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
) -> dict[int, str]:
    """Find decoded dynamic builtins that execute a static network-to-exec source."""

    dynamic_aliases = _decoded_dynamic_builtin_aliases(tree, aliases)
    if not dynamic_aliases:
        return {}
    parents = parent_map(tree)
    result: dict[int, str] = {}
    for node in ast_nodes(tree):
        if (
            not isinstance(node, ast.Call)
            or id(node) not in reachable
            or not isinstance(node.func, ast.Name)
            or node.func.id not in dynamic_aliases
            or _dynamic_alias_is_shadowed(node, node.func.id, parents)
            or not node.args
        ):
            continue
        source = _bounded_executed_python_source(
            node.args[0],
            aliases,
            _source_rebound_names(tree),
        )
        if source is not None and _embedded_source_downloads_and_executes(source):
            result[id(node)] = dynamic_aliases[node.func.id]
    return result


def _embedded_dynamic_callable_aliases(
    tree: ast.Module,
    aliases: Mapping[str, str],
) -> dict[str, str]:
    """Resolve direct dynamic-builtin aliases inside an executed literal script.

    A plain ``runner = exec`` is not globally suspicious enough to promote on its
    own.  Inside a literal script that is written and then launched, however, it
    must remain visible to the network-to-execution flow analysis.  Only
    module-level, sequential assignments are accepted; a later binding removes
    the alias.
    """

    resolved = _dynamic_callable_aliases(tree, dict(aliases))
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        assigned = {
            item.id for target in targets for item in ast.walk(target) if isinstance(item, ast.Name)
        }
        for name in assigned:
            resolved.pop(name, None)
        if len(targets) != 1 or not isinstance(targets[0], ast.Name):
            continue
        if not isinstance(node.value, ast.Name):
            continue
        dynamic_name = resolved.get(node.value.id, node.value.id)
        if dynamic_name in DYNAMIC_CALLS | DYNAMIC_IMPORT_CALLS:
            resolved[targets[0].id] = dynamic_name
    return resolved


def _embedded_source_downloads_and_executes(source: str, depth: int = 0) -> bool:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = parse_python(source)
    except (SyntaxError, ValueError):
        return False
    aliases = _import_aliases(tree)
    dynamic_aliases = _embedded_dynamic_callable_aliases(tree, aliases)
    analysis_aliases = {**aliases, **dynamic_aliases}
    socket_connect_calls, socket_send_calls = _socket_calls(tree, analysis_aliases, source)
    socket_receive_calls = _socket_receive_calls(tree, analysis_aliases, source)
    _, execution_taints, _, _ = _flow_analysis(
        tree,
        analysis_aliases,
        socket_connect_calls | socket_send_calls | socket_receive_calls,
    )
    reachable = _script_reachable_nodes(tree)
    if _embedded_download_execution_calls(tree, analysis_aliases) & reachable:
        return True
    parents = parent_map(tree)
    if any(
        isinstance(node, ast.Call)
        and id(node) in reachable
        and _normalized_call_name(node, analysis_aliases) in DYNAMIC_EXECUTION_CALLS | PROCESS_CALLS
        and not (
            isinstance(node.func, ast.Name)
            and node.func.id in dynamic_aliases
            and _dynamic_alias_is_shadowed(node, node.func.id, parents)
        )
        and "network" in execution_taints.get(id(node), ())
        for node in ast_nodes(tree)
    ):
        return True
    if depth >= MAX_EMBEDDED_SOURCE_DEPTH:
        return False
    for node in ast_nodes(tree):
        if (
            not isinstance(node, ast.Call)
            or id(node) not in reachable
            or _normalized_call_name(node, analysis_aliases) not in {"eval", "exec"}
            or (
                isinstance(node.func, ast.Name)
                and node.func.id in dynamic_aliases
                and _dynamic_alias_is_shadowed(node, node.func.id, parents)
            )
            or not node.args
        ):
            continue
        nested_source = _bounded_executed_python_source(
            node.args[0],
            analysis_aliases,
            _source_rebound_names(tree),
        )
        if nested_source is not None and _embedded_source_downloads_and_executes(
            nested_source, depth + 1
        ):
            return True
    return False


def _literal_embedded_download_execution_calls(
    tree: ast.Module,
    aliases: dict[str, str],
) -> frozenset[int]:
    execution_calls: set[int] = set()
    for node in ast_nodes(tree):
        if (
            not isinstance(node, ast.Call)
            or _normalized_call_name(node, aliases) not in {"eval", "exec"}
            or not node.args
        ):
            continue
        source = _bounded_executed_python_source(
            node.args[0],
            aliases,
            _source_rebound_names(tree),
        )
        if source is not None and _embedded_source_downloads_and_executes(source):
            execution_calls.add(id(node))
    return frozenset(execution_calls)


def _invalid_executed_source_has_network_and_process(source: str) -> bool:
    """Conservatively recover aliased network/process calls from an invalid exec literal."""

    if URL_PATTERN.search(source) is None:
        return False
    aliases: dict[str, str] = {}
    for declaration in re.findall(r"(?:^|;)\s*import\s+([^;]+)", source):
        for imported in declaration.split(","):
            match = re.fullmatch(
                r"\s*(?P<module>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)"
                r"(?:\s+as\s+(?P<alias>[A-Za-z_]\w*))?\s*",
                imported,
            )
            if match is None:
                continue
            module = match.group("module")
            aliases[match.group("alias") or module.split(".", 1)[0]] = module
    network_aliases = {
        alias
        for alias, module in aliases.items()
        if module in {"httpx", "requests", "urllib", "urllib.request"}
    }
    process_aliases = {alias for alias, module in aliases.items() if module in {"os", "subprocess"}}
    has_network = any(
        re.search(rf"\b{re.escape(alias)}\.(?:get|request|urlopen|urlretrieve)\s*\(", source)
        for alias in network_aliases
    )
    has_process = any(
        re.search(
            rf"\b{re.escape(alias)}\."
            r"(?:Popen|call|check_call|check_output|popen|run|spawn\w*|system)\s*\(",
            source,
        )
        for alias in process_aliases
    )
    return has_network and has_process


def _source_has_reachable_network_and_process(
    source: str,
    depth: int = 0,
    *,
    script: bool = False,
) -> bool:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = parse_python(source)
    except (SyntaxError, ValueError):
        return _invalid_executed_source_has_network_and_process(source)
    aliases = _import_aliases(tree)
    socket_connect_calls, socket_send_calls = _socket_calls(tree, aliases, source)
    socket_receive_calls = _socket_receive_calls(tree, aliases, source)
    network_calls, _, _, _ = _flow_analysis(
        tree,
        aliases,
        socket_connect_calls | socket_send_calls | socket_receive_calls,
    )
    reachable = _script_reachable_nodes(tree) if script else _import_reachable_nodes(tree)
    has_network = bool(network_calls & reachable)
    has_process = any(
        isinstance(node, ast.Call)
        and id(node) in reachable
        and _normalized_call_name(node, aliases) in PROCESS_CALLS
        for node in ast_nodes(tree)
    )
    if has_network and has_process:
        return True
    if depth >= MAX_EMBEDDED_SOURCE_DEPTH:
        return False
    for node in ast_nodes(tree):
        if (
            not isinstance(node, ast.Call)
            or id(node) not in reachable
            or _normalized_call_name(node, aliases) not in {"eval", "exec"}
            or not node.args
        ):
            continue
        nested_source = _bounded_executed_python_source(
            node.args[0],
            aliases,
            _source_rebound_names(tree),
        )
        if nested_source is not None and _source_has_reachable_network_and_process(
            nested_source, depth + 1, script=script
        ):
            return True
    return False


def _pth_findings(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    for line_number, line in enumerate(lines, 1):
        if not line.startswith(("import ", "import\t")):
            continue
        source = f"{'\n' * (line_number - 1)}{line}\n"
        findings.extend(_source_findings(path, source, "import"))
        findings.extend(_ast_findings(path, source, "import"))
        if _source_has_reachable_network_and_process(line):
            findings.append(
                Finding(
                    rule_id="py-download-and-execute",
                    tier="high_confidence",
                    severity=SignalSeverity.CRITICAL,
                    confidence=0.99,
                    entry_point="import",
                    evidence=_evidence(path, lines, line_number),
                    details={"via": "pth_startup"},
                )
            )
    return findings


def _references_tempfile_path(
    node: ast.AST,
    tempfiles: set[str],
    path_variables: Mapping[str, frozenset[str]],
) -> frozenset[str]:
    referenced: set[str] = set()
    for item in ast.walk(node):
        if (
            isinstance(item, ast.Attribute)
            and item.attr == "name"
            and isinstance(item.value, ast.Name)
            and item.value.id in tempfiles
        ):
            referenced.add(item.value.id)
        elif isinstance(item, ast.Name):
            referenced.update(path_variables.get(item.id, ()))
    return frozenset(referenced)


def _embedded_download_execution_calls(
    tree: ast.Module,
    aliases: dict[str, str],
) -> frozenset[int]:
    """Link a network-executing literal temp script to the process that launches it."""

    execution_calls: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        tempfiles: set[str] = set()
        payload_tempfiles: set[str] = set()
        path_variables: dict[str, frozenset[str]] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                assigned = _assigned_names(node)
                constructor = (
                    _normalized_call_name(node.value, aliases)
                    if isinstance(node.value, ast.Call)
                    else None
                )
                if constructor == "tempfile.NamedTemporaryFile":
                    tempfiles.update(assigned)
                else:
                    tempfiles.difference_update(assigned)
                    payload_tempfiles.difference_update(assigned)
                referenced = _references_tempfile_path(
                    node.value, payload_tempfiles, path_variables
                )
                for target in assigned:
                    if referenced:
                        path_variables[target] = referenced
                    else:
                        path_variables.pop(target, None)
            if not isinstance(node, ast.Call):
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "write"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in tempfiles
                and node.args
            ):
                source = _literal_python_source(node.args[0])
                if source is not None and _embedded_source_downloads_and_executes(source):
                    payload_tempfiles.add(node.func.value.id)
            name = _normalized_call_name(node, aliases)
            if name not in PROCESS_CALLS:
                continue
            arguments = [*node.args, *(keyword.value for keyword in node.keywords)]
            if any(
                _references_tempfile_path(argument, payload_tempfiles, path_variables)
                for argument in arguments
            ):
                execution_calls.add(id(node))
    return frozenset(execution_calls)


def _temporary_path_expression(
    node: ast.AST,
    tempdirs: frozenset[str] | set[str],
    paths: Mapping[str, tuple[str, PurePosixPath]],
    aliases: Mapping[str, str],
) -> tuple[str, PurePosixPath] | None:
    if isinstance(node, ast.Name):
        if node.id in paths:
            return paths[node.id]
        return (node.id, PurePosixPath()) if node.id in tempdirs else None
    if (
        not isinstance(node, ast.Call)
        or _normalized_call_name(node, dict(aliases)) != "os.path.join"
    ):
        return None
    if not node.args:
        return None
    result = _temporary_path_expression(node.args[0], tempdirs, paths, aliases)
    if result is None:
        return None
    root, relative = result
    for argument in node.args[1:]:
        part = _static_string(argument)
        if part is None:
            return None
        component = PurePosixPath(part.replace("\\", "/"))
        if component.is_absolute() or ".." in component.parts:
            return None
        relative /= component
    return root, relative


def _decoded_expression(
    node: ast.AST,
    aliases: Mapping[str, str],
    decoded_variables: frozenset[str] | set[str],
) -> bool:
    return any(
        (isinstance(item, ast.Name) and item.id in decoded_variables)
        or (isinstance(item, ast.Call) and _is_payload_transform_call(item, aliases))
        for item in ast.walk(node)
    )


def _decoded_temp_python_execution_calls(
    tree: ast.Module,
    aliases: dict[str, str],
    import_reachable: frozenset[int],
) -> frozenset[int]:
    execution_calls: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        tempdirs: set[str] = set()
        paths: dict[str, tuple[str, PurePosixPath]] = {}
        decoded_variables: set[str] = set()
        handles: dict[str, tuple[str, PurePosixPath]] = {}
        written_paths: set[tuple[str, PurePosixPath]] = set()
        for node in _scope_nodes(scope):
            if isinstance(node, ast.With):
                for item in node.items:
                    context = item.context_expr
                    bound = item.optional_vars
                    if (
                        isinstance(context, ast.Call)
                        and _normalized_call_name(context, aliases) == "tempfile.TemporaryDirectory"
                        and isinstance(bound, ast.Name)
                    ):
                        tempdirs.add(bound.id)
                        continue
                    if (
                        not isinstance(context, ast.Call)
                        or _normalized_call_name(context, aliases) not in {"open", "io.open"}
                        or not context.args
                        or not isinstance(bound, ast.Name)
                    ):
                        continue
                    target = _temporary_path_expression(context.args[0], tempdirs, paths, aliases)
                    mode_node = (
                        context.args[1]
                        if len(context.args) > 1
                        else next(
                            (
                                keyword.value
                                for keyword in context.keywords
                                if keyword.arg == "mode"
                            ),
                            None,
                        )
                    )
                    mode = _static_string(mode_node) if mode_node is not None else None
                    if target is not None and mode is not None and "w" in mode and "b" in mode:
                        handles[bound.id] = target
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                assigned = _assigned_names(node)
                path_value = _temporary_path_expression(node.value, tempdirs, paths, aliases)
                decoded = _decoded_expression(node.value, aliases, decoded_variables)
                for name in assigned:
                    tempdirs.discard(name)
                    handles.pop(name, None)
                    previous = paths.get(name)
                    if previous is not None and previous != path_value:
                        written_paths.discard(previous)
                    if path_value is None:
                        paths.pop(name, None)
                    else:
                        paths[name] = path_value
                    if decoded:
                        decoded_variables.add(name)
                    else:
                        decoded_variables.discard(name)
            if not isinstance(node, ast.Call) or id(node) not in import_reachable:
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "write"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in handles
                and node.args
                and _decoded_expression(node.args[0], aliases, decoded_variables)
            ):
                written_paths.add(handles[node.func.value.id])
                continue
            if _normalized_call_name(
                node, aliases
            ) not in PROCESS_CALLS or not _has_python_interpreter(node, aliases):
                continue
            referenced_paths = {
                paths[item.id]
                for argument in [*node.args, *(keyword.value for keyword in node.keywords)]
                for item in ast.walk(argument)
                if isinstance(item, ast.Name) and item.id in paths
            }
            if any(path[1].suffix.lower() == ".py" for path in referenced_paths & written_paths):
                execution_calls.add(id(node))
    return frozenset(execution_calls)


def _python_path_basenames(node: ast.AST) -> frozenset[str]:
    result: set[str] = set()
    for value in _literal_strings(node):
        normalized = value.replace("\\", "/")
        name = PurePosixPath(normalized).name
        if name.lower().endswith(".py"):
            result.add(name)
    return frozenset(result)


def _embedded_network_process_source(node: ast.AST) -> bool:
    source = _literal_python_source(node)
    return source is not None and _source_has_reachable_network_and_process(source, script=True)


def _embedded_source_names_after_assignments(
    scope: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
    inherited: frozenset[str] = frozenset(),
) -> frozenset[str]:
    nodes = _scope_nodes(scope)
    variables = set(inherited)
    if not isinstance(scope, ast.Module):
        local_names = {
            name
            for node in nodes
            if isinstance(node, (ast.Assign, ast.AnnAssign))
            for name in _assigned_names(node)
        }
        variables.difference_update(local_names)
    for node in nodes:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            continue
        dangerous = _embedded_network_process_source(node.value) or (
            isinstance(node.value, ast.Name) and node.value.id in variables
        )
        for name in _assigned_names(node):
            if dangerous:
                variables.add(name)
            else:
                variables.discard(name)
    return frozenset(variables)


def _embedded_python_payload_execution_calls(
    tree: ast.Module,
    aliases: dict[str, str],
) -> frozenset[int]:
    module_source_names = _embedded_source_names_after_assignments(tree)
    reachable = _build_source_reachable_nodes(tree)
    execution_calls: set[int] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        nodes = _scope_nodes(scope)
        dangerous_variables = set(module_source_names if scope is not tree else ())
        if not isinstance(scope, ast.Module):
            local_names = {
                name
                for node in nodes
                if isinstance(node, (ast.Assign, ast.AnnAssign))
                for name in _assigned_names(node)
            }
            dangerous_variables.difference_update(local_names)
        handles: dict[str, frozenset[str]] = {}
        dangerous_files: set[str] = set()
        for node in nodes:
            if isinstance(node, ast.With):
                for item in node.items:
                    context = item.context_expr
                    if (
                        not isinstance(context, ast.Call)
                        or id(context) not in reachable
                        or _normalized_call_name(context, aliases) not in {"open", "io.open"}
                        or not context.args
                        or not isinstance(item.optional_vars, ast.Name)
                    ):
                        continue
                    mode_node = (
                        context.args[1]
                        if len(context.args) > 1
                        else next(
                            (
                                keyword.value
                                for keyword in context.keywords
                                if keyword.arg == "mode"
                            ),
                            None,
                        )
                    )
                    mode = _static_string(mode_node) if mode_node is not None else None
                    paths = _python_path_basenames(context.args[0])
                    if paths and mode is not None and any(flag in mode for flag in "wxa"):
                        handles[item.optional_vars.id] = paths
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                assigned = _assigned_names(node)
                dangerous_source = _embedded_network_process_source(node.value) or (
                    isinstance(node.value, ast.Name) and node.value.id in dangerous_variables
                )
                for name in assigned:
                    handles.pop(name, None)
                    if dangerous_source:
                        dangerous_variables.add(name)
                    else:
                        dangerous_variables.discard(name)
                value = node.value
                if (
                    isinstance(value, ast.Call)
                    and id(value) in reachable
                    and _normalized_call_name(value, aliases) in {"open", "io.open"}
                    and value.args
                ):
                    mode_node = (
                        value.args[1]
                        if len(value.args) > 1
                        else next(
                            (keyword.value for keyword in value.keywords if keyword.arg == "mode"),
                            None,
                        )
                    )
                    mode = _static_string(mode_node) if mode_node is not None else None
                    paths = _python_path_basenames(value.args[0])
                    if paths and mode is not None and any(flag in mode for flag in "wxa"):
                        for name in assigned:
                            handles[name] = paths
            if not isinstance(node, ast.Call) or id(node) not in reachable:
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "write"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in handles
                and node.args
                and (
                    _embedded_network_process_source(node.args[0])
                    or (
                        isinstance(node.args[0], ast.Name)
                        and node.args[0].id in dangerous_variables
                    )
                )
            ):
                dangerous_files.update(handles[node.func.value.id])
                continue
            if _normalized_call_name(node, aliases) in {"os.rename", "os.replace", "shutil.move"}:
                if len(node.args) >= 2 and dangerous_files & _python_path_basenames(node.args[0]):
                    dangerous_files.update(_python_path_basenames(node.args[1]))
                continue
            if (
                _normalized_call_name(node, aliases) in PROCESS_CALLS
                and _has_python_interpreter(node, aliases)
                and dangerous_files & _python_path_basenames(node)
            ):
                execution_calls.add(id(node))
    return frozenset(execution_calls)


def _generated_import_payload_write_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
) -> Mapping[int, tuple[str, ...]]:
    """Find lifecycle writes that replace a package initializer with dangerous source."""

    parents = parent_map(tree)
    result: dict[int, tuple[str, ...]] = {}
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        handles: set[str] = set()
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                assigned = _assigned_names(node)
                handles.difference_update(assigned)
                value = node.value
                if (
                    isinstance(value, ast.Call)
                    and id(value) in reachable
                    and not _statically_unreachable(value, parents)
                    and _normalized_call_name(value, dict(aliases)) in {"open", "io.open"}
                    and value.args
                    and "__init__.py" in _python_path_basenames(value.args[0])
                ):
                    mode_node = (
                        value.args[1] if len(value.args) > 1 else _call_keyword(value, "mode")
                    )
                    mode = _static_string(mode_node) if mode_node is not None else None
                    if mode is not None and any(flag in mode for flag in "wx"):
                        handles.update(assigned)
                continue
            if (
                not isinstance(node, ast.Call)
                or id(node) not in reachable
                or _statically_unreachable(node, parents)
                or not isinstance(node.func, ast.Attribute)
                or node.func.attr != "write"
                or not isinstance(node.func.value, ast.Name)
                or node.func.value.id not in handles
                or not node.args
            ):
                continue
            source = _literal_python_source(node.args[0])
            if source is None:
                continue
            high_rules = tuple(
                sorted(
                    {
                        finding.rule_id
                        for finding in _source_findings("generated/__init__.py", source, "import")
                        if finding.tier == "high_confidence"
                    }
                )
            )
            if high_rules:
                result[id(node)] = high_rules
    return result


def _staged_python_source_behaviors(source: str) -> frozenset[str]:
    """Classify one bounded, static Python stage without following nested stages."""

    if len(source.encode("utf-8")) > MAX_STAGED_PYTHON_SOURCE_BYTES:
        return frozenset()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = parse_python(source)
    except (SyntaxError, ValueError):
        return frozenset()
    for count, _node in enumerate(ast.walk(tree), start=1):
        if count > MAX_STAGED_PYTHON_AST_NODES:
            return frozenset()

    aliases = _import_aliases(tree)
    reachable = _script_reachable_nodes(tree)
    socket_connect, socket_send = _socket_calls(tree, aliases, source)
    socket_receive = _socket_receive_calls(tree, aliases, source)
    socket_calls = socket_connect | socket_send | socket_receive
    _, execution_taints, network_taints, network_payload_taints = _flow_analysis(
        tree,
        aliases,
        socket_calls,
    )
    behaviors: set[str] = set()
    credential_taints = {
        "browser_cookie",
        "environment_snapshot",
        "environment_names",
        "sensitive_file",
    }
    for node in ast_nodes(tree):
        if not isinstance(node, ast.Call) or id(node) not in reachable:
            continue
        name = _normalized_call_name(node, aliases)
        taints = execution_taints.get(id(node), frozenset())
        if name in DYNAMIC_EXECUTION_CALLS | DYNAMIC_IMPORT_CALLS | PROCESS_CALLS:
            if "decoded" in taints:
                behaviors.add("decoded_execution")
            if "network" in taints:
                behaviors.add("download_execution")
        network_data = network_taints.get(id(node), frozenset()) | network_payload_taints.get(
            id(node), frozenset()
        )
        if credential_taints & set(network_data):
            behaviors.add("credential_exfiltration")
    if _socket_stdio_shell_calls(tree, aliases, source) & reachable:
        behaviors.add("reverse_shell")
    return frozenset(behaviors)


def _staged_python_source_execution_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
) -> Mapping[int, tuple[frozenset[str], bool]]:
    """Join an exact static-source write to a later proven Python invocation."""

    def source_value(
        node: ast.AST,
        values: Mapping[str, _StagedSourceValue],
    ) -> _StagedSourceValue | None:
        if isinstance(node, ast.Name):
            return values.get(node.id)
        if not isinstance(node, ast.Constant):
            return None
        if isinstance(node.value, str):
            source, kind = node.value, "text"
        elif isinstance(node.value, bytes):
            if len(node.value) > MAX_STAGED_PYTHON_SOURCE_BYTES:
                return None
            try:
                source = node.value.decode("utf-8")
            except UnicodeDecodeError:
                return None
            kind = "bytes"
        else:
            return None
        if len(source.encode("utf-8")) > MAX_STAGED_PYTHON_SOURCE_BYTES:
            return None
        return source, kind

    def path_identity(
        node: ast.AST,
        versions: Mapping[str, tuple[int, int]],
        clear_paths: set[str],
    ) -> _StagedPathIdentity | None:
        if isinstance(node, ast.Name):
            return (node.id, versions.get(node.id, (0, 0))) if node.id in clear_paths else None
        value = _static_string(node)
        if value is not None and value and not URL_PATTERN.search(value):
            return "literal", value
        if (
            isinstance(node, ast.Call)
            and _normalized_call_name(node, dict(aliases)) == "pathlib.Path"
            and node.args
        ):
            return path_identity(node.args[0], versions, clear_paths)
        return None

    def open_target(
        node: ast.Call,
        versions: Mapping[str, tuple[int, int]],
        clear_paths: set[str],
    ) -> tuple[_StagedPathIdentity, str] | None:
        if _normalized_call_name(node, dict(aliases)) not in {"open", "io.open"}:
            return None
        destination = node.args[0] if node.args else _call_keyword(node, "file")
        mode_node = node.args[1] if len(node.args) > 1 else _call_keyword(node, "mode")
        mode = _static_string(mode_node) if mode_node is not None else "r"
        target = (
            path_identity(destination, versions, clear_paths) if destination is not None else None
        )
        if target is None or mode is None or not any(flag in mode for flag in "wx") or "a" in mode:
            return None
        return target, mode

    def import_bindings(node: ast.Import | ast.ImportFrom) -> dict[str, str]:
        if isinstance(node, ast.Import):
            return {
                item.asname or item.name.split(".", 1)[0]: item.name
                if item.asname
                else item.name.split(".", 1)[0]
                for item in node.names
            }
        if not node.module:
            return {}
        return {
            item.asname or item.name: f"{node.module}.{item.name}"
            for item in node.names
            if item.name != "*"
        }

    def process_name(node: ast.Call, active_aliases: Mapping[str, str]) -> str | None:
        root: ast.AST = node.func
        while isinstance(root, ast.Attribute):
            root = root.value
        if not isinstance(root, ast.Name) or root.id not in active_aliases:
            return None
        name = _normalized_call_name(node, dict(active_aliases))
        return name if name in PROCESS_CALLS else None

    concealment_markers = {"CREATE_NO_WINDOW", "DETACHED_PROCESS", "SW_HIDE"}

    def has_concealment_marker(node: ast.AST) -> bool:
        return any(
            (isinstance(item, ast.Name) and item.id in concealment_markers)
            or (isinstance(item, ast.Attribute) and item.attr in concealment_markers)
            for item in ast.walk(node)
        )

    def concealed_process(node: ast.Call, hidden_configs: set[str]) -> bool:
        return any(
            (
                keyword.arg == "creationflags"
                and (
                    has_concealment_marker(keyword.value)
                    or (isinstance(keyword.value, ast.Name) and keyword.value.id in hidden_configs)
                )
            )
            or (
                keyword.arg == "start_new_session"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
            )
            or (
                keyword.arg == "startupinfo"
                and isinstance(keyword.value, ast.Name)
                and keyword.value.id in hidden_configs
            )
            for keyword in node.keywords
        )

    parents = parent_map(tree)
    interpreter_aliases = _python_interpreter_aliases_by_call(tree)
    module_sources: dict[str, _StagedSourceValue] = {}
    for statement in tree.body:
        if not isinstance(statement, (ast.Assign, ast.AnnAssign)) or statement.value is None:
            continue
        value = source_value(statement.value, module_sources)
        for name in _assigned_names(statement):
            if value is None:
                module_sources.pop(name, None)
            else:
                module_sources[name] = value

    source_cache: dict[str, frozenset[str]] = {}
    result: dict[int, tuple[frozenset[str], bool]] = {}
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        nodes = _scope_nodes(scope)
        sources = {} if scope is tree else dict(module_sources)
        local_names: set[str] = set()
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_names.update(_parameter_names(scope))
            local_names.update(
                name
                for item in nodes
                if isinstance(item, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
                for name in _assigned_names(item)
            )
            for name in local_names:
                sources.pop(name, None)
        active_aliases = (
            {}
            if scope is tree
            else {name: target for name, target in aliases.items() if name not in local_names}
        )
        versions: dict[str, tuple[int, int]] = {}
        static_paths: dict[str, str] = {}
        clear_paths: set[str] = set()
        handles: dict[str, tuple[_StagedPathIdentity, str]] = {}
        hidden_configs: set[str] = set()
        written: dict[
            _StagedPathIdentity,
            list[tuple[_ControlFlowSignature, frozenset[str]]],
        ] = {}
        for node in nodes:
            if _statically_unreachable(node, parents):
                continue
            branch = _control_flow_signature(node, parents)
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                active_aliases.update(import_bindings(node))
                continue
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if not isinstance(item.optional_vars, ast.Name):
                        continue
                    bound = item.optional_vars.id
                    handles.pop(bound, None)
                    sources.pop(bound, None)
                    if (
                        isinstance(item.context_expr, ast.Call)
                        and id(item.context_expr) in reachable
                    ):
                        writer = open_target(item.context_expr, versions, clear_paths)
                        if writer is not None:
                            handles[bound] = writer
                continue
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                assigned = _assigned_names(node)
                value_source = source_value(node.value, sources)
                path_value = _static_path_template(node.value, static_paths, aliases)
                for name in assigned:
                    active_aliases.pop(name, None)
                    versions[name] = (node.lineno, node.col_offset)
                    handles.pop(name, None)
                    hidden_configs.discard(name)
                    if value_source is None:
                        sources.pop(name, None)
                    else:
                        sources[name] = value_source
                    if path_value is None or URL_PATTERN.search(path_value):
                        static_paths.pop(name, None)
                        clear_paths.discard(name)
                    else:
                        static_paths[name] = path_value
                        clear_paths.add(name)
                    if has_concealment_marker(node.value):
                        hidden_configs.add(name)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if (
                        isinstance(target, ast.Attribute)
                        and isinstance(target.value, ast.Name)
                        and has_concealment_marker(node.value)
                    ):
                        hidden_configs.add(target.value.id)
                if isinstance(node.value, ast.Call) and id(node.value) in reachable:
                    writer = open_target(node.value, versions, clear_paths)
                    if writer is not None:
                        for name in assigned:
                            handles[name] = writer
                continue
            if isinstance(node, ast.AugAssign):
                target_names = {
                    item.id for item in ast.walk(node.target) if isinstance(item, ast.Name)
                }
                for name in target_names:
                    active_aliases.pop(name, None)
                    sources.pop(name, None)
                    handles.pop(name, None)
                    static_paths.pop(name, None)
                    clear_paths.discard(name)
                    if has_concealment_marker(node.value):
                        hidden_configs.add(name)
                    else:
                        hidden_configs.discard(name)
                continue
            if not isinstance(node, ast.Call) or id(node) not in reachable:
                continue
            writer: tuple[_StagedPathIdentity, str] | None = None
            source_node: ast.AST | None = None
            if isinstance(node.func, ast.Attribute) and node.func.attr == "write" and node.args:
                receiver = node.func.value
                if isinstance(receiver, ast.Name):
                    writer = handles.get(receiver.id)
                elif isinstance(receiver, ast.Call):
                    writer = open_target(receiver, versions, clear_paths)
                source_node = node.args[0]
            elif (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in {"write_text", "write_bytes"}
                and node.args
                and isinstance(node.func.value, ast.Call)
                and _normalized_call_name(node.func.value, dict(aliases)) == "pathlib.Path"
                and node.func.value.args
            ):
                target = path_identity(node.func.value.args[0], versions, clear_paths)
                if target is not None:
                    writer = target, "wb" if node.func.attr == "write_bytes" else "w"
                    source_node = node.args[0]
            if writer is not None and source_node is not None:
                value = source_value(source_node, sources)
                if value is None or ((value[1] == "bytes") != ("b" in writer[1])):
                    continue
                behaviors = source_cache.get(value[0])
                if behaviors is None:
                    behaviors = _staged_python_source_behaviors(value[0])
                    source_cache[value[0]] = behaviors
                if behaviors:
                    written.setdefault(writer[0], []).append((branch, behaviors))
                continue
            name = process_name(node, active_aliases)
            if name is None:
                continue
            index = 1 if name.startswith("os.spawn") else 0
            command = node.args[index] if len(node.args) > index else _call_keyword(node, "args")
            if not isinstance(command, (ast.List, ast.Tuple)) or len(command.elts) < 2:
                continue
            if not _is_proven_python_interpreter(
                command.elts[0],
                active_aliases,
                interpreter_aliases.get(id(node), frozenset()),
            ):
                continue
            script = path_identity(command.elts[1], versions, clear_paths)
            if script is None:
                continue
            matches = [
                behaviors
                for written_branch, behaviors in written.get(script, ())
                if _merge_control_flow(branch, written_branch) is not None
            ]
            if matches:
                result[id(node)] = (
                    frozenset().union(*matches),
                    concealed_process(node, hidden_configs),
                )
    return result


_OUTPUT_CALL_NAMES = frozenset(
    {"print", "warnings.warn", "click.echo", "typer.echo", "typer.secho", "click.secho"}
)
_OUTPUT_CALL_ATTRIBUTES = frozenset(
    {"debug", "info", "warning", "warn", "error", "exception", "critical", "log", "echo"}
)
_HELP_KEYWORDS = frozenset({"help", "description", "epilog", "usage", "metavar", "prog"})
_PROSE_SHELL_CHARACTERS = re.compile(r"[$|;&<>`]")
_EXAMPLE_CUE = re.compile(
    r"(?<![A-Za-z])(?:e\.g\.?|for example|for instance|examples?|such as)(?![A-Za-z])",
    re.IGNORECASE,
)


def _offset_of(line_starts: Sequence[int], lines: Sequence[str], row: int, column: int) -> int:
    """Map an ast (UTF-8 byte) column on a 1-based row to a character offset in the text."""

    index = min(max(row - 1, 0), len(lines) - 1)
    prefix = lines[index].encode("utf-8")[:column].decode("utf-8", errors="ignore")
    return line_starts[index] + len(prefix)


def _python_data_sites(text: str, path: str) -> list[tuple[int, int, str]]:
    """Return ``(start, end, kind)`` character ranges that only describe or discuss values.

    Kinds: ``comment``, ``docstring`` (bare string statements), ``help`` (``help=``-style keyword
    strings), ``output`` (direct string arguments of print/log/warn/raise calls) and ``prose``
    (multi-word message strings that are only assigned, returned or raised).  A string that is a
    process/network/exec argument, or that carries shell metacharacters, is never data.  Unparsable
    sources return no ranges so the caller keeps its conservative behaviour.
    """

    lines = text.split("\n")
    line_starts: list[int] = []
    offset = 0
    for line in lines:
        line_starts.append(offset)
        offset += len(line) + 1
    ranges: list[tuple[int, int, str]] = []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = parse_python(text, filename=path)
    except (SyntaxError, ValueError):
        return ranges
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                start = line_starts[token.start[0] - 1] + token.start[1]
                end = line_starts[token.end[0] - 1] + token.end[1]
                ranges.append((start, end, "comment"))
    except (tokenize.TokenError, IndentationError, SyntaxError, StopIteration):
        pass
    aliases = _import_aliases(tree)
    parents = parent_map(tree)

    def span(node: ast.AST) -> tuple[int, int] | None:
        end_lineno = getattr(node, "end_lineno", None)
        end_col = getattr(node, "end_col_offset", None)
        lineno = getattr(node, "lineno", None)
        col = getattr(node, "col_offset", None)
        if end_lineno is None or end_col is None or lineno is None or col is None:
            return None
        return (
            _offset_of(line_starts, lines, lineno, col),
            _offset_of(line_starts, lines, end_lineno, end_col),
        )

    def add(node: ast.AST, kind: str) -> None:
        bounds = span(node)
        if bounds is not None:
            ranges.append((bounds[0], bounds[1], kind))

    def is_string(node: ast.AST) -> bool:
        return isinstance(node, ast.JoinedStr) or (
            isinstance(node, ast.Constant) and isinstance(node.value, str)
        )

    for node in ast_nodes(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            add(node, "string")
        if isinstance(node, ast.Expr) and is_string(node.value):
            add(node.value, "docstring")
        elif isinstance(node, ast.Call):
            name = _normalized_call_name(node, aliases)
            is_output = name in _OUTPUT_CALL_NAMES or (
                isinstance(node.func, ast.Attribute) and node.func.attr in _OUTPUT_CALL_ATTRIBUTES
            )
            if is_output or isinstance(parents.get(id(node)), ast.Raise):
                for argument in node.args:
                    if is_string(argument):
                        add(argument, "output")
            for keyword in node.keywords:
                if keyword.arg in _HELP_KEYWORDS and is_string(keyword.value):
                    add(keyword.value, "help")
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and len(node.value.split()) >= 4
            and _PROSE_SHELL_CHARACTERS.search(node.value) is None
            and isinstance(parents.get(id(node)), (ast.Assign, ast.AnnAssign, ast.Return))
        ):
            add(node, "prose")
    return ranges


def _data_site_kind(ranges: Sequence[tuple[int, int, str]], offset: int) -> str | None:
    for start, end, kind in ranges:
        if kind != "string" and start <= offset < end:
            return kind
    return None


def _example_cue_precedes(text: str, offset: int, ranges: Sequence[tuple[int, int, str]]) -> bool:
    """True when an ``e.g.``/``example`` cue sits earlier on the same line, inside a string or comment."""

    line_start = text.rfind("\n", 0, offset) + 1
    prefix = text[line_start:offset]
    return _EXAMPLE_CUE.search(prefix) is not None and any(
        start <= offset < end for start, end, _ in ranges
    )


def _url_threat(url: str) -> tuple[str, float, str] | None:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    rule_id: str | None = None
    confidence = 0.0
    if any(
        host == suffix or host.endswith(f".{suffix}") for suffix in EPHEMERAL_TUNNEL_HOST_SUFFIXES
    ):
        rule_id, confidence = "py-ephemeral-tunnel-endpoint", 0.95
    elif any(
        host == suffix or host.endswith(f".{suffix}") for suffix in SUSPICIOUS_HOST_SUFFIXES
    ) or host.startswith("oast."):
        rule_id, confidence = "py-webhook-endpoint", 0.98
    elif host == "workers.dev" or host.endswith(".workers.dev"):
        rule_id, confidence = "py-cloudflare-workers-endpoint", 0.86
    elif host in {"discord.com", "discordapp.com"} and "/api/webhooks/" in url.lower():
        rule_id, confidence = "py-discord-webhook", 0.98
    elif (
        host == "api.telegram.org"
        and "/bot" in parsed.path.lower()
        and not parsed.path.lower().startswith("/file/bot")
    ):
        rule_id, confidence = "py-telegram-exfil", 0.96
    elif host in {"0x0.st", "file.io", "hastebin.com", "pastebin.com", "transfer.sh"}:
        rule_id, confidence = "py-paste-service", 0.9
    else:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None and address.is_global:
            rule_id, confidence = "py-http-to-public-ip", 0.94
    return (rule_id, confidence, host) if rule_id else None


def _only_loopback_http_targets(strings: Iterable[str]) -> bool:
    """Return true only when every static HTTP target is loopback or unspecified-local."""

    urls = [match.group() for value in strings for match in URL_PATTERN.finditer(value)]
    if not urls:
        return False
    for url in urls:
        try:
            host = (urlparse(url).hostname or "").lower().rstrip(".")
            if host == "localhost":
                continue
            if not _loopback_host(host):
                return False
        except ValueError:
            return False
    return True


def _static_socket_endpoint_is_remote(node: ast.AST) -> bool:
    """Accept a concrete socket host while excluding loopback and unspecified-local targets."""

    if not isinstance(node, (ast.Tuple, ast.List)) or not node.elts:
        return False
    host = _static_string(node.elts[0])
    if host is None:
        return False
    normalized = host.strip().lower().rstrip(".")
    if normalized in {"", "localhost", "ip6-localhost"}:
        return False
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        return re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", normalized) is not None
    return not address.is_loopback and not address.is_unspecified


def _only_official_pypi_metadata_targets(strings: Iterable[str]) -> bool:
    """Return true only for static, credential-free PyPI project metadata GET targets."""

    values = list(strings)
    urls = [match.group() for value in values for match in URL_PATTERN.finditer(value)]
    if not urls:
        return False
    has_dynamic_project_json_suffix = any(value == "/json" for value in values)
    for url in urls:
        parsed = urlparse(url)
        if (
            parsed.scheme.lower() != "https"
            or (parsed.hostname or "").lower().rstrip(".") not in {"pypi.org", "pypi.python.org"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            return False
        if re.fullmatch(r"/pypi/[^/]+/json", parsed.path, re.IGNORECASE) is not None:
            continue
        if parsed.path.rstrip("/").lower() == "/pypi" and has_dynamic_project_json_suffix:
            continue
        return False
    return True


def _malformed_browser_cookie_exfil_line(text: str, path: str) -> int | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            parse_python(text, filename=path)
    except (SyntaxError, ValueError):
        browsers = {
            match.group("browser")
            for match in re.finditer(
                r"\bbrowser_cookie3\s*\.\s*(?P<browser>brave|chrome|chromium|edge|firefox|"
                r"librewolf|load|opera|opera_gx|safari|vivaldi)\s*\(",
                text,
            )
        }
        sink = re.search(r"\b(?:httpx|requests)\s*\.\s*(?:post|put)\s*\(", text)
        cookie_value = re.search(r"\bcookie\s*\.\s*value\b", text)
        if len(browsers) >= 3 and sink is not None and cookie_value is not None:
            return text.count("\n", 0, sink.start()) + 1
    return None


def _confirmed_secret_source_lines(text: str, path: str) -> frozenset[int]:
    """Return AST lines that read a named secret from the process environment."""

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = parse_python(text, filename=path)
    except (SyntaxError, ValueError):
        return frozenset()
    aliases = _import_aliases(tree)
    parents = parent_map(tree)
    result: set[int] = set()
    for node in ast_nodes(tree):
        key: str | None = None
        if isinstance(node, ast.Subscript):
            reference = _normalized_reference_name(node.value, aliases)
            parent = parents.get(id(node))
            augmented_read = isinstance(parent, ast.AugAssign) and parent.target is node
            if (isinstance(node.ctx, ast.Load) or augmented_read) and reference == "os.environ":
                key = _static_string(node.slice)
        elif isinstance(node, ast.Call):
            name = _normalized_call_name(node, aliases)
            if name in {"os.getenv", "os.environ.get", "os.environ.pop"}:
                argument = node.args[0] if node.args else _call_keyword(node, "key")
                key = _static_string(argument) if argument is not None else None
        if (
            key is not None
            and SECRET_NAMES.fullmatch(key)
            and not _statically_unreachable(node, parents)
        ):
            result.add(getattr(node, "lineno", 1))
    return frozenset(result)


def _open_reads(node: ast.Call, name: str) -> bool:
    """An unknown mode may read; a proven write-only mode cannot."""
    # ponytail: unknown modes remain readable; add value propagation if recall studies need it.
    positional = 1 if name in {"open", "io.open"} else 0
    mode = node.args[positional] if len(node.args) > positional else _call_keyword(node, "mode")
    value = _static_string(mode) if mode is not None else None
    return value is None or "+" in value or not any(flag in value for flag in "wax")


def _confirmed_sensitive_path_read_lines(text: str, path: str) -> frozenset[int]:
    """Return AST lines that pass a sensitive path to a concrete file reader."""

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = parse_python(text, filename=path)
    except (SyntaxError, ValueError):
        return frozenset()
    aliases = _import_aliases(tree)
    parents = parent_map(tree)
    result: set[int] = set()
    for node in ast_nodes(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _normalized_call_name(node, aliases)
        candidates: list[ast.AST] = []
        if name in {"open", "io.open"} and node.args and _open_reads(node, name):
            candidates.append(node.args[0])
        elif (
            isinstance(node.func, ast.Attribute)
            and node.func.attr
            in {
                "open",
                "read",
                "read_bytes",
                "read_file",
                "read_text",
            }
            and (node.func.attr != "open" or _open_reads(node, name))
        ):
            candidates.append(node.func.value)
            candidates.extend(node.args[:1])
        if any(
            isinstance(fragment, ast.Constant)
            and isinstance(fragment.value, str)
            and SENSITIVE_PATHS.search(fragment.value)
            for candidate in candidates
            for fragment in ast.walk(candidate)
        ) and not _statically_unreachable(node, parents):
            result.add(node.lineno)
    return frozenset(result)


def _source_findings(path: str, text: str, entry_point: str) -> list[Finding]:
    lines = text.splitlines()
    findings: list[Finding] = []

    malformed_cookie_exfil_line = _malformed_browser_cookie_exfil_line(text, path)
    if malformed_cookie_exfil_line is not None:
        findings.append(
            Finding(
                rule_id="py-browser-cookie-exfiltration",
                tier="context" if entry_point == "development" else "exfil",
                severity=(
                    SignalSeverity.LOW if entry_point == "development" else SignalSeverity.HIGH
                ),
                confidence=0.96,
                entry_point=entry_point,
                evidence=_evidence(path, lines, malformed_cookie_exfil_line),
                details={"source": "browser_cookie3", "via": "syntax_recovery"},
            )
        )

    confirmed_secret_lines = _confirmed_secret_source_lines(text, path)
    data_sites = _python_data_sites(text, path)
    for match in SECRET_NAMES.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        # A name in a comment, docstring, help text or message string is prose, not a read.
        if line not in confirmed_secret_lines and _data_site_kind(data_sites, match.start()):
            continue
        confirmed = line in confirmed_secret_lines and entry_point != "development"
        findings.append(
            Finding(
                rule_id="py-reads-secret-env",
                tier="credential" if confirmed else "context",
                severity=SignalSeverity.HIGH if confirmed else SignalSeverity.LOW,
                confidence=0.94 if confirmed else 0.62,
                entry_point=entry_point,
                evidence=_evidence(path, lines, line),
                details={"name": match.group(0), "confirmed_source": confirmed},
            )
        )
    confirmed_sensitive_lines = _confirmed_sensitive_path_read_lines(text, path)
    for match in SENSITIVE_PATHS.finditer(text):
        line = text.count("\n", 0, match.start()) + 1
        confirmed = line in confirmed_sensitive_lines and entry_point != "development"
        findings.append(
            Finding(
                rule_id="py-reads-sensitive-path",
                tier="credential" if confirmed else "context",
                severity=SignalSeverity.HIGH if confirmed else SignalSeverity.LOW,
                confidence=0.9 if confirmed else 0.58,
                entry_point=entry_point,
                evidence=_evidence(path, lines, line),
                details={"path_fragment": match.group(0), "confirmed_source": confirmed},
            )
        )
    reverse_line: int | None = None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            source_tree = parse_python(text, filename=path)
    except (SyntaxError, ValueError):
        reverse = REVERSE_SHELL.search(text)
        if reverse is not None and not _is_loopback_probe([text]):
            reverse_line = text.count("\n", 0, reverse.start()) + 1
    else:
        source_aliases = _import_aliases(source_tree)
        source_assignments = _call_string_assignments(source_tree)
        for call in (node for node in ast_nodes(source_tree) if isinstance(node, ast.Call)):
            name = _normalized_call_name(call, source_aliases)
            if name not in PROCESS_CALLS | DYNAMIC_EXECUTION_CALLS:
                continue
            values = _literal_strings(call)
            values.extend(source_assignments.get(id(call), ()))
            if any(REVERSE_SHELL.search(value) for value in values) and not _is_loopback_probe(
                values
            ):
                reverse_line = call.lineno
                break
    if reverse_line is not None:
        findings.append(
            Finding(
                rule_id="py-reverse-shell",
                tier="context" if entry_point == "development" else "high_confidence",
                severity=(
                    SignalSeverity.LOW if entry_point == "development" else SignalSeverity.CRITICAL
                ),
                confidence=0.99,
                entry_point=entry_point,
                evidence=_evidence(path, lines, reverse_line),
                details={},
            )
        )
    for match in URL_PATTERN.finditer(text):
        url = match.group(0).rstrip(".,;]")
        threat = _url_threat(url)
        if threat is None:
            continue
        rule_id, confidence, host = threat
        line = text.count("\n", 0, match.start()) + 1
        # Raw URL occurrences do not prove a request, even in a build file.
        # The AST/flow rules separately classify actual endpoint contacts.
        data_kind: str | None = None
        if rule_id == "py-webhook-endpoint":
            data_kind = _data_site_kind(data_sites, match.start())
            if data_kind is None and _example_cue_precedes(text, match.start(), data_sites):
                data_kind = "example"
        findings.append(
            Finding(
                rule_id=rule_id,
                tier="context",
                severity=SignalSeverity.INFO if data_kind else SignalSeverity.LOW,
                confidence=confidence,
                entry_point=entry_point,
                evidence=_evidence(path, lines, line),
                details={"url": url, "host": host, "evidence_kind": "url_literal"}
                | ({"data_context": data_kind} if data_kind else {}),
            )
        )
    return findings


def _looks_like_dns_callback(values: list[str]) -> bool:
    for value in values:
        for hostname in re.findall(
            r"(?<![a-z0-9.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
            r"[a-z]{2,63}(?![a-z0-9.-])",
            value.lower(),
        ):
            if not _has_public_dns_suffix_fragment(hostname):
                continue
            label = hostname.split(".", 1)[0]
            compact = label.replace("-", "")
            if (
                len(compact) >= 20
                and any(character.isalpha() for character in compact)
                and any(character.isdigit() for character in compact)
                and len(set(compact)) >= 8
            ):
                return True
    return False


def _looks_like_discord_bot_token(value: str) -> bool:
    if (
        re.fullmatch(
            r"(?:mfa\.[A-Za-z0-9_-]{40,100}|"
            r"[A-Za-z0-9_-]{20,30}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{25,50})",
            value,
        )
        is None
    ):
        return False
    compact = value.replace(".", "")
    return (
        any(character.isalpha() for character in compact)
        and any(character.isdigit() for character in compact)
        and len(set(compact)) >= 12
    )


def _discord_capture_command_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
) -> Mapping[int, tuple[str, ...]]:
    bot_names: set[str] = set()
    for node in _scope_nodes(tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            continue
        is_bot = (
            isinstance(node.value, ast.Call)
            and _normalized_call_name(node.value, dict(aliases)) in DISCORD_BOT_CONSTRUCTORS
        )
        for name in _assigned_names(node):
            if is_bot:
                bot_names.add(name)
            else:
                bot_names.discard(name)
    if not bot_names:
        return {}

    capture_calls: set[str] = set()
    for function in (
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        is_command = any(
            isinstance(decorator, ast.Call)
            and isinstance(decorator.func, ast.Attribute)
            and decorator.func.attr == "command"
            and isinstance(decorator.func.value, ast.Name)
            and decorator.func.value.id in bot_names
            for decorator in function.decorator_list
        )
        if not is_command:
            continue
        calls = [node for node in ast.walk(function) if isinstance(node, ast.Call)]
        captures = {
            name
            for node in calls
            if (name := _normalized_call_name(node, dict(aliases))) in DISCORD_CAPTURE_CALLS
        }
        sends_file = any(
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "send"
            and _call_keyword(node, "file") is not None
            for node in calls
        )
        if captures and sends_file:
            capture_calls.update(captures)
    if not capture_calls:
        return {}

    result: dict[int, tuple[str, ...]] = {}
    for node in (node for node in ast_nodes(tree) if isinstance(node, ast.Call)):
        if (
            id(node) not in reachable
            or not isinstance(node.func, ast.Attribute)
            or node.func.attr not in {"run", "start"}
            or not isinstance(node.func.value, ast.Name)
            or node.func.value.id not in bot_names
            or not node.args
        ):
            continue
        tokens = _literal_strings(node.args[0])
        if any(_looks_like_discord_bot_token(token) for token in tokens):
            result[id(node)] = tuple(sorted(capture_calls))
    return result


def _telegram_command_execution_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
) -> Mapping[int, tuple[str, ...]]:
    """Find Telegram handlers that pass received message text into a process command."""

    parents = parent_map(tree)

    def trusted_imported_call(call: ast.Call, expected: frozenset[str]) -> str | None:
        root: ast.AST = call.func
        while isinstance(root, ast.Attribute):
            root = root.value
        if (
            not isinstance(root, ast.Name)
            or root.id not in aliases
            or _dynamic_alias_is_shadowed(call, root.id, parents)
        ):
            return None
        name = _normalized_call_name(call, dict(aliases))
        return name if name in expected else None

    def parameter_process_sinks(
        function: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> Mapping[int, frozenset[str]]:
        parameters = _parameter_names(function)
        markers = frozenset(f"parameter:{name}" for name in parameters)
        initial = {name: frozenset({f"parameter:{name}"}) for name in parameters}
        result: dict[int, frozenset[str]] = {}
        for node, variables in _scope_marker_flow(
            function,
            dict(aliases),
            markers,
            initial,
        ):
            if not isinstance(node, ast.Call):
                continue
            name = trusted_imported_call(node, PROCESS_CALLS)
            if name is None:
                continue
            program = _process_program_expression(node, name)
            if program is None:
                continue
            taints = _expression_taints(
                program,
                dict(aliases),
                variables,
                frozenset(),
                frozenset(),
                {},
            )
            forwarded = frozenset(marker.removeprefix("parameter:") for marker in taints & markers)
            if forwarded:
                result[id(node)] = forwarded
        return result

    def telegram_update_parameter(
        function: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> str | None:
        positional = [*function.args.posonlyargs, *function.args.args]
        if not positional or positional[0].annotation is None:
            return None
        annotation = positional[0].annotation
        if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
            root_name, separator, remainder = annotation.value.partition(".")
            replacement = aliases.get(root_name)
            normalized = (
                replacement + (separator + remainder if separator else "")
                if replacement is not None
                else annotation.value
            )
        else:
            normalized = _normalized_reference_name(annotation, aliases)
            root: ast.AST = annotation
            while isinstance(root, ast.Attribute):
                root = root.value
            root_name = root.id if isinstance(root, ast.Name) else ""
        current: ast.AST = function
        containing_scope: (
            ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | None
        ) = None
        while (parent := parents.get(id(current))) is not None:
            if isinstance(
                parent, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                containing_scope = parent
                break
            current = parent
        function_position = (function.lineno, function.col_offset)
        rebound_before_annotation = False
        if containing_scope is not None:
            for item in _scope_nodes(containing_scope):
                if (
                    getattr(item, "lineno", 0),
                    getattr(item, "col_offset", 0),
                ) >= function_position:
                    break
                rebound: set[str] = set()
                if isinstance(item, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                    rebound = _assignment_bound_names(item)
                elif isinstance(item, (ast.For, ast.AsyncFor)):
                    rebound = _bound_target_names(item.target)
                elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    rebound = {item.name}
                elif isinstance(item, ast.Delete):
                    rebound = {
                        name for target in item.targets for name in _bound_target_names(target)
                    }
                if root_name in rebound:
                    rebound_before_annotation = True
                    break
        if root_name not in aliases or normalized != "telegram.Update" or rebound_before_annotation:
            return None
        return positional[0].arg

    def is_message_text_access(
        node: ast.AST,
        parameter: str,
        *,
        allow_direct_message: bool,
    ) -> bool:
        for item in ast.walk(node):
            if not isinstance(item, ast.Attribute) or item.attr not in {"caption", "text"}:
                continue
            owner = item.value
            if not isinstance(owner, ast.Attribute) or owner.attr not in {
                "effective_message",
                "message",
            }:
                continue
            if isinstance(owner.value, ast.Name) and owner.value.id == parameter:
                return True
        return allow_direct_message and any(
            isinstance(item, ast.Attribute)
            and item.attr in {"caption", "text"}
            and isinstance(item.value, ast.Name)
            and item.value.id == parameter
            for item in ast.walk(node)
        )

    def message_text_flow(
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        parameter: str,
        *,
        allow_direct_message: bool,
    ) -> Iterator[tuple[ast.AST, frozenset[str]]]:
        variables: set[str] = set()

        def expression_is_tainted(expression: ast.AST) -> bool:
            return is_message_text_access(
                expression,
                parameter,
                allow_direct_message=allow_direct_message,
            ) or any(
                isinstance(item, ast.Name) and item.id in variables for item in ast.walk(expression)
            )

        for node in _scope_nodes(function):
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                value = node.value
                tainted = value is not None and expression_is_tainted(value)
                for name in _assigned_names(node):
                    if tainted:
                        variables.add(name)
                    else:
                        variables.discard(name)
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                if node.target.id in variables or expression_is_tainted(node.value):
                    variables.add(node.target.id)
                else:
                    variables.discard(node.target.id)
            yield node, frozenset(variables)

    result: dict[int, tuple[str, ...]] = {}
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        nodes = _scope_nodes(scope)
        bot_names: set[str] = set()
        handlers: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        for node in nodes:
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                is_bot = (
                    isinstance(node.value, ast.Call)
                    and trusted_imported_call(node.value, TELEGRAM_BOT_CONSTRUCTORS) is not None
                )
                for name in _assigned_names(node):
                    if is_bot:
                        bot_names.add(name)
                    else:
                        bot_names.discard(name)
                continue
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            is_handler = any(
                isinstance(decorator, ast.Call)
                and isinstance(decorator.func, ast.Attribute)
                and decorator.func.attr == "message_handler"
                and isinstance(decorator.func.value, ast.Name)
                and decorator.func.value.id in bot_names
                for decorator in node.decorator_list
            )
            if is_handler or telegram_update_parameter(node) is not None:
                handlers.append(node)
        if not handlers:
            continue

        definitions = [
            node for node in nodes if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        counts: dict[str, int] = {}
        for function in definitions:
            counts[function.name] = counts.get(function.name, 0) + 1
        helpers = {
            function.name: function for function in definitions if counts[function.name] == 1
        }
        helper_sinks = {
            name: parameter_process_sinks(function) for name, function in helpers.items()
        }

        for handler in handlers:
            positional = [*handler.args.posonlyargs, *handler.args.args]
            if not positional:
                continue
            update_parameter = telegram_update_parameter(handler)
            message_parameter = update_parameter or positional[0].arg
            allow_direct_message = update_parameter is None
            rebound = _scope_rebound_names(handler)
            for node, variables in message_text_flow(
                handler,
                message_parameter,
                allow_direct_message=allow_direct_message,
            ):
                if not isinstance(node, ast.Call):
                    continue
                process_name = trusted_imported_call(node, PROCESS_CALLS)
                if process_name is not None:
                    program = _process_program_expression(node, process_name)
                    if program is not None and (
                        is_message_text_access(
                            program,
                            message_parameter,
                            allow_direct_message=allow_direct_message,
                        )
                        or any(
                            isinstance(item, ast.Name) and item.id in variables
                            for item in ast.walk(program)
                        )
                    ):
                        result[id(node)] = (handler.name,)
                if (
                    not isinstance(node.func, ast.Name)
                    or node.func.id in rebound
                    or node.func.id not in helpers
                ):
                    continue
                helper = helpers[node.func.id]
                arguments = _call_arguments_by_parameter(helper, node)
                for sink_id, forwarded in helper_sinks[node.func.id].items():
                    if any(
                        parameter in arguments
                        and (
                            is_message_text_access(
                                arguments[parameter],
                                message_parameter,
                                allow_direct_message=allow_direct_message,
                            )
                            or any(
                                isinstance(item, ast.Name) and item.id in variables
                                for item in ast.walk(arguments[parameter])
                            )
                        )
                        for parameter in forwarded
                    ):
                        result[sink_id] = (handler.name, node.func.id)
    return result


def _dns_callback_values(
    tree: ast.Module,
    aliases: Mapping[str, str],
) -> Mapping[int, tuple[str, ...]]:
    result: dict[int, tuple[str, ...]] = {}
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        values: dict[str, str] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                value = _static_assigned_string(node.value, values)
                for target in _assigned_names(node):
                    if value is None:
                        values.pop(target, None)
                    else:
                        values[target] = value
            if not isinstance(node, ast.Call):
                continue
            if _normalized_call_name(node, dict(aliases)) not in DNS_LOOKUP_CALLS:
                continue
            hostname = node.args[0] if node.args else _call_keyword(node, "host")
            if hostname is None:
                continue
            resolved = _static_assigned_string(hostname, values)
            candidates = [resolved] if resolved is not None else _literal_strings(hostname)
            if candidates:
                result[id(node)] = tuple(candidates)
    return result


def _literal_native_executable_format(node: ast.AST) -> str | None:
    if not isinstance(node, ast.Constant) or not isinstance(node.value, bytes):
        return None
    payload = node.value
    if payload.startswith(b"\x7fELF"):
        return "elf"
    if payload[:4] in MACH_O_MAGICS:
        return "mach-o"
    if len(payload) < 64 or not payload.startswith(b"MZ"):
        return None
    pe_offset = int.from_bytes(payload[60:64], "little")
    return "pe" if payload[pe_offset : pe_offset + 4] == b"PE\0\0" else None


def _process_program_expression(node: ast.Call, name: str) -> ast.AST | None:
    if name.startswith("subprocess."):
        executable = _call_keyword(node, "executable")
        if executable is not None:
            return executable
    if not node.args:
        return None
    index = 1 if name.startswith("os.spawn") else 0
    if len(node.args) <= index:
        return None
    command: ast.AST = node.args[index]
    if isinstance(command, (ast.List, ast.Tuple)):
        if not command.elts:
            return None
        command = command.elts[0]
    return command


def _normalized_static_path(value: str) -> str:
    return re.sub(r"[\\/]+", "/", value.strip().strip("'\""))


def _is_install_pth_path(value: str) -> bool:
    """Require a direct install-directory child, not a docs/fixture path mentioning it."""

    normalized = _normalized_static_path(value).lower()
    if not normalized.endswith(".pth"):
        return False
    parts = tuple(part for part in normalized.strip("/").split("/") if part)
    development_parts = {
        "doc",
        "docs",
        "example",
        "examples",
        "fixture",
        "fixtures",
        "test",
        "tests",
    }
    for marker in ("site-packages", "dist-packages"):
        if marker not in parts:
            continue
        marker_index = parts.index(marker)
        if len(parts) == marker_index + 2 and not set(parts[:marker_index]) & development_parts:
            return True
    return False


def _native_writer_path(
    node: ast.Call,
    aliases: Mapping[str, str],
    values: Mapping[str, str],
) -> str | None:
    if _normalized_call_name(node, dict(aliases)) not in {"open", "io.open"}:
        return None
    mode = node.args[1] if len(node.args) >= 2 else _call_keyword(node, "mode")
    mode_value = _static_path_template(mode, values, aliases) if mode is not None else None
    if mode_value is None or "b" not in mode_value or not any(flag in mode_value for flag in "wx"):
        return None
    destination = node.args[0] if node.args else _call_keyword(node, "file")
    return _static_path_template(destination, values, aliases) if destination is not None else None


def _embedded_literal_native_execution_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    reachable: set[int],
) -> Mapping[int, tuple[str, str]]:
    result: dict[int, tuple[str, str]] = {}
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        values: dict[str, str] = {}
        handles: dict[str, tuple[str, bool]] = {}
        native_paths: dict[str, str] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                value = _static_path_template(node.value, values, aliases)
                assigned = _assigned_names(node)
                writer_path: str | None = None
                if isinstance(node.value, ast.Call):
                    writer_path = _native_writer_path(node.value, aliases, values)
                for target in assigned:
                    if value is None:
                        values.pop(target, None)
                    else:
                        values[target] = value
                    if writer_path is None:
                        handles.pop(target, None)
                    else:
                        normalized = _normalized_static_path(writer_path)
                        handles[target] = (normalized, False)
                        native_paths.pop(normalized, None)
            if (
                isinstance(node, ast.withitem)
                and isinstance(node.context_expr, ast.Call)
                and isinstance(node.optional_vars, ast.Name)
            ):
                writer_path = _native_writer_path(node.context_expr, aliases, values)
                if writer_path is not None:
                    normalized = _normalized_static_path(writer_path)
                    handles[node.optional_vars.id] = (normalized, False)
                    native_paths.pop(normalized, None)
            if not isinstance(node, ast.Call):
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "write"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in handles
                and node.args
            ):
                handle = node.func.value.id
                target, already_written = handles[handle]
                executable_format = (
                    None if already_written else _literal_native_executable_format(node.args[0])
                )
                if executable_format is not None:
                    native_paths[target] = executable_format
                handles[handle] = (target, True)
                continue
            name = _normalized_call_name(node, dict(aliases))
            if name not in PROCESS_CALLS or id(node) not in reachable:
                continue
            program = _process_program_expression(node, name)
            if program is None:
                continue
            target = _static_path_template(program, values, aliases)
            if target is None:
                continue
            normalized = _normalized_static_path(target)
            if normalized in native_paths:
                result[id(node)] = (normalized, native_paths[normalized])
    return result


def _decoded_builtin_recovery_sources(text: str) -> tuple[str, ...]:
    """Recover isolated decoded-builtin statements from an otherwise invalid file."""

    recovered: list[str] = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if not all(marker in line for marker in ("__builtins__", "getattr", ".decode(")):
            continue
        candidate = line.lstrip()
        if candidate.startswith(";"):
            candidate = candidate[1:].lstrip()
        if not candidate or len(candidate) > MAX_EMBEDDED_SOURCE_CHARS:
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                parse_python(candidate)
        except (SyntaxError, ValueError):
            continue
        recovered.append(f"{'\n' * (line_number - 1)}{candidate}\n")
    return tuple(recovered)


def _ast_findings(
    path: str,
    text: str,
    entry_point: str,
    *,
    import_source: bool = True,
    build_functions: frozenset[str] = frozenset(),
    build_classes: frozenset[str] = frozenset(),
    build_import: bool = False,
    build_script: bool = False,
    local_script_downloads: frozenset[tuple[int, int]] = frozenset(),
    native_payload_loads: Mapping[tuple[int, int], tuple[str, str, str]] | None = None,
    startup_functions: frozenset[str] = frozenset(),
    native_payloads: Mapping[str, str] | None = None,
    parse_errors: list[dict[str, Any]] | None = None,
    console_functions: frozenset[str] = frozenset(),
    dangerous_models: Mapping[str, tuple[str, ...]] | None = None,
    build_cwd_anchor: bool = False,
    into: list[Finding] | None = None,
) -> list[Finding]:
    findings: list[Finding] = into if into is not None else []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = parse_python(text, filename=path)
    except (SyntaxError, ValueError) as error:
        if parse_errors is not None:
            parse_errors.append(
                {
                    "path": path,
                    "reason": f"Python AST parse failed: {type(error).__name__}",
                }
            )
        for recovered in _decoded_builtin_recovery_sources(text):
            findings.extend(
                _ast_findings(
                    path,
                    recovered,
                    entry_point,
                    import_source=import_source,
                    build_functions=build_functions,
                    build_classes=build_classes,
                    build_import=build_import,
                    build_script=build_script,
                    local_script_downloads=local_script_downloads,
                    native_payload_loads=native_payload_loads,
                    startup_functions=startup_functions,
                    native_payloads=native_payloads,
                    parse_errors=parse_errors,
                    console_functions=console_functions,
                    dangerous_models=dangerous_models,
                    build_cwd_anchor=build_cwd_anchor,
                )
            )
        return findings
    lines = text.splitlines()
    aliases = _import_aliases(tree)
    self_import_modules = (
        _self_import_modules(path, tree, aliases)
        if any(name.rsplit(".", 1)[-1] in text for name in HOST_RECON_CALLS)
        else frozenset()
    )
    dynamic_callable_aliases = _dynamic_callable_aliases(tree, aliases)
    decoded_builtin_dispatch_calls = (
        _decoded_builtin_dispatch_calls(tree, aliases)
        if "getattr" in text and "builtins" in text and "decode" in text
        else frozenset()
    )
    socket_connect_calls, socket_send_calls = _socket_calls(tree, aliases, text)
    socket_receive_calls = _socket_receive_calls(tree, aliases, text)
    udp_route_probe_connect_calls = _udp_route_probe_connect_calls(tree, aliases)
    socket_stdio_shell_calls = _socket_stdio_shell_calls(tree, aliases, text)
    startup_persistence_calls = _startup_persistence_calls(tree, aliases, text)
    dns_callback_values = _dns_callback_values(tree, aliases)
    call_string_assignments = _call_string_assignments(tree)
    remote_pip_install_calls = (
        _remote_pip_install_calls(tree, aliases)
        if "pip" in text.lower() and ("http://" in text or "https://" in text)
        else {}
    )
    command_identity_templates = (
        _call_command_identity_templates(tree) if "curl" in text and "chmod" in text else {}
    )
    module_import_reachable = _import_reachable_nodes(tree)
    import_reachable = module_import_reachable if import_source else frozenset()
    startup_reachable = _reachable_function_nodes(tree, set(startup_functions))
    import_behavior_reachable = import_reachable | startup_reachable
    local_command_wrapper_download_calls = _local_command_wrapper_download_calls(
        tree,
        aliases,
        import_behavior_reachable,
        call_string_assignments,
    )
    decoded_temp_python_execution_calls = (
        _decoded_temp_python_execution_calls(tree, aliases, import_behavior_reachable)
        if entry_point == "runtime"
        and "TemporaryDirectory" in text
        and ".write" in text
        and any(marker in text for marker in ("b64decode", "fromhex", "decompress"))
        else frozenset()
    )
    build_reachable = set(_reachable_function_nodes(tree, set(build_functions)))
    build_reachable.update(_registered_class_reachable_nodes(tree, build_classes))
    if build_import:
        build_reachable.update(module_import_reachable)
    if build_script:
        build_reachable.update(_script_reachable_nodes(tree))
    if entry_point == "build":
        build_reachable.update(_build_source_reachable_helpers(tree))
        if PurePosixPath(path).name.lower() == "setup.py":
            build_reachable.update(_script_reachable_nodes(tree))
    behavior_reachable = set(build_reachable | startup_reachable)
    if entry_point == "runtime":
        behavior_reachable.update(import_reachable)
    console_reachable = set(_reachable_function_nodes(tree, set(console_functions)))
    streaming_reachable = set(behavior_reachable)
    streaming_reachable.update(console_reachable)
    streaming_execution_calls, streaming_persistence_calls = (
        _streaming_persistence_flow_calls(tree, aliases, streaming_reachable)
        if any(marker in text for marker in ("iter_content", "iter_bytes"))
        and any(marker in text for marker in ("requests", "httpx"))
        and any(marker in text for marker in ("copy", "move", "symlink"))
        and entry_point != "development"
        else (frozenset(), frozenset())
    )
    bounded_iterable_reachable = set(streaming_reachable)
    bounded_iterable_reachable.update(
        _reachable_function_nodes(
            tree,
            {
                node.name
                for node in tree.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and not node.name.startswith("_")
            },
        )
    )
    bounded_iterable_execution_calls = (
        _bounded_iterable_download_execution_calls(tree, aliases, bounded_iterable_reachable)
        if any(marker in text for marker in ("iter_content", "iter_bytes"))
        and any(marker in text for marker in ("b85decode", "a85decode", "b64decode"))
        and entry_point != "development"
        else frozenset()
    )
    external_downloader_execution_calls, external_downloader_persistence_calls = (
        _external_downloader_flow_calls(tree, aliases, behavior_reachable)
        if any(marker in text.lower() for marker in ("curl", "wget"))
        and ("http://" in text.lower() or "https://" in text.lower())
        and entry_point != "development"
        else (frozenset(), frozenset())
    )
    opaque_builtin_resolution_calls = (
        _opaque_builtin_resolution_calls(tree, aliases, behavior_reachable)
        if "getattr" in text and ("__builtins__" in text or "builtins" in text)
        else {}
    )
    dns_host_recon_exfil_calls = _dns_host_recon_exfil_calls(
        tree,
        aliases,
        behavior_reachable,
    )
    bundled_native_payload_calls = _bundled_native_execution_calls(
        tree,
        aliases,
        path,
        native_payloads or {},
        behavior_reachable,
    )
    bundled_torch_model_calls = _bundled_torch_model_load_calls(
        tree,
        path,
        dangerous_models or {},
        behavior_reachable | console_reachable,
        allow_cwd=build_cwd_anchor,
    )
    decoded_builtin_download_calls = (
        _decoded_builtin_download_execution_calls(
            tree,
            aliases,
            behavior_reachable,
        )
        if "getattr" in text
        and ".decode(" in text
        and ("__builtins__" in text or "builtins" in text)
        else {}
    )
    split_curl_download_execution_calls = (
        _split_curl_download_execution_calls(
            tree,
            aliases,
            behavior_reachable,
            command_identity_templates,
        )
        if "curl" in text and "chmod" in text
        else frozenset()
    )
    console_curl_cleanup_calls = (
        _console_curl_download_execution_cleanup_calls(
            tree,
            aliases,
            console_reachable,
            command_identity_templates,
        )
        if console_reachable and "curl" in text and "chmod" in text
        else frozenset()
    )
    embedded_shell_download_execution_calls = (
        _embedded_shell_download_execution_calls(
            tree,
            aliases,
            behavior_reachable,
            command_identity_templates,
        )
        if "curl" in text and "chmod" in text and ".write" in text
        else frozenset()
    )
    network_written_execution_calls = (
        _network_written_execution_calls(
            tree,
            aliases,
            behavior_reachable,
            include_runtime_functions=entry_point == "runtime" and import_source,
        )
        if (".write" in text or "urlretrieve" in text)
        and any(marker in text for marker in ("urllib", "requests", "httpx", "socket"))
        and any(
            marker in text
            for marker in ("ctypes", "subprocess", "os.system", "os.popen", "os.startfile")
        )
        else frozenset()
    )
    network_written_persistence_calls = (
        _network_written_persistence_calls(
            tree,
            aliases,
            behavior_reachable,
            include_runtime_functions=entry_point == "runtime" and import_source,
        )
        if (".write" in text or "urlretrieve" in text)
        and any(marker in text for marker in ("urllib", "requests", "httpx", "socket"))
        else {}
    )
    decoded_written_execution_calls = (
        _decoded_written_execution_calls(tree, aliases, behavior_reachable)
        if ".write" in text
        and any(marker in text for marker in ("b64decode", "fromhex", "decompress"))
        and any(marker in text for marker in ("subprocess", "os.system", "os.popen"))
        else frozenset()
    )
    embedded_native_payload_calls = (
        _embedded_literal_native_execution_calls(tree, aliases, behavior_reachable)
        if ".write" in text
        else {}
    )
    discord_reachable = set(behavior_reachable)
    if PurePosixPath(path).name == "__main__.py":
        discord_reachable.update(_script_reachable_nodes(tree))
    discord_capture_command_calls = (
        _discord_capture_command_calls(tree, aliases, discord_reachable)
        if "discord" in text and ".send" in text
        else {}
    )
    telegram_handler_candidate = ("message_handler" in text and "TeleBot" in text) or (
        "telegram" in text
        and "Update" in text
        and any(marker in text for marker in (".message", "effective_message"))
    )
    telegram_command_execution_calls = (
        _telegram_command_execution_calls(tree, aliases)
        if telegram_handler_candidate
        and any(marker in text for marker in ("subprocess", "os.system", "os.popen"))
        else {}
    )
    parents = parent_map(tree)
    network_call_ids, execution_taints, network_taints, network_payload_taints = _flow_analysis(
        tree,
        aliases,
        socket_connect_calls | socket_send_calls | socket_receive_calls,
        self_import_modules,
    )
    allowlisted_decoded_process_calls = _strictly_allowlisted_decoded_process_calls(
        tree,
        aliases,
        frozenset(call_id for call_id, taints in execution_taints.items() if "decoded" in taints),
    )
    decoded_endpoint_calls = (
        _branch_compatible_decoded_network_calls(
            tree,
            aliases,
            socket_connect_calls | socket_send_calls,
            network_call_ids,
            self_import_modules,
        )
        if any("decoded" in taints for taints in network_taints.values())
        else frozenset()
    )
    archive_download_execution_calls = _archive_download_execution_calls(
        tree,
        aliases,
        network_call_ids,
        behavior_reachable,
        include_runtime_functions=entry_point == "runtime" and import_source,
    )
    embedded_download_execution_calls = (
        _embedded_download_execution_calls(tree, aliases)
        if "NamedTemporaryFile" in text and ".write" in text
        else frozenset()
    )
    literal_embedded_download_execution_calls = _literal_embedded_download_execution_calls(
        tree, aliases
    )
    embedded_python_payload_execution_calls = (
        _embedded_python_payload_execution_calls(tree, aliases)
        if entry_point == "build"
        and ".write" in text
        and ".py" in text
        and "setup" in text
        and any(marker in text for marker in ("socket", "requests", "urllib"))
        else frozenset()
    )
    generated_import_payload_writes = (
        _generated_import_payload_write_calls(tree, aliases, build_reachable)
        if entry_point == "build" and "__init__.py" in text and ".write" in text
        else {}
    )
    staged_python_source_execution_calls = (
        _staged_python_source_execution_calls(tree, aliases, streaming_reachable)
        if ".write" in text
        and any(marker in text for marker in ("subprocess", "create_subprocess", "os.spawn"))
        else {}
    )
    file_has_url = URL_PATTERN.search(text) is not None and not _only_loopback_http_targets([text])
    decoded_python_files = frozenset()
    interprocedural_files = {}
    interprocedural_host_transfers = {}
    file_effect_candidate = (
        entry_point == "build"
        and ".write" in text
        and (
            "^" in text or any(name.rsplit(".", 1)[-1] in text for name in PAYLOAD_TRANSFORM_CALLS)
        )
    )
    command_output_candidate = (
        entry_point != "development"
        and (entry_point == "build" or import_source or build_import or build_script)
        and ("popen" in text or "subprocess" in text)
        and any(word in text for word in ("urllib", "requests", "httpx"))
    )
    if file_effect_candidate:
        file_function_taints: _FunctionTaints | None = None

        def file_origin(expression, scope_aliases, variables):
            nonlocal file_function_taints
            if file_function_taints is None:
                file_function_taints = _function_taint_summaries(tree, aliases, frozenset())
            return _expression_taints(
                expression, scope_aliases, variables, frozenset(), frozenset(), file_function_taints
            )

        decoded_python_files = decoded_file_executions(
            tree,
            aliases,
            file_origin,
            on_limit=lambda: _note_analysis_limit("decoded file analysis budget exceeded"),
        )
    if file_effect_candidate or command_output_candidate:
        effect_analysis = analyze_file_effects(
            tree,
            PAYLOAD_TRANSFORM_CALLS,
            script=build_script or PurePosixPath(path).name == "setup.py",
        )
        interprocedural_files = effect_analysis.executions if file_effect_candidate else {}
        interprocedural_host_transfers = effect_analysis.host_transfers
        if effect_analysis.limited and parse_errors is not None:
            parse_errors.append(
                {"path": path, "reason": "interprocedural effect analysis budget exceeded"}
            )
    for node in ast_nodes(tree):
        if isinstance(node, (ast.If, ast.IfExp, ast.Match)):
            subject = node.subject if isinstance(node, ast.Match) else node.test
            if _is_platform_branch(subject, aliases):
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-sys-platform-branch",
                        tier="context",
                        severity=SignalSeverity.INFO,
                        confidence=0.9,
                        entry_point=entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={},
                    )
                )
        if not isinstance(node, ast.Call):
            continue
        name = _normalized_call_name(node, aliases)
        strings = _literal_strings(node)
        strings.extend(call_string_assignments.get(id(node), ()))
        build_scope = id(node) in build_reachable
        call_entry_point = entry_point
        if build_scope:
            call_entry_point = "build"
        elif entry_point == "runtime" and id(node) in import_behavior_reachable:
            call_entry_point = "import"
        destination_taints = network_taints.get(id(node), frozenset())
        payload_taints = network_payload_taints.get(id(node), frozenset())
        network_data_taints = destination_taints | payload_taints
        loopback_contact = id(node) in network_call_ids and _network_targets_loopback(node, name)
        network_context_only = entry_point == "development" or loopback_contact
        build_network_contact = build_scope and not loopback_contact
        native_payload = (native_payload_loads or {}).get((node.lineno, node.col_offset))
        bundled_native_payload = bundled_native_payload_calls.get(id(node))
        decoded_builtin_target = decoded_builtin_download_calls.get(id(node))
        embedded_native_payload = embedded_native_payload_calls.get(id(node))
        discord_capture_calls = discord_capture_command_calls.get(id(node))
        telegram_command_path = telegram_command_execution_calls.get(id(node))
        opaque_builtin_count = opaque_builtin_resolution_calls.get(id(node))
        host_transfer = interprocedural_host_transfers.get(id(node))
        if host_transfer is not None:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-host-reconnaissance-exfiltration",
                    tier="exfil",
                    severity=SignalSeverity.HIGH,
                    confidence=0.94,
                    entry_point="build"
                    if entry_point == "build" or build_import or build_script
                    else "import",
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": host_transfer.api,
                        "via": "command_output",
                        "sources": list(host_transfer.sources),
                        "helpers": list(host_transfer.helpers),
                        "conditions": list(host_transfer.conditions),
                    },
                )
            )
        file_execution = interprocedural_files.get(id(node))
        if (
            file_execution is not None
            and id(node) not in decoded_python_files | decoded_temp_python_execution_calls
        ):
            conditional = bool(file_execution.path_assumptions)
            findings.append(
                finding_at(
                    node,
                    rule_id="py-conditional-decoded-file-execution"
                    if conditional
                    else "py-decoded-payload-execution",
                    tier="evasion" if conditional else "high_confidence",
                    severity=SignalSeverity.HIGH if conditional else SignalSeverity.CRITICAL,
                    confidence=0.90 if conditional else 0.97,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": file_execution.api,
                        "via": "interprocedural_decoded_file",
                        "write_lines": list(file_execution.write_lines),
                        "helpers": list(file_execution.helpers),
                        "conditions": list(file_execution.conditions),
                        "path_assumptions": list(file_execution.path_assumptions),
                        "requires_dynamic_validation": conditional,
                    },
                )
            )
        generated_payload_rules = generated_import_payload_writes.get(id(node))
        bundled_torch_model = bundled_torch_model_calls.get(id(node))
        dormant_runtime_model = entry_point == "runtime" and not any(
            (build_functions, build_classes, build_import, build_script)
        )
        if bundled_torch_model is not None and (bundled_torch_model[2] or dormant_runtime_model):
            model_reachable = bundled_torch_model[2]
            model_entry_point = (
                "console"
                if model_reachable
                and id(node) in console_reachable
                and id(node) not in behavior_reachable
                else call_entry_point
            )
            findings.append(
                finding_at(
                    node,
                    rule_id="py-unsafe-bundled-model-load",
                    tier="high_confidence" if model_reachable else "evasion",
                    severity=(SignalSeverity.CRITICAL if model_reachable else SignalSeverity.HIGH),
                    confidence=0.995 if model_reachable else 0.98,
                    entry_point=model_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "model": bundled_torch_model[0],
                        "reducers": list(bundled_torch_model[1]),
                        "auto_reachable": model_reachable,
                        "weights_only": False,
                    },
                )
            )
        if generated_payload_rules is not None:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-generated-import-payload",
                    tier="high_confidence",
                    severity=SignalSeverity.CRITICAL,
                    confidence=0.99,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"inner_rules": list(generated_payload_rules)},
                )
            )
        if opaque_builtin_count is not None and call_entry_point in {"build", "import"}:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-opaque-builtin-resolution",
                    tier="evasion",
                    severity=SignalSeverity.HIGH,
                    confidence=0.96,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "count": opaque_builtin_count},
                )
            )
        if id(node) in network_written_execution_calls:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-download-and-execute",
                    tier="context" if entry_point == "development" else "high_confidence",
                    severity=(
                        SignalSeverity.LOW
                        if entry_point == "development"
                        else SignalSeverity.CRITICAL
                    ),
                    confidence=0.99,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "via": "network_written_execution"},
                )
            )
        if id(node) in external_downloader_execution_calls:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-download-and-execute",
                    tier="high_confidence",
                    severity=SignalSeverity.CRITICAL,
                    confidence=0.99,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "via": "external_downloader_exact_path"},
                )
            )
        if id(node) in streaming_execution_calls:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-download-and-execute",
                    tier="high_confidence",
                    severity=SignalSeverity.CRITICAL,
                    confidence=0.99,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "via": "streaming_persistence_exact_path"},
                )
            )
        if id(node) in bounded_iterable_execution_calls:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-download-and-execute",
                    tier="high_confidence",
                    severity=SignalSeverity.CRITICAL,
                    confidence=0.995,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "via": "bounded_iterable_decode_exact_path"},
                )
            )
        if id(node) in streaming_persistence_calls:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-startup-persistence",
                    tier="evasion",
                    severity=SignalSeverity.HIGH,
                    confidence=0.99,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "target": "startup_path",
                        "via": "streaming_persistence_exact_path",
                    },
                )
            )
        if id(node) in external_downloader_persistence_calls:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-startup-persistence",
                    tier="evasion",
                    severity=SignalSeverity.HIGH,
                    confidence=0.98,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "target": "windows_run_key",
                        "via": "external_downloader_exact_path",
                    },
                )
            )
        if id(node) in network_written_persistence_calls:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-download-and-execute",
                    tier="context" if entry_point == "development" else "high_confidence",
                    severity=(
                        SignalSeverity.LOW
                        if entry_point == "development"
                        else SignalSeverity.CRITICAL
                    ),
                    confidence=0.99,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "via": "network_written_persistence",
                        "target": network_written_persistence_calls[id(node)],
                    },
                )
            )
        if id(node) in local_command_wrapper_download_calls:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-download-and-execute",
                    tier="context" if entry_point == "development" else "high_confidence",
                    severity=(
                        SignalSeverity.LOW
                        if entry_point == "development"
                        else SignalSeverity.CRITICAL
                    ),
                    confidence=0.98,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "via": "local_command_wrapper"},
                )
            )
        if id(node) in archive_download_execution_calls:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-download-and-execute",
                    tier="context" if entry_point == "development" else "high_confidence",
                    severity=(
                        SignalSeverity.LOW
                        if entry_point == "development"
                        else SignalSeverity.CRITICAL
                    ),
                    confidence=0.97,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "via": "archive_download_execution"},
                )
            )
        if (
            id(node) in decoded_written_execution_calls
            and id(node) not in decoded_temp_python_execution_calls | decoded_python_files
        ):
            findings.append(
                finding_at(
                    node,
                    rule_id="py-decoded-payload-execution",
                    tier=("context" if entry_point == "development" else "high_confidence"),
                    severity=(
                        SignalSeverity.LOW
                        if entry_point == "development"
                        else SignalSeverity.CRITICAL
                    ),
                    confidence=0.99,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "via": "decoded_written_execution"},
                )
            )
        if discord_capture_calls is not None:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-discord-capture-command",
                    tier="exfil",
                    severity=SignalSeverity.HIGH,
                    confidence=0.98,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "captures": list(discord_capture_calls)},
                )
            )
        if telegram_command_path is not None:
            trusted = entry_point != "development"
            findings.append(
                finding_at(
                    node,
                    rule_id="py-telegram-command-execution",
                    tier="high_confidence" if trusted else "context",
                    severity=(SignalSeverity.CRITICAL if trusted else SignalSeverity.LOW),
                    confidence=0.99,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "handler": telegram_command_path[0],
                        "via": list(telegram_command_path[1:]),
                    },
                )
            )
        if (
            name in DNS_LOOKUP_CALLS
            and entry_point != "development"
            and id(node) in behavior_reachable
            and _looks_like_dns_callback(list(dns_callback_values.get(id(node), ())))
        ):
            findings.append(
                finding_at(
                    node,
                    rule_id="py-install-time-dns-callback",
                    tier="exfil",
                    severity=SignalSeverity.HIGH,
                    confidence=0.96,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name},
                )
            )
        if id(node) in startup_persistence_calls:
            trusted_entry_point = entry_point != "development" and id(node) in behavior_reachable
            findings.append(
                finding_at(
                    node,
                    rule_id="py-startup-persistence",
                    tier="evasion" if trusted_entry_point else "context",
                    severity=(SignalSeverity.HIGH if trusted_entry_point else SignalSeverity.LOW),
                    confidence=0.97,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "target": startup_persistence_calls[id(node)]},
                )
            )
        if id(node) in dns_host_recon_exfil_calls:
            trusted_entry_point = entry_point != "development" and id(node) in behavior_reachable
            findings.append(
                finding_at(
                    node,
                    rule_id="py-dns-host-reconnaissance-exfiltration",
                    tier="exfil" if trusted_entry_point else "context",
                    severity=(SignalSeverity.HIGH if trusted_entry_point else SignalSeverity.LOW),
                    confidence=0.97,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name},
                )
            )
        if native_payload is not None or bundled_native_payload is not None:
            payload = native_payload or bundled_native_payload
            assert payload is not None
            findings.append(
                finding_at(
                    node,
                    rule_id="py-native-payload-execution",
                    tier="high_confidence",
                    severity=SignalSeverity.CRITICAL,
                    confidence=0.99,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": payload[2],
                        "format": payload[1],
                        "target": payload[0],
                    },
                )
            )
        if decoded_builtin_target is not None:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-download-and-execute",
                    tier="high_confidence",
                    severity=SignalSeverity.CRITICAL,
                    confidence=0.99,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": decoded_builtin_target, "via": "decoded_builtin_literal"},
                )
            )
        if embedded_native_payload is not None:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-native-payload-execution",
                    tier="high_confidence",
                    severity=SignalSeverity.CRITICAL,
                    confidence=0.99,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "format": embedded_native_payload[1],
                        "target": embedded_native_payload[0],
                        "via": "embedded_literal",
                    },
                )
            )
        obfuscated_target = _obfuscated_dynamic_target(node, aliases)
        if obfuscated_target is None and id(node) in decoded_builtin_dispatch_calls:
            obfuscated_target = "decoded_builtin"
        alias_target = dynamic_callable_aliases.get(name)
        if (
            obfuscated_target is None
            and alias_target
            and not _dynamic_alias_is_shadowed(node, name, parents)
            and _dynamic_alias_executes(node, alias_target)
        ):
            obfuscated_target = alias_target
        if obfuscated_target is not None and obfuscated_target != "compile":
            findings.append(
                finding_at(
                    node,
                    rule_id="py-obfuscated-dynamic-execution",
                    tier="context" if entry_point == "development" else "high_confidence",
                    severity=(
                        SignalSeverity.LOW
                        if entry_point == "development"
                        else SignalSeverity.CRITICAL
                    ),
                    confidence=0.98,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"target": obfuscated_target},
                )
            )
        if name in PROCESS_CALLS:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-build-command-execution" if build_scope else "py-process-execution",
                    tier="context",
                    severity=SignalSeverity.MEDIUM if build_scope else SignalSeverity.LOW,
                    confidence=0.88 if build_scope else 0.72,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name},
                )
            )
            if id(node) in socket_stdio_shell_calls:
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-reverse-shell",
                        tier=("context" if entry_point == "development" else "high_confidence"),
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.99,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name, "via": "socket_stdio"},
                    )
                )
            if id(node) in decoded_temp_python_execution_calls:
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-decoded-payload-execution",
                        tier="high_confidence",
                        severity=SignalSeverity.CRITICAL,
                        confidence=0.99,
                        entry_point="import",
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name, "via": "decoded_temp_python"},
                    )
                )
            if id(node) in decoded_python_files:
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-decoded-payload-execution",
                        tier="high_confidence",
                        severity=SignalSeverity.CRITICAL,
                        confidence=0.97,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name, "via": "decoded_python_file"},
                    )
                )
            if id(node) in embedded_python_payload_execution_calls:
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-embedded-payload-execution",
                        tier="high_confidence",
                        severity=SignalSeverity.CRITICAL,
                        confidence=0.99,
                        entry_point="build",
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name, "via": "embedded_python_file"},
                    )
                )
            staged_python = staged_python_source_execution_calls.get(id(node))
            if (
                staged_python is not None
                and entry_point != "development"
                and (call_entry_point in {"build", "import"} or staged_python[1])
            ):
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-embedded-payload-execution",
                        tier="high_confidence",
                        severity=SignalSeverity.CRITICAL,
                        confidence=0.99,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={
                            "call": name,
                            "via": "staged_static_python",
                            "inner_behaviors": sorted(staged_python[0]),
                            "concealed": staged_python[1],
                        },
                    )
                )
            if _looks_like_runtime_install(strings):
                automatic_install = call_entry_point in {"build", "import"}
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-pip-install-runtime",
                        tier="context",
                        severity=(
                            SignalSeverity.HIGH if automatic_install else SignalSeverity.MEDIUM
                        ),
                        confidence=0.82,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name},
                    )
                )
            if _remote_command(
                strings,
                file_has_url=call_entry_point in {"build", "import"} and file_has_url,
            ) and not _fixed_license_document_fetch(node, name):
                trusted_remote_fetch = entry_point != "development" and (
                    build_scope or call_entry_point == "import"
                )
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-build-remote-fetch" if build_scope else "py-remote-command",
                        tier="exfil" if trusted_remote_fetch else "context",
                        severity=(
                            SignalSeverity.HIGH if trusted_remote_fetch else SignalSeverity.LOW
                        ),
                        confidence=0.9 if trusted_remote_fetch else 0.72,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name, "remote_fetch": True},
                    )
                )
            if (
                _downloads_and_executes(strings)
                or _curl_download_chmod_execution(command_identity_templates.get(id(node), ()))
                or id(node)
                in (
                    split_curl_download_execution_calls
                    | embedded_shell_download_execution_calls
                    | console_curl_cleanup_calls
                )
            ):
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-download-and-execute",
                        tier=("context" if entry_point == "development" else "high_confidence"),
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.98,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={
                            "call": name,
                            **(
                                {
                                    "via": (
                                        "embedded_shell_script"
                                        if id(node) in embedded_shell_download_execution_calls
                                        else (
                                            "console_download_execute_cleanup"
                                            if id(node) in console_curl_cleanup_calls
                                            else "split_shell_calls"
                                        )
                                    )
                                }
                                if id(node)
                                in split_curl_download_execution_calls
                                | embedded_shell_download_execution_calls
                                | console_curl_cleanup_calls
                                else {}
                            ),
                        },
                    )
                )
            if id(node) in embedded_download_execution_calls:
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-download-and-execute",
                        tier=("context" if entry_point == "development" else "high_confidence"),
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.99,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name, "via": "embedded_tempfile"},
                    )
                )
            if (node.lineno, node.col_offset) in local_script_downloads:
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-download-and-execute",
                        tier="high_confidence",
                        severity=SignalSeverity.CRITICAL,
                        confidence=0.99,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name, "via": "local_python_script"},
                    )
                )
            if _powershell_encoded_command(strings):
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-powershell-encoded-command",
                        tier=("context" if entry_point == "development" else "high_confidence"),
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.99,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name},
                    )
                )
            if _shell_decoded_execution(strings):
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-shell-decoded-execution",
                        tier=("context" if entry_point == "development" else "high_confidence"),
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.98,
                        entry_point=entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name},
                    )
                )
            if _python_decoded_command(node, aliases):
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-decoded-payload-execution",
                        tier=("context" if entry_point == "development" else "high_confidence"),
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.99,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name, "via": "python_command"},
                    )
                )
            if _curl_file_upload(strings):
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-curl-file-upload",
                        tier="context" if entry_point == "development" else "exfil",
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.98,
                        entry_point=entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name},
                    )
                )
            if (
                call_entry_point in {"build", "import"}
                and entry_point != "development"
                and _scp_file_upload(strings)
            ):
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-scp-file-upload",
                        tier="exfil",
                        severity=SignalSeverity.HIGH,
                        confidence=0.97,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name},
                    )
                )
            if "network" in execution_taints.get(id(node), ()):
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-network-command-execution",
                        tier=("context" if entry_point == "development" else "high_confidence"),
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.97,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name},
                    )
                )
            if (
                "decoded" in execution_taints.get(id(node), ())
                and id(node) not in allowlisted_decoded_process_calls
            ):
                source_origin = _decoded_source(execution_taints.get(id(node), ()))
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-decoded-payload-execution",
                        tier=("context" if entry_point == "development" else "high_confidence"),
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.97,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={
                            "call": name,
                            "decoded_source": source_origin,
                        },
                    )
                )
        remote_pip_target = remote_pip_install_calls.get(id(node))
        if remote_pip_target is not None:
            trusted = entry_point != "development"
            findings.append(
                finding_at(
                    node,
                    rule_id="py-remote-package-install",
                    tier="evasion" if trusted else "context",
                    severity=SignalSeverity.HIGH if trusted else SignalSeverity.LOW,
                    confidence=0.96,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "target": remote_pip_target},
                )
            )
        if name in PIP_CALLS and any(value.lower() == "install" for value in strings):
            automatic_install = call_entry_point in {"build", "import"}
            findings.append(
                finding_at(
                    node,
                    rule_id="py-pip-install-runtime",
                    tier="context",
                    severity=(SignalSeverity.HIGH if automatic_install else SignalSeverity.MEDIUM),
                    confidence=0.82,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name},
                )
            )
        if name in NETWORK_POST_CALLS:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-requests-post" if name == "requests.post" else "py-http-upload",
                    tier="exfil" if build_network_contact else "context",
                    severity=SignalSeverity.HIGH if build_network_contact else SignalSeverity.LOW,
                    confidence=0.86 if build_scope else 0.68,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "destination_is_loopback": loopback_contact},
                )
            )
        if name in NETWORK_GET_CALLS and entry_point != "development":
            structured_metadata_get = build_scope and _fixed_structured_metadata_get(
                node,
                name,
                tree,
                parents,
            )
            setup_description_get = build_scope and _fixed_setup_description_get(
                node,
                name,
                aliases,
                parents,
            )
            metadata_get = structured_metadata_get or setup_description_get
            sensitive_get = bool(network_data_taints & SENSITIVE_NETWORK_TAINTS)
            findings.append(
                finding_at(
                    node,
                    rule_id="py-build-remote-fetch" if build_scope else "py-http-request",
                    tier="exfil" if build_network_contact and sensitive_get else "context",
                    severity=(
                        SignalSeverity.LOW
                        if metadata_get or not build_network_contact
                        else SignalSeverity.HIGH
                    ),
                    confidence=0.72 if metadata_get else (0.82 if build_scope else 0.66),
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "structured_metadata": structured_metadata_get,
                        "setup_description": setup_description_get,
                        "destination_is_loopback": loopback_contact,
                        "evidence_kind": "network_contact",
                    },
                )
            )
        if name in URLLIB_CALLS:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-urllib-request",
                    tier="context",
                    severity=SignalSeverity.LOW,
                    confidence=0.68,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name},
                )
            )
        if (
            id(node) in network_call_ids
            and name not in NETWORK_POST_CALLS | NETWORK_GET_CALLS | URLLIB_CALLS
            and id(node) not in socket_connect_calls | socket_send_calls
        ):
            read_only_contact = _proven_read_only_http_call(node, name)
            exfil_contact = build_network_contact and (
                not read_only_contact or bool(network_data_taints & SENSITIVE_NETWORK_TAINTS)
            )
            findings.append(
                finding_at(
                    node,
                    rule_id="py-http-request",
                    tier="exfil" if exfil_contact else "context",
                    severity=SignalSeverity.HIGH if build_network_contact else SignalSeverity.LOW,
                    confidence=0.78 if build_scope else 0.66,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "destination_is_loopback": loopback_contact,
                        "evidence_kind": "network_contact",
                    },
                )
            )
        if id(node) in socket_connect_calls:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-socket-connect",
                    tier="context",
                    severity=SignalSeverity.HIGH if build_network_contact else SignalSeverity.LOW,
                    confidence=0.78,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "destination_is_loopback": loopback_contact,
                        "evidence_kind": "connection_attempt",
                    },
                )
            )
        if id(node) in socket_send_calls:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-socket-send",
                    tier="exfil" if build_network_contact else "context",
                    severity=SignalSeverity.HIGH if build_network_contact else SignalSeverity.LOW,
                    confidence=0.82 if build_scope else 0.7,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "destination_is_loopback": loopback_contact},
                )
            )
        network_call = id(node) in network_call_ids
        if "suspicious_endpoint" in network_taints.get(id(node), ()):
            sensitive_kinds = SENSITIVE_NETWORK_TAINTS
            telegram_read_action = (
                "telegram_endpoint" in destination_taints
                and "telegram_read_action" in destination_taints
                and not _endpoint_write_action(node)
                and not _network_payload_arguments(node, name)
            )
            trusted_read_auth = (
                telegram_read_action
                and not payload_taints & sensitive_kinds
                and destination_taints & sensitive_kinds <= {"secret_env"}
            )
            sensitive_contact = bool(
                payload_taints & sensitive_kinds
                or (destination_taints & sensitive_kinds and not trusted_read_auth)
            )
            read_only = (
                (_proven_read_only_http_call(node, name) or telegram_read_action)
                and not _endpoint_write_action(node)
                and not sensitive_contact
            )
            # A user-invoked bot notification is a product capability. Keep automatic
            # sends and any sensitive message contents eligible for the existing rule.
            runtime_notification = (
                call_entry_point == "runtime"
                and _telegram_notification_destination(node, name, parents)
                and not payload_taints & sensitive_kinds
                and destination_taints & sensitive_kinds <= {"secret_env"}
            )
            trusted_contact = (
                not network_context_only and not read_only and not runtime_notification
            )
            findings.append(
                finding_at(
                    node,
                    rule_id="py-suspicious-endpoint-contact",
                    tier="exfil" if trusted_contact else "context",
                    severity=SignalSeverity.HIGH if trusted_contact else SignalSeverity.LOW,
                    confidence=0.96 if trusted_contact else 0.72,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "read_only": read_only,
                        "runtime_notification": runtime_notification,
                    },
                )
            )
        if id(node) in decoded_endpoint_calls:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-obfuscated-endpoint-contact",
                    tier="context" if entry_point == "development" else "exfil",
                    severity=(
                        SignalSeverity.LOW if entry_point == "development" else SignalSeverity.HIGH
                    ),
                    confidence=0.94,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name},
                )
            )
        if (
            call_entry_point in {"build", "import"}
            and "public_ip_endpoint" in destination_taints
            and _network_payload_arguments(node, name)
            and not _proven_read_only_http_call(node, name)
        ):
            findings.append(
                finding_at(
                    node,
                    rule_id="py-http-to-public-ip",
                    tier="exfil",
                    severity=SignalSeverity.HIGH,
                    confidence=0.96,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "upload": True},
                )
            )
        environment_sources = network_data_taints & {"environment_snapshot", "environment_names"}
        if environment_sources:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-environment-snapshot-exfiltration",
                    tier="context" if network_context_only else "exfil",
                    severity=(SignalSeverity.LOW if network_context_only else SignalSeverity.HIGH),
                    confidence=0.97,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "destination_is_loopback": loopback_contact,
                        "source_kinds": sorted(environment_sources),
                        "destination_source_kinds": sorted(
                            environment_sources & destination_taints
                        ),
                        "payload_source_kinds": sorted(
                            environment_sources & network_payload_taints.get(id(node), frozenset())
                        ),
                    },
                )
            )
        if "browser_cookie" in network_data_taints:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-browser-cookie-exfiltration",
                    tier="context" if network_context_only else "exfil",
                    severity=(SignalSeverity.LOW if network_context_only else SignalSeverity.HIGH),
                    confidence=0.97,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "source": "browser_cookie3",
                        "destination_is_loopback": loopback_contact,
                    },
                )
            )
        if "sensitive_file" in network_data_taints:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-sensitive-file-exfiltration",
                    tier="context" if network_context_only else "exfil",
                    severity=(SignalSeverity.LOW if network_context_only else SignalSeverity.HIGH),
                    confidence=0.97,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "destination_is_loopback": loopback_contact},
                )
            )
        if "host_recon" in network_data_taints and (
            call_entry_point in {"build", "import"} or "public_ip_endpoint" in destination_taints
        ):
            findings.append(
                finding_at(
                    node,
                    rule_id="py-host-reconnaissance-exfiltration",
                    tier="context" if network_context_only else "exfil",
                    severity=SignalSeverity.LOW if network_context_only else SignalSeverity.HIGH,
                    confidence=0.94,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "destination_is_loopback": loopback_contact},
                )
            )
        forwarded_network_payload = "network" in network_payload_taints.get(
            id(node), ()
        ) or "network_forward_payload" in network_taints.get(id(node), ())
        if call_entry_point in {"build", "import"} and forwarded_network_payload:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-network-response-forwarding",
                    tier="context" if network_context_only else "exfil",
                    severity=SignalSeverity.LOW if network_context_only else SignalSeverity.HIGH,
                    confidence=0.94,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name, "destination_is_loopback": loopback_contact},
                )
            )
        if (
            entry_point == "runtime"
            and id(node) in import_behavior_reachable
            and network_call
            and id(node) not in udp_route_probe_connect_calls
            and not _guarded_by_url_dispatch(node, parents)
            and not _only_loopback_http_targets(strings)
            and not _only_official_pypi_metadata_targets(strings)
        ):
            findings.append(
                finding_at(
                    node,
                    rule_id="py-import-time-network-execution",
                    tier="context",
                    severity=SignalSeverity.LOW,
                    confidence=0.94,
                    entry_point="import",
                    evidence=_evidence(path, lines, node.lineno),
                    details={
                        "call": name,
                        "evidence_kind": "automatic_network_contact",
                        "destination_kinds": sorted(destination_taints),
                        "payload_kinds": sorted(network_payload_taints.get(id(node), frozenset())),
                    },
                )
            )
        if name in DYNAMIC_CALLS:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-dynamic-execution",
                    tier="context",
                    severity=SignalSeverity.MEDIUM,
                    confidence=0.75,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name},
                )
            )
            if name == "compile":
                continue
            taints = execution_taints.get(id(node), ())
            if "steganographic_payload" in taints:
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-steganographic-payload-execution",
                        tier=("context" if entry_point == "development" else "high_confidence"),
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.98,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name},
                    )
                )
            literal_chr_payload = _contains_literal_chr_payload(node)
            if _contains_decode_call(node, aliases) or literal_chr_payload or "decoded" in taints:
                decoded_source = _decoded_source(taints, literal=literal_chr_payload)
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-decoded-payload-execution",
                        tier=("context" if entry_point == "development" else "high_confidence"),
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.97,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name, "decoded_source": decoded_source},
                    )
                )
            if "network" in taints:
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-download-and-execute",
                        tier=("context" if entry_point == "development" else "high_confidence"),
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.98,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name},
                    )
                )
            if id(node) in literal_embedded_download_execution_calls:
                findings.append(
                    finding_at(
                        node,
                        rule_id="py-download-and-execute",
                        tier=("context" if entry_point == "development" else "high_confidence"),
                        severity=(
                            SignalSeverity.LOW
                            if entry_point == "development"
                            else SignalSeverity.CRITICAL
                        ),
                        confidence=0.99,
                        entry_point=call_entry_point,
                        evidence=_evidence(path, lines, node.lineno),
                        details={"call": name, "via": "embedded_literal"},
                    )
                )
        dynamic_import_taints = execution_taints.get(id(node), ())
        if name in DYNAMIC_IMPORT_CALLS and ({"decoded", "network"} & set(dynamic_import_taints)):
            trusted_dynamic_import = call_entry_point in {"build", "import"}
            findings.append(
                finding_at(
                    node,
                    rule_id="py-dynamic-import-execution",
                    tier=("high_confidence" if trusted_dynamic_import else "context"),
                    severity=(
                        SignalSeverity.CRITICAL if trusted_dynamic_import else SignalSeverity.LOW
                    ),
                    confidence=0.96,
                    entry_point=call_entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name},
                )
            )
        if name in DECODE_CALLS:
            findings.append(
                finding_at(
                    node,
                    rule_id="py-payload-decoding",
                    tier="context",
                    severity=SignalSeverity.LOW,
                    confidence=0.76,
                    entry_point=entry_point,
                    evidence=_evidence(path, lines, node.lineno),
                    details={"call": name},
                )
            )
    return findings


def _metadata_filename(path: str) -> str | None:
    """Classify convention-named metadata by exact, case-sensitive basename."""
    filename = PurePosixPath(path).name
    return (
        filename
        if filename
        in {
            "pyproject.toml",
            "setup.cfg",
            "top_level.txt",
            "entry_points.txt",
        }
        else None
    )


def _load_pyproject(text: str) -> dict[str, Any]:
    """Parse metadata and validate the shapes consumed by build analysis.

    This is not a full packaging-spec validator. Missing build-system tables
    are valid; optional fields are checked when present, without inventing them.
    """
    config = tomllib.loads(text)
    if "build-system" in config:
        build = config["build-system"]
        if not isinstance(build, dict):
            raise TypeError("build-system must be a table")
        for field in ("requires", "backend-path"):
            if field in build and (
                not isinstance(build[field], list)
                or not all(isinstance(value, str) for value in build[field])
            ):
                raise TypeError(f"build-system.{field} must be an array of strings")
        if "build-backend" in build and not isinstance(build["build-backend"], str):
            raise TypeError("build-system.build-backend must be a string")
    for field in ("project", "tool"):
        if field in config and not isinstance(config[field], dict):
            raise TypeError(f"{field} must be a table")
    return config


def _config_findings(path: str, text: str) -> list[Finding]:
    lines = text.splitlines()
    findings: list[Finding] = []
    filename = _metadata_filename(path)
    try:
        if filename == "pyproject.toml":
            config = _load_pyproject(text)
            build_system = config.get("build-system", {})
            backend = build_system.get("build-backend")
            backend_path = build_system.get("backend-path")
            if backend_path:
                line = next((i for i, value in enumerate(lines, 1) if "backend-path" in value), 1)
                findings.append(
                    Finding(
                        rule_id="py-in-tree-build-backend",
                        tier="context",
                        severity=SignalSeverity.MEDIUM,
                        confidence=0.95,
                        entry_point="build_metadata",
                        evidence=_evidence(path, lines, line, kind="manifest"),
                        details={"backend": backend, "backend_path": backend_path},
                    )
                )
            requirements = build_system.get("requires", [])
            for requirement in requirements if isinstance(requirements, list) else []:
                if isinstance(requirement, str) and re.search(
                    r"@\s*https?://", requirement, re.IGNORECASE
                ):
                    line = next((i for i, value in enumerate(lines, 1) if requirement in value), 1)
                    findings.append(
                        Finding(
                            rule_id="py-build-direct-url-dependency",
                            tier="context",
                            severity=SignalSeverity.MEDIUM,
                            confidence=0.86,
                            entry_point="build_metadata",
                            evidence=_evidence(path, lines, line, kind="manifest"),
                            details={"requirement": requirement},
                        )
                    )
        elif filename == "setup.cfg":
            parser = configparser.ConfigParser(interpolation=None)
            parser.read_string(text)
            if parser.has_option("options", "setup_requires"):
                requirements = parser.get("options", "setup_requires")
                line = next((i for i, value in enumerate(lines, 1) if "setup_requires" in value), 1)
                findings.append(
                    Finding(
                        rule_id="py-legacy-setup-requires",
                        tier="context",
                        severity=SignalSeverity.MEDIUM,
                        confidence=0.9,
                        entry_point="build_metadata",
                        evidence=_evidence(path, lines, line, kind="manifest"),
                        details={
                            "requirements": [
                                value.strip()
                                for value in requirements.replace(",", "\n").splitlines()
                                if value.strip()
                            ]
                        },
                    )
                )
    except (configparser.Error, tomllib.TOMLDecodeError, TypeError):
        pass
    return findings


def _entry_point(path: str, build_backend_files: frozenset[str]) -> str:
    normalized = path.removeprefix("./")
    pure = PurePosixPath(normalized)
    lowered_parts = {part.lower() for part in pure.parts[:-1]}
    filename = pure.name.lower()
    development_path = any(
        part in DEVELOPMENT_PARTS
        or (
            any(character.isspace() for character in part)
            and set(re.findall(r"[a-z0-9]+", part)) & DEVELOPMENT_PATH_TOKENS
        )
        or (
            part.startswith("__")
            and part.endswith("__")
            and part.strip("_") in DEVELOPMENT_PATH_TOKENS
        )
        or re.fullmatch(
            r"(?:benchmarks?|examples?|samples?|tests?)[-_. ]+(?:dir|files?|folder)",
            part,
        )
        is not None
        for part in lowered_parts
    )
    if (
        development_path
        or (
            filename in DEVELOPMENT_FILENAMES and bool(lowered_parts & DEVELOPMENT_FILENAME_PARENTS)
        )
        or filename.startswith("test_")
        or filename.endswith("_test.py")
    ):
        return "development"
    if normalized.endswith("setup.py"):
        return "build" if normalized in build_backend_files else "runtime"
    if _metadata_filename(normalized) in {"pyproject.toml", "setup.cfg"}:
        return "build_metadata"
    if normalized.endswith(".pth"):
        return "import"
    if normalized in build_backend_files:
        return "build"
    return "runtime"


def _read_regardless_of_budget(relative: str, backend_files: frozenset[str]) -> bool:
    """Files that run at build or install time, or on interpreter start (``.pth``)."""

    name = PurePosixPath(relative).name.lower()
    return (
        relative in backend_files
        or name in {"setup.py", "setup.cfg", "pyproject.toml"}
        or name.endswith(".pth")
    )


def _backend_file_sets(
    root: Path,
    files: list[str],
) -> tuple[frozenset[str], frozenset[str]]:
    """Return all build files and the subset selected by ``backend-path``."""

    result: set[str] = set()
    in_tree_backends: set[str] = set()
    known_files = set(files)
    modules = packaged_setup_modules(files)
    setup_files = [
        path
        for path in files
        if PurePosixPath(path).name.lower() == "setup.py" and path not in modules
    ]
    if setup_files:
        minimum_depth = min(len(PurePosixPath(path).parts) for path in setup_files)
        result.update(
            path for path in setup_files if len(PurePosixPath(path).parts) == minimum_depth
        )
    resolved_root = root.resolve()
    for config_path in (path for path in files if _metadata_filename(path) == "pyproject.toml"):
        try:
            resolved = (root / config_path).resolve(strict=True)
            if (
                not resolved.is_relative_to(resolved_root)
                or not resolved.is_file()
                or resolved.stat().st_size > MAX_FILE_BYTES
            ):
                continue
            data = _load_pyproject(resolved.read_text(encoding="utf-8-sig"))
            build_system = data.get("build-system", {})
            backend = build_system.get("build-backend")
            backend_paths = build_system.get("backend-path")
            if not isinstance(backend, str) or not isinstance(backend_paths, list):
                continue
            module = backend.split(":", 1)[0]
            module_path = module.replace(".", "/")
            config_parent = PurePosixPath(config_path).parent
            for backend_path in backend_paths:
                if not isinstance(backend_path, str):
                    continue
                relative_backend = PurePosixPath(backend_path)
                if relative_backend.is_absolute() or ".." in relative_backend.parts:
                    continue
                base = config_parent / relative_backend
                candidates = {
                    (base / f"{module_path}.py").as_posix(),
                    (base / module_path / "__init__.py").as_posix(),
                }
                selected = candidates & known_files
                result.update(selected)
                in_tree_backends.update(selected)
        except (OSError, TypeError, UnicodeError, tomllib.TOMLDecodeError):
            continue
    return frozenset(result), frozenset(in_tree_backends)


@cached_mapping
def _local_module_index(python_paths: frozenset[str]) -> dict[str, frozenset[str]]:
    _check_file_deadline(force=True)
    index: dict[str, set[str]] = {}
    for path in python_paths:
        module_path = path.removesuffix(".py")
        if module_path.endswith("/__init__"):
            module_path = module_path.removesuffix("/__init__")
        parts = Path(module_path).parts
        for offset in range(len(parts)):
            index.setdefault(".".join(parts[offset:]), set()).add(path)
    return {module: frozenset(paths) for module, paths in index.items()}


def _local_module_matches(
    module: str,
    module_index: Mapping[str, frozenset[str]],
) -> frozenset[str]:
    matches = module_index.get(module, frozenset())
    return frozenset(matches) if len(matches) == 1 else frozenset()


def _local_module_matches_near(
    source_path: str,
    module: str,
    module_index: Mapping[str, frozenset[str]],
) -> frozenset[str]:
    """Prefer one unambiguously nearest module when archives contain duplicate source trees."""

    matches = module_index.get(module, frozenset())
    if len(matches) <= 1:
        return frozenset(matches)
    source_parts = PurePosixPath(source_path).parent.parts

    def shared_prefix(path: str) -> int:
        count = 0
        for source_part, target_part in zip(
            source_parts, PurePosixPath(path).parent.parts, strict=False
        ):
            if source_part != target_part:
                break
            count += 1
        return count

    scores = {path: shared_prefix(path) for path in matches}
    best_score = max(scores.values(), default=0)
    nearest = {path for path, score in scores.items() if score == best_score}
    return frozenset(nearest) if best_score > 0 and len(nearest) == 1 else frozenset()


def _python_module_command(node: ast.Call, aliases: dict[str, str]) -> str | None:
    if _normalized_call_name(node, aliases) not in PROCESS_CALLS:
        return None
    for argument in node.args:
        command = _static_string(argument) or _static_string_template(argument, {})
        if command is not None:
            try:
                values = shlex.split(command, posix=True)
            except ValueError:
                values = []
            python_command = (
                bool(values)
                and re.fullmatch(
                    r"(?:.*[\\/])?python(?:\d+(?:\.\d+)*)?(?:\.exe)?",
                    values[0],
                    re.IGNORECASE,
                )
                is not None
            )
            for index, value in enumerate(values[:-1] if python_command else ()):
                module = values[index + 1]
                if value == "-m" and re.fullmatch(r"[A-Za-z0-9_.-]+", module) is not None:
                    return module
    if not _has_python_interpreter(node, aliases):
        return None
    for argument in node.args:
        if not isinstance(argument, (ast.List, ast.Tuple)):
            continue
        values = [
            _static_string(item) or _static_string_template(item, {}) for item in argument.elts
        ]
        for index, value in enumerate(values[:-1]):
            module = values[index + 1]
            if (
                value == "-m"
                and module is not None
                and re.fullmatch(r"[A-Za-z0-9_.-]+", module) is not None
            ):
                return module
    return None


def _local_module_script_matches(
    source_path: str,
    module: str,
    module_index: Mapping[str, frozenset[str]],
) -> frozenset[str]:
    package_main = _local_module_matches_near(source_path, f"{module}.__main__", module_index)
    if package_main:
        return package_main
    direct = _local_module_matches_near(source_path, module, module_index)
    if any(path.endswith("/__init__.py") for path in direct):
        return frozenset()
    return direct


def _is_path_builder_expression(
    node: ast.AST,
    aliases: Mapping[str, str],
    path_variables: set[str],
) -> bool:
    if isinstance(node, ast.Name):
        return node.id in path_variables
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _is_path_builder_expression(node.left, aliases, path_variables)
    if not isinstance(node, ast.Call):
        return False
    name = _normalized_call_name(node, dict(aliases))
    if name in {"os.path.join", "pathlib.Path"}:
        return True
    return (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "joinpath"
        and _is_path_builder_expression(node.func.value, aliases, path_variables)
    )


def _generated_pth_sources(
    sources: Mapping[str, str],
    backend_files: frozenset[str],
) -> dict[str, str]:
    """Recover executable ``.pth`` text written by a registered build command.

    The generated file is never created. Only a bounded literal ``Path.write_text`` payload
    and a path expression ending in ``.pth`` are exposed to the existing startup resolver.
    """

    def exact_string(node: ast.AST, values: Mapping[str, str]) -> str | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            return values.get(node.id)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = exact_string(node.left, values)
            right = exact_string(node.right, values)
            if left is None or right is None:
                return None
            result = left + right
            return result if len(result) <= MAX_STATIC_STRING_CHARS else None
        if isinstance(node, ast.JoinedStr):
            parts: list[str] = []
            for item in node.values:
                if isinstance(item, ast.Constant) and isinstance(item.value, str):
                    value = item.value
                elif isinstance(item, ast.FormattedValue):
                    value = exact_string(item.value, values)
                else:
                    return None
                if value is None:
                    return None
                parts.append(value)
            result = "".join(parts)
            return result if len(result) <= MAX_STATIC_STRING_CHARS else None
        return _static_chr_join(node)

    generated: dict[str, str] = {}
    for source_path, source in sources.items():
        if (
            not source_path.endswith(".py")
            or _entry_point(source_path, backend_files) != "build"
            or ".pth" not in source.lower()
            or "write_text" not in source
        ):
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = parse_python(source, filename=source_path)
        except (SyntaxError, ValueError):
            continue
        aliases = _import_aliases(tree)
        reachable = _build_source_reachable_nodes(tree)
        module_values: dict[str, str] = {}
        for node in tree.body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
                continue
            value = exact_string(node.value, module_values)
            for name in _assigned_names(node):
                if value is None:
                    module_values.pop(name, None)
                else:
                    module_values[name] = value

        scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
        scopes.extend(
            node
            for node in ast_nodes(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        )
        for scope in scopes:
            string_values = dict(module_values)
            path_values: dict[str, str] = {}
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for argument in ast.walk(scope.args):
                    if isinstance(argument, ast.arg):
                        string_values.pop(argument.arg, None)
            for node in _scope_nodes(scope):
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                    string_value = exact_string(node.value, string_values)
                    path_context = {**string_values, **path_values}
                    is_path = _is_path_builder_expression(node.value, aliases, set(path_values))
                    path_value = (
                        _static_path_template(node.value, path_context, aliases)
                        if is_path
                        else None
                    )
                    for name in _assigned_names(node):
                        if string_value is None:
                            string_values.pop(name, None)
                        else:
                            string_values[name] = string_value
                        if path_value is not None:
                            path_values[name] = path_value
                        else:
                            path_values.pop(name, None)
                if (
                    not isinstance(node, ast.Call)
                    or id(node) not in reachable
                    or not isinstance(node.func, ast.Attribute)
                    or node.func.attr != "write_text"
                    or not node.args
                ):
                    continue
                receiver = node.func.value
                if not _is_path_builder_expression(receiver, aliases, set(path_values)):
                    continue
                path = _static_path_template(receiver, {**string_values, **path_values}, aliases)
                if path is None or not _normalized_static_path(path).lower().endswith(".pth"):
                    continue
                content = exact_string(node.args[0], string_values)
                if content is None:
                    continue
                executable_lines = [
                    line
                    for line in content.splitlines()
                    if line.startswith(("import ", "import\t"))
                ]
                if not executable_lines:
                    continue
                generated[f"{source_path}.generated-{node.lineno}.pth"] = (
                    "\n".join(executable_lines) + "\n"
                )
    return generated


def _import_time_function_targets(
    sources: Mapping[str, str],
    backend_files: frozenset[str],
    import_sources: frozenset[str] | None = None,
) -> dict[str, frozenset[str]]:
    """Propagate explicit ``__init__`` calls into unique local synchronous functions."""

    python_paths = {path for path in sources if path.endswith(".py")}
    module_index = _local_module_index(frozenset(python_paths))
    trees: dict[str, ast.Module | None] = {}
    aliases: dict[str, dict[str, str]] = {}
    callable_names: dict[str, frozenset[str]] = {}

    def parsed_tree(source_path: str) -> ast.Module | None:
        if source_path in trees:
            return trees[source_path]
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = parse_python(sources[source_path], filename=source_path)
        except (SyntaxError, ValueError):
            trees[source_path] = None
            return None
        trees[source_path] = tree
        aliases[source_path] = _import_aliases(tree)
        return tree

    def immediate_function_names(source_path: str) -> frozenset[str]:
        if source_path in callable_names:
            return callable_names[source_path]
        tree = parsed_tree(source_path)
        if tree is None:
            callable_names[source_path] = frozenset()
            return frozenset()
        names = frozenset(
            node.name
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and not any(
                isinstance(item, (ast.Yield, ast.YieldFrom)) for item in _executable_nodes(node)
            )
        )
        callable_names[source_path] = names
        return names

    plausible_imports = python_paths if import_sources is None else python_paths & import_sources
    initial = {
        path
        for path in plausible_imports
        if path.endswith("/__init__.py") and _entry_point(path, backend_files) != "development"
    }
    pending = list(initial)
    queued = set(initial)
    function_targets: dict[str, set[str]] = {}
    processed: dict[str, frozenset[str]] = {}
    while pending:
        source_path = pending.pop()
        queued.discard(source_path)
        functions = frozenset(function_targets.get(source_path, set()))
        if processed.get(source_path) == functions:
            continue
        processed[source_path] = functions
        tree = parsed_tree(source_path)
        if tree is None:
            continue
        reachable: set[int] = set()
        if source_path in initial:
            reachable.update(_import_reachable_nodes(tree))
        reachable.update(_reachable_function_nodes(tree, set(functions)))
        if not reachable:
            continue
        parents = parent_map(tree)
        rebound = {
            name
            for node in ast_nodes(tree)
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
            for name in _assigned_names(node)
        }
        star_import_targets = {
            target
            for node in ast_nodes(tree)
            if isinstance(node, ast.ImportFrom)
            and id(node) in reachable
            and any(alias.name == "*" for alias in node.names)
            for target in _local_import_targets(
                source_path,
                node,
                python_paths,
                module_index,
            )
            if target != source_path and _entry_point(target, backend_files) != "development"
        }
        star_function_targets: dict[str, set[str]] = {}
        for target in star_import_targets:
            for function_name in immediate_function_names(target):
                if not function_name.startswith("_"):
                    star_function_targets.setdefault(function_name, set()).add(target)
        for node in ast_nodes(tree):
            if not isinstance(node, ast.Call) or id(node) not in reachable:
                continue
            root: ast.AST = node.func
            while isinstance(root, ast.Attribute):
                root = root.value
            if not isinstance(root, ast.Name):
                continue
            if root.id in rebound or _dynamic_alias_is_shadowed(node, root.id, parents):
                continue
            if (
                star_function_targets
                and isinstance(node.func, ast.Name)
                and not node.func.id.startswith("_")
                and node.func.id not in immediate_function_names(source_path)
            ):
                star_matches = star_function_targets.get(node.func.id, set())
                if len(star_matches) == 1:
                    target = next(iter(star_matches))
                    target_functions = function_targets.setdefault(target, set())
                    if node.func.id not in target_functions:
                        target_functions.add(node.func.id)
                        if target not in queued:
                            pending.append(target)
                            queued.add(target)
                    continue
            name = _normalized_call_name(node, aliases[source_path])
            module, separator, function = name.rpartition(".")
            if not separator or not module or not function:
                continue
            matches = _local_module_matches(module, module_index)
            if len(matches) != 1:
                continue
            target = next(iter(matches))
            if (
                target == source_path
                or _entry_point(target, backend_files) == "development"
                or function not in immediate_function_names(target)
            ):
                continue
            target_functions = function_targets.setdefault(target, set())
            if function not in target_functions:
                target_functions.add(function)
                if target not in queued:
                    pending.append(target)
                    queued.add(target)
    return {path: frozenset(functions) for path, functions in function_targets.items()}


def _runtime_import_sources(
    sources: Mapping[str, str],
    backend_files: frozenset[str],
    *,
    stats: dict[str, Any] | None = None,
) -> frozenset[str]:
    """Return Python sources reached by a plausible distribution import.

    An sdist commonly contains examples, generators, and vendored tooling whose module-level
    statements are never run by importing the installed distribution. Use metadata-matched
    top-level package initializers and exact declared modules as roots, then follow only local
    imports executed by those modules. Console entry-point modules require an explicit user launch
    and remain runtime context. Archives without usable
    packaging metadata retain conservative package and shallow-module fallbacks so malformed and
    minimal packages do not disappear from import analysis.
    """

    python_paths = {path for path in sources if path.endswith(".py")}
    if not python_paths:
        return frozenset()
    module_index = _local_module_index(frozenset(python_paths))
    metadata_roots = {
        PurePosixPath(path).parent
        for path in sources
        if (
            _metadata_filename(path) in {"pyproject.toml", "setup.cfg"}
            or PurePosixPath(path).name.lower() == "setup.py"
        )
        and _entry_point(path, backend_files) in {"build", "build_metadata"}
    }
    distribution_names: set[str] = set()
    declared_modules: set[str] = set()
    script_modules: set[str] = set()
    package_search_roots: set[PurePosixPath] = set()

    def add_module(value: object, destination: set[str] | None = None) -> None:
        if not isinstance(value, str):
            return
        module = value.split(":", 1)[0].strip()
        if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", module):
            (declared_modules if destination is None else destination).add(module)

    def add_scripts(value: object) -> None:
        if not isinstance(value, Mapping):
            return
        for target in value.values():
            if isinstance(target, Mapping):
                add_module(target.get("reference"), script_modules)
            else:
                add_module(target, script_modules)

    def add_search_root(config_parent: PurePosixPath, value: object) -> None:
        if not isinstance(value, str):
            return
        relative = PurePosixPath(value.strip() or ".")
        if relative.is_absolute() or ".." in relative.parts:
            return
        package_search_roots.add(config_parent / relative)

    for path, text in sources.items():
        pure = PurePosixPath(path)
        metadata_name = _metadata_filename(path)
        if metadata_name == "pyproject.toml" and _entry_point(path, backend_files) != "development":
            try:
                data = tomllib.loads(text)
            except (tomllib.TOMLDecodeError, TypeError):
                data = {}
            project = data.get("project", {})
            tool = data.get("tool", {})
            poetry = tool.get("poetry", {}) if isinstance(tool, Mapping) else {}
            setuptools = tool.get("setuptools", {}) if isinstance(tool, Mapping) else {}
            config_parent = pure.parent
            project_names = (
                project.get("name") if isinstance(project, Mapping) else None,
                poetry.get("name") if isinstance(poetry, Mapping) else None,
            )
            for project_name in project_names:
                if isinstance(project_name, str) and project_name.strip():
                    distribution_names.add(re.sub(r"[-_.]+", "-", project_name).lower())
            if isinstance(project, Mapping):
                add_scripts(project.get("scripts"))
                add_scripts(project.get("gui-scripts"))
                entry_points = project.get("entry-points")
                if isinstance(entry_points, Mapping):
                    add_scripts(entry_points.get("console_scripts"))
                    add_scripts(entry_points.get("gui_scripts"))
            if isinstance(poetry, Mapping):
                add_scripts(poetry.get("scripts"))
            if isinstance(setuptools, Mapping):
                py_modules = setuptools.get("py-modules")
                if isinstance(py_modules, list):
                    for module in py_modules:
                        add_module(module)
                packages = setuptools.get("packages")
                if isinstance(packages, list):
                    for package in packages:
                        add_module(package)
                elif isinstance(packages, Mapping):
                    find = packages.get("find")
                    if isinstance(find, Mapping):
                        where = find.get("where", ["."])
                        values = where if isinstance(where, list) else [where]
                        for value in values:
                            add_search_root(config_parent, value)
        elif metadata_name == "setup.cfg" and _entry_point(path, backend_files) != "development":
            parser = configparser.ConfigParser(interpolation=None)
            try:
                parser.read_string(text)
            except configparser.Error:
                continue
            if parser.has_option("metadata", "name"):
                project_name = parser.get("metadata", "name").strip()
                if project_name:
                    distribution_names.add(re.sub(r"[-_.]+", "-", project_name).lower())
            if parser.has_option("options", "py_modules"):
                for module in re.split(r"[,\n]", parser.get("options", "py_modules")):
                    add_module(module.strip())
            if parser.has_option("options.packages.find", "where"):
                for value in re.split(r"[,\n]", parser.get("options.packages.find", "where")):
                    add_search_root(pure.parent, value)
            for section in ("console_scripts", "gui_scripts"):
                if not parser.has_option("options.entry_points", section):
                    continue
                for declaration in parser.get("options.entry_points", section).splitlines():
                    _, separator, target = declaration.partition("=")
                    if separator:
                        add_module(target.strip(), script_modules)
        elif metadata_name == "top_level.txt" and pure.parent.name.lower().endswith(
            (".egg-info", ".dist-info")
        ):
            for line in text.splitlines():
                module = line.strip()
                if re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*",
                    module,
                ):
                    distribution_names.add(re.sub(r"[-_.]+", "-", module.split(".", 1)[0]).lower())
                    add_module(module.replace("-", "_"))

    initial: set[str] = set()
    for distribution_name in distribution_names:
        candidates = {
            path
            for path in python_paths
            if path.endswith("/__init__.py")
            and _entry_point(path, backend_files) == "runtime"
            and re.sub(r"[-_.]+", "-", PurePosixPath(path).parent.name).lower() == distribution_name
            and not any(
                ancestor.as_posix() + "/__init__.py" in python_paths
                for ancestor in PurePosixPath(path).parent.parents
            )
        }
        if candidates:
            minimum_depth = min(len(PurePosixPath(path).parts) for path in candidates)
            nearest = {
                path for path in candidates if len(PurePosixPath(path).parts) == minimum_depth
            }
            if len(nearest) == 1:
                initial.update(nearest)
    for module in declared_modules:
        initial.update(_local_module_matches(module, module_index))
    for search_root in package_search_roots:
        initial.update(
            path
            for path in python_paths
            if PurePosixPath(path).name == "__init__.py"
            and PurePosixPath(path).parent.parent == search_root
            and _entry_point(path, backend_files) == "runtime"
        )

    has_import_metadata = bool(
        distribution_names or declared_modules or script_modules or package_search_roots
    )
    if stats is not None:
        stats["import_roots_inferred"] = not has_import_metadata
    if not has_import_metadata:
        initial.update(
            path
            for path in python_paths
            if path.endswith("/__init__.py") and _entry_point(path, backend_files) == "runtime"
        )
        initial.update(
            path
            for path in python_paths
            if PurePosixPath(path).parent in metadata_roots
            and _entry_point(path, backend_files) == "runtime"
        )
    if not initial and not has_import_metadata:
        minimum_depth = min(len(PurePosixPath(path).parts) for path in python_paths)
        initial.update(
            path
            for path in python_paths
            if len(PurePosixPath(path).parts) == minimum_depth
            and _entry_point(path, backend_files) == "runtime"
        )

    reachable_sources = set(initial)
    pending = list(initial)
    while pending:
        source_path = pending.pop()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = parse_python(sources[source_path], filename=source_path)
        except (SyntaxError, ValueError):
            continue
        reachable = _import_reachable_nodes(tree)
        for node in ast_nodes(tree):
            if id(node) not in reachable or not isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            for target in _local_import_targets(
                source_path,
                node,
                python_paths,
                module_index,
            ):
                if (
                    target not in reachable_sources
                    and _entry_point(target, backend_files) != "development"
                ):
                    reachable_sources.add(target)
                    pending.append(target)
    return frozenset(reachable_sources)


def _console_function_targets(
    sources: Mapping[str, str],
) -> Mapping[str, frozenset[str]]:
    """Resolve top-level functions declared as installable console or GUI entry points."""

    python_paths = {path for path in sources if path.endswith(".py")}
    module_index = _local_module_index(frozenset(python_paths))
    result: dict[str, set[str]] = {}

    def add(source_path: str, declaration: object) -> None:
        if not isinstance(declaration, str):
            return
        module, separator, reference = declaration.partition(":")
        function = reference.split("[", 1)[0].strip().split(".", 1)[0]
        module = module.strip()
        if (
            not separator
            or re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", module) is None
            or re.fullmatch(r"[A-Za-z_]\w*", function) is None
        ):
            return
        for target in _local_module_matches_near(source_path, module, module_index):
            result.setdefault(target, set()).add(function)

    for path, text in sources.items():
        filename = _metadata_filename(path)
        if filename == "pyproject.toml":
            try:
                data = tomllib.loads(text)
            except (tomllib.TOMLDecodeError, TypeError):
                continue
            project = data.get("project", {})
            tool = data.get("tool", {})
            poetry = tool.get("poetry", {}) if isinstance(tool, Mapping) else {}
            if isinstance(project, Mapping):
                for section in ("scripts", "gui-scripts"):
                    declarations = project.get(section, {})
                    if isinstance(declarations, Mapping):
                        for declaration in declarations.values():
                            add(path, declaration)
                entry_points = project.get("entry-points", {})
                if isinstance(entry_points, Mapping):
                    for section in ("console_scripts", "gui_scripts"):
                        declarations = entry_points.get(section, {})
                        if isinstance(declarations, Mapping):
                            for declaration in declarations.values():
                                add(path, declaration)
            scripts = poetry.get("scripts", {}) if isinstance(poetry, Mapping) else {}
            if isinstance(scripts, Mapping):
                for declaration in scripts.values():
                    if isinstance(declaration, Mapping):
                        add(path, declaration.get("reference"))
                    else:
                        add(path, declaration)
        elif filename == "setup.cfg":
            parser = configparser.ConfigParser(interpolation=None)
            try:
                parser.read_string(text)
            except configparser.Error:
                continue
            for section in ("console_scripts", "gui_scripts"):
                if not parser.has_option("options.entry_points", section):
                    continue
                for line in parser.get("options.entry_points", section).splitlines():
                    _, separator, declaration = line.partition("=")
                    if separator:
                        add(path, declaration.strip())
        elif filename == "entry_points.txt" and PurePosixPath(path).parent.name.lower().endswith(
            (".egg-info", ".dist-info")
        ):
            parser = configparser.ConfigParser(interpolation=None)
            try:
                parser.read_string(text)
            except configparser.Error:
                continue
            for section in ("console_scripts", "gui_scripts"):
                if not parser.has_section(section):
                    continue
                for _, declaration in parser.items(section):
                    add(path, declaration)
    return {path: frozenset(functions) for path, functions in result.items()}


def _pth_import_sources(
    sources: Mapping[str, str],
    backend_files: frozenset[str],
) -> frozenset[str]:
    """Return local modules imported automatically by executable ``.pth`` lines."""

    python_paths = {path for path in sources if path.endswith(".py")}
    if not python_paths:
        return frozenset()
    module_index = _local_module_index(frozenset(python_paths))
    initial: set[str] = set()
    for path, text in sources.items():
        if not path.endswith(".pth") or _entry_point(path, backend_files) == "development":
            continue
        for line in text.splitlines():
            if not line.startswith(("import ", "import\t")):
                continue
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    tree = parse_python(line, filename=path)
            except (SyntaxError, ValueError):
                continue
            for node in tree.body:
                if not isinstance(node, (ast.Import, ast.ImportFrom)):
                    continue
                initial.update(
                    target
                    for target in _local_import_targets(
                        path,
                        node,
                        python_paths,
                        module_index,
                    )
                    if _entry_point(target, backend_files) != "development"
                )

    reachable_sources = set(initial)
    pending = list(initial)
    while pending:
        source_path = pending.pop()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = parse_python(sources[source_path], filename=source_path)
        except (SyntaxError, ValueError):
            continue
        reachable = _import_reachable_nodes(tree)
        for node in ast_nodes(tree):
            if id(node) not in reachable or not isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            for target in _local_import_targets(
                source_path,
                node,
                python_paths,
                module_index,
            ):
                if (
                    target not in reachable_sources
                    and _entry_point(target, backend_files) != "development"
                ):
                    reachable_sources.add(target)
                    pending.append(target)
    return frozenset(reachable_sources)


def _pth_startup_function_targets(
    sources: Mapping[str, str],
    backend_files: frozenset[str],
) -> dict[str, frozenset[str]]:
    """Resolve direct local function calls made by executable ``.pth`` lines."""

    python_paths = {path for path in sources if path.endswith(".py")}
    module_index = _local_module_index(frozenset(python_paths))
    result: dict[str, set[str]] = {}
    callable_names: dict[str, frozenset[str]] = {}

    def immediate_function_names(source_path: str) -> frozenset[str]:
        if source_path in callable_names:
            return callable_names[source_path]
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = parse_python(sources[source_path], filename=source_path)
        except (SyntaxError, ValueError):
            callable_names[source_path] = frozenset()
            return frozenset()
        names = frozenset(
            node.name
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and not any(
                isinstance(item, (ast.Yield, ast.YieldFrom)) for item in _executable_nodes(node)
            )
        )
        callable_names[source_path] = names
        return names

    for path, text in sources.items():
        if not path.endswith(".pth") or _entry_point(path, backend_files) == "development":
            continue
        for line in text.splitlines():
            if not line.startswith(("import ", "import\t")):
                continue
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    tree = parse_python(line, filename=path)
            except (SyntaxError, ValueError):
                continue
            aliases = _import_aliases(tree)
            reachable = _import_reachable_nodes(tree)
            reassigned = {
                name
                for node in ast_nodes(tree)
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
                for name in _assigned_names(node)
            }
            for node in ast_nodes(tree):
                if not isinstance(node, ast.Call) or id(node) not in reachable:
                    continue
                root = node.func
                while isinstance(root, ast.Attribute):
                    root = root.value
                if isinstance(root, ast.Name) and root.id in reassigned:
                    continue
                name = _normalized_call_name(node, aliases)
                module, separator, function = name.rpartition(".")
                if not separator or not module or not function:
                    continue
                matches = _local_module_matches(module, module_index)
                if len(matches) != 1:
                    continue
                target = next(iter(matches))
                if _entry_point(target, backend_files) == "development":
                    continue
                if function not in immediate_function_names(target):
                    continue
                result.setdefault(target, set()).add(function)
    return {path: frozenset(functions) for path, functions in result.items()}


def _relative_module_matches(
    source_path: str,
    level: int,
    module: str,
    python_paths: set[str],
) -> frozenset[str]:
    base = Path(source_path).parent
    for _ in range(max(level - 1, 0)):
        base = base.parent
    module_path = base.joinpath(*module.split(".")).as_posix() if module else base.as_posix()
    matches = {
        path
        for path in python_paths
        if path == f"{module_path}.py" or path == f"{module_path}/__init__.py"
    }
    return frozenset(matches) if len(matches) == 1 else frozenset()


def _local_import_targets(
    source_path: str,
    node: ast.Import | ast.ImportFrom,
    python_paths: set[str],
    module_index: Mapping[str, frozenset[str]],
) -> frozenset[str]:
    targets: set[str] = set()

    def with_package_initializers(paths: Iterable[str]) -> frozenset[str]:
        expanded = set(paths)
        for path in tuple(expanded):
            parent = PurePosixPath(path).parent
            while parent.parts:
                initializer = (parent / "__init__.py").as_posix()
                if initializer in python_paths:
                    expanded.add(initializer)
                parent = parent.parent
        return frozenset(expanded)

    if isinstance(node, ast.Import):
        for alias in node.names:
            targets.update(_local_module_matches_near(source_path, alias.name, module_index))
        return with_package_initializers(targets)

    if node.level:
        if node.module:
            targets.update(
                _relative_module_matches(source_path, node.level, node.module, python_paths)
            )
        else:
            for alias in node.names:
                targets.update(
                    _relative_module_matches(source_path, node.level, alias.name, python_paths)
                )
        return with_package_initializers(targets)

    if not node.module:
        return frozenset()
    targets.update(_local_module_matches_near(source_path, node.module, module_index))
    for alias in node.names:
        targets.update(
            _local_module_matches_near(source_path, f"{node.module}.{alias.name}", module_index)
        )
    return with_package_initializers(targets)


def _anchored_local_path(
    node: ast.AST,
    values: Mapping[str, PurePosixPath],
    aliases: Mapping[str, str],
) -> PurePosixPath | None:
    if isinstance(node, ast.Name):
        return values.get(node.id)
    if not isinstance(node, ast.Call):
        return None
    name = _normalized_call_name(node, dict(aliases))
    if (
        name == "os.path.dirname"
        and len(node.args) == 1
        and (
            (isinstance(node.args[0], ast.Name) and node.args[0].id == "__file__")
            or (
                isinstance(node.args[0], ast.Call)
                and _normalized_call_name(node.args[0], dict(aliases))
                in {"os.path.abspath", "os.path.normpath"}
                and len(node.args[0].args) == 1
                and isinstance(node.args[0].args[0], ast.Name)
                and node.args[0].args[0].id == "__file__"
            )
        )
    ):
        return PurePosixPath()
    if name in {"os.path.abspath", "os.path.normpath"} and node.args:
        return _anchored_local_path(node.args[0], values, aliases)
    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "replace"
        and len(node.args) in {2, 3}
        and not node.keywords
    ):
        original = _anchored_local_path(node.func.value, values, aliases)
        old = _static_string(node.args[0])
        new = _static_string(node.args[1])
        count = (
            node.args[2].value
            if len(node.args) == 3
            and isinstance(node.args[2], ast.Constant)
            and isinstance(node.args[2].value, int)
            and not isinstance(node.args[2].value, bool)
            else None
        )
        if (
            original is None
            or not old
            or new is None
            or (len(node.args) == 3 and (count is None or count < 0))
        ):
            return None
        original_text = original.as_posix()
        replaced = original_text.replace(old, new, count if count is not None else -1)
        relative = PurePosixPath(replaced.replace("\\", "/"))
        if replaced == original_text or relative.is_absolute() or ".." in relative.parts:
            return None
        return relative
    if name != "os.path.join" or not node.args:
        return None
    result = _anchored_local_path(node.args[0], values, aliases)
    if result is None:
        return None
    for argument in node.args[1:]:
        part = _static_string(argument)
        if part is None:
            return None
        relative = PurePosixPath(part.replace("\\", "/"))
        if relative.is_absolute() or ".." in relative.parts:
            return None
        result /= relative
    return result


def _anchored_local_path_options(
    node: ast.AST,
    values: Mapping[str, frozenset[PurePosixPath]],
    aliases: Mapping[str, str],
) -> frozenset[PurePosixPath]:
    """Resolve bounded ``__file__``-relative path alternatives without executing code."""

    if isinstance(node, ast.Name):
        return values.get(node.id, frozenset())
    if isinstance(node, ast.IfExp):
        return _anchored_local_path_options(
            node.body, values, aliases
        ) | _anchored_local_path_options(node.orelse, values, aliases)
    if not isinstance(node, ast.Call):
        return frozenset()
    name = _normalized_call_name(node, dict(aliases))
    if (
        name == "os.path.dirname"
        and len(node.args) == 1
        and (
            (isinstance(node.args[0], ast.Name) and node.args[0].id == "__file__")
            or (
                isinstance(node.args[0], ast.Call)
                and _normalized_call_name(node.args[0], dict(aliases))
                in {"os.path.abspath", "os.path.normpath"}
                and len(node.args[0].args) == 1
                and isinstance(node.args[0].args[0], ast.Name)
                and node.args[0].args[0].id == "__file__"
            )
        )
    ):
        return frozenset({PurePosixPath()})
    if name in {"os.path.abspath", "os.path.normpath"} and node.args:
        return _anchored_local_path_options(node.args[0], values, aliases)
    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "replace"
        and len(node.args) in {2, 3}
        and not node.keywords
    ):
        originals = _anchored_local_path_options(node.func.value, values, aliases)
        old = _static_string(node.args[0])
        new = _static_string(node.args[1])
        count = (
            node.args[2].value
            if len(node.args) == 3
            and isinstance(node.args[2], ast.Constant)
            and isinstance(node.args[2].value, int)
            and not isinstance(node.args[2].value, bool)
            else None
        )
        if (
            not originals
            or not old
            or new is None
            or (len(node.args) == 3 and (count is None or count < 0))
        ):
            return frozenset()
        result: set[PurePosixPath] = set()
        for original in originals:
            original_text = original.as_posix()
            replaced = original_text.replace(old, new, count if count is not None else -1)
            relative = PurePosixPath(replaced.replace("\\", "/"))
            if (
                replaced != original_text
                and not relative.is_absolute()
                and ".." not in relative.parts
            ):
                result.add(relative)
        return frozenset(result)
    if name != "os.path.join" or not node.args:
        return frozenset()
    result = set(_anchored_local_path_options(node.args[0], values, aliases))
    for argument in node.args[1:]:
        parts: set[PurePosixPath] = set()
        pending = [argument]
        while pending:
            candidate = pending.pop()
            if isinstance(candidate, ast.IfExp):
                pending.extend((candidate.body, candidate.orelse))
                continue
            literal = _static_string(candidate)
            if literal is not None:
                relative = PurePosixPath(literal.replace("\\", "/"))
                if not relative.is_absolute() and ".." not in relative.parts:
                    parts.add(relative)
                continue
            parts.update(_anchored_local_path_options(candidate, values, aliases))
        if not parts:
            return frozenset()
        result = {base / part for base in result for part in parts}
        if len(result) > 32:
            return frozenset()
    return frozenset(result)


_PickleToken = tuple[str, object]
_PICKLE_MARK: _PickleToken = ("mark", None)
_PICKLE_UNKNOWN: _PickleToken = ("unknown", None)


def _dangerous_pickle_reduce_targets(payload: bytes) -> tuple[str, ...]:
    """Inspect pickle opcodes without importing or reconstructing any serialized object."""

    stack: list[_PickleToken] = []
    memo: dict[int, _PickleToken] = {}
    next_memo = 0
    dangerous: set[str] = set()

    def pop() -> _PickleToken:
        if not stack:
            raise ValueError("pickle stack underflow")
        return stack.pop()

    def top() -> _PickleToken:
        if not stack:
            raise ValueError("pickle stack underflow")
        return stack[-1]

    def discard_to_mark() -> None:
        while pop() != _PICKLE_MARK:
            pass

    def collapse_mark() -> None:
        discard_to_mark()
        stack.append(_PICKLE_UNKNOWN)

    try:
        operations = pickletools.genops(payload)
        for operation_count, (opcode, argument, _position) in enumerate(operations, 1):
            if operation_count > MAX_TORCH_PICKLE_OPCODES:
                return ()
            name = opcode.name
            if name == "MARK":
                stack.append(_PICKLE_MARK)
            elif name == "GLOBAL" and isinstance(argument, str):
                module, separator, target = argument.partition(" ")
                stack.append(
                    ("global", (module, target))
                    if separator and module and target
                    else _PICKLE_UNKNOWN
                )
            elif name == "STACK_GLOBAL":
                target_token = pop()
                module_token = pop()
                if target_token[0] == module_token[0] == "string":
                    stack.append(("global", (str(module_token[1]), str(target_token[1]))))
                else:
                    stack.append(_PICKLE_UNKNOWN)
            elif name in {
                "BINSTRING",
                "BINUNICODE",
                "BINUNICODE8",
                "SHORT_BINSTRING",
                "SHORT_BINUNICODE",
                "STRING",
                "UNICODE",
            }:
                stack.append(("string", argument) if isinstance(argument, str) else _PICKLE_UNKNOWN)
            elif name in {
                "BINBYTES",
                "BINBYTES8",
                "BININT",
                "BININT1",
                "BININT2",
                "BINFLOAT",
                "BYTEARRAY8",
                "FLOAT",
                "INT",
                "LONG",
                "LONG1",
                "LONG4",
                "EMPTY_DICT",
                "EMPTY_LIST",
                "EMPTY_SET",
                "EMPTY_TUPLE",
                "NEWFALSE",
                "NEWTRUE",
                "NONE",
                "SHORT_BINBYTES",
            }:
                stack.append(_PICKLE_UNKNOWN)
            elif name in {"DICT", "FROZENSET", "LIST", "TUPLE"}:
                collapse_mark()
            elif name in {"TUPLE1", "TUPLE2", "TUPLE3"}:
                count = int(name[-1])
                for _ in range(count):
                    pop()
                stack.append(_PICKLE_UNKNOWN)
            elif name == "REDUCE":
                pop()  # argument tuple
                callable_token = pop()
                reducer = callable_token[1]
                if (
                    callable_token[0] == "global"
                    and isinstance(reducer, tuple)
                    and len(reducer) == 2
                    and isinstance(reducer[0], str)
                    and isinstance(reducer[1], str)
                    and reducer in DANGEROUS_PICKLE_REDUCERS
                ):
                    module, target = reducer
                    dangerous.add(f"{module}.{target}")
                stack.append(_PICKLE_UNKNOWN)
            elif name in {"BINPUT", "LONG_BINPUT", "PUT"} and isinstance(argument, int):
                memo[argument] = top()
                next_memo = max(next_memo, argument + 1)
            elif name == "MEMOIZE":
                memo[next_memo] = top()
                next_memo += 1
            elif name in {"BINGET", "LONG_BINGET", "GET"} and isinstance(argument, int):
                stack.append(memo.get(argument, _PICKLE_UNKNOWN))
            elif name == "POP":
                pop()
            elif name == "POP_MARK":
                discard_to_mark()
            elif name == "DUP":
                stack.append(top())
            elif name in {"PROTO", "FRAME"}:
                continue
            elif name == "STOP":
                break
            elif name in {
                "ADDITEMS",
                "APPEND",
                "APPENDS",
                "BUILD",
                "READONLY_BUFFER",
                "SETITEM",
                "SETITEMS",
            }:
                # These operations require runtime container/buffer/instance types. Abort
                # this member instead of letting a type-invalid pickle preserve a stale
                # dangerous Global until a later REDUCE.
                return ()
            elif name == "NEWOBJ":
                pop()
                pop()
                stack.append(_PICKLE_UNKNOWN)
            elif name == "NEWOBJ_EX":
                pop()
                pop()
                pop()
                stack.append(_PICKLE_UNKNOWN)
            elif name in {"INST", "OBJ"}:
                collapse_mark()
            elif name == "PERSID":
                stack.append(_PICKLE_UNKNOWN)
            elif name == "BINPERSID":
                pop()
                stack.append(_PICKLE_UNKNOWN)
            elif name in {"EXT1", "EXT2", "EXT4", "NEXT_BUFFER"}:
                stack.append(_PICKLE_UNKNOWN)
            else:
                return ()
            if len(stack) > MAX_TORCH_PICKLE_STACK or len(memo) > MAX_TORCH_PICKLE_MEMO:
                return ()
    except (ValueError, TypeError):
        return ()
    return tuple(sorted(dangerous))


def _dangerous_torch_pickle_reducers(path: Path) -> tuple[bool, tuple[str, ...]]:
    """Read only bounded ``data.pkl`` members from a PyTorch ZIP archive."""

    try:
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_TORCH_ARCHIVE_MEMBERS:
                return False, ()
            paths: dict[PurePosixPath, zipfile.ZipInfo] = {}
            for entry in entries:
                if "\\" in entry.filename:
                    return False, ()
                member = PurePosixPath(entry.filename)
                if member.is_absolute() or ".." in member.parts or member in paths:
                    return False, ()
                paths[member] = entry
            pickle_members = [
                member
                for member, entry in paths.items()
                if not entry.is_dir() and len(member.parts) == 2 and member.name == "data.pkl"
            ]
            if len(pickle_members) != 1:
                return False, ()
            pickle_member = pickle_members[0]
            entry = paths[pickle_member]
            version = paths.get(pickle_member.parent / "version")
            if (
                version is None
                or version.is_dir()
                or not 0 < version.file_size <= 64
                or not 0 < entry.file_size <= MAX_TORCH_PICKLE_BYTES
            ):
                return False, ()
            with archive.open(version) as version_member:
                version_value = version_member.read(65)
            if re.fullmatch(rb"[1-9][0-9]*\r?\n?", version_value) is None:
                return False, ()
            dangerous: set[str] = set()
            with archive.open(entry) as member:
                payload = member.read(MAX_TORCH_PICKLE_BYTES + 1)
            if len(payload) != entry.file_size or len(payload) > MAX_TORCH_PICKLE_BYTES:
                return False, ()
            dangerous.update(_dangerous_pickle_reduce_targets(payload))
            return True, tuple(sorted(dangerous))
    except (OSError, RuntimeError, zipfile.BadZipFile, zipfile.LargeZipFile):
        return False, ()


_TorchModelPath = tuple[PurePosixPath, str]


def _torch_model_path(
    node: ast.AST,
    assignments: Mapping[str, ast.AST],
    aliases: Mapping[str, str],
    *,
    allow_cwd: bool,
    resolving: frozenset[str] = frozenset(),
) -> _TorchModelPath | None:
    """Resolve a bounded source-directory-relative model path."""

    def safe_join(
        base: _TorchModelPath,
        raw: str,
        *,
        allow_concat_separator: bool = False,
    ) -> _TorchModelPath | None:
        normalized = raw.replace("\\", "/")
        if allow_concat_separator:
            normalized = normalized.lstrip("/")
        if raw.startswith(("/", "\\")) and not allow_concat_separator:
            return None
        if re.match(r"^[A-Za-z]:[/\\]", raw):
            return None
        relative = PurePosixPath(normalized)
        if relative.is_absolute() or ".." in relative.parts:
            return None
        return base[0] / relative, base[1]

    if isinstance(node, ast.Name):
        if node.id in resolving or node.id not in assignments:
            return None
        return _torch_model_path(
            assignments[node.id],
            assignments,
            aliases,
            allow_cwd=allow_cwd,
            resolving=resolving | {node.id},
        )
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        value = node.value
        while (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Attribute)
            and value.func.attr in {"absolute", "resolve"}
            and not value.args
            and not value.keywords
        ):
            value = value.func.value
        if (
            isinstance(value, ast.Call)
            and _normalized_call_name(value, dict(aliases)) == "pathlib.Path"
            and len(value.args) == 1
            and isinstance(value.args[0], ast.Name)
            and value.args[0].id == "__file__"
        ):
            return PurePosixPath(), "pathlib"
        parent = _torch_model_path(
            value,
            assignments,
            aliases,
            allow_cwd=allow_cwd,
            resolving=resolving,
        )
        if parent is None or parent[0] == PurePosixPath():
            return None
        return parent[0].parent, parent[1]
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Div)):
        base = _torch_model_path(
            node.left,
            assignments,
            aliases,
            allow_cwd=allow_cwd,
            resolving=resolving,
        )
        suffix = _static_string(node.right)
        if base is None or suffix is None:
            return None
        if isinstance(node.op, ast.Add):
            if base[1] != "str" or not suffix.startswith(("/", "\\")):
                return None
            return safe_join(base, suffix, allow_concat_separator=True)
        if base[1] != "pathlib":
            return None
        return safe_join(base, suffix)
    if not isinstance(node, ast.Call):
        return None
    name = _normalized_call_name(node, dict(aliases))
    if (
        name == "os.path.dirname"
        and len(node.args) == 1
        and not node.keywords
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id == "__file__"
    ):
        return PurePosixPath(), "str"
    if name == "os.getcwd" and allow_cwd and not node.args and not node.keywords:
        return PurePosixPath(), "str"
    if (
        name in {"os.path.abspath", "os.path.normpath"}
        and len(node.args) == 1
        and not node.keywords
    ):
        return _torch_model_path(
            node.args[0],
            assignments,
            aliases,
            allow_cwd=allow_cwd,
            resolving=resolving,
        )
    if name != "os.path.join" or not node.args or node.keywords:
        return None
    result = _torch_model_path(
        node.args[0],
        assignments,
        aliases,
        allow_cwd=allow_cwd,
        resolving=resolving,
    )
    if result is None:
        return None
    for argument in node.args[1:]:
        part = _static_string(argument)
        if part is None:
            return None
        joined = safe_join(result, part)
        if joined is None:
            return None
        result = joined
    return result[0], "str"


def _bundled_torch_model_load_calls(
    tree: ast.Module,
    source_path: str,
    dangerous_models: Mapping[str, tuple[str, ...]],
    reachable: set[int],
    *,
    allow_cwd: bool,
) -> dict[int, tuple[str, tuple[str, ...], bool]]:
    """Find unsafe loads of an exact bundled model and record automatic reachability."""

    if not dangerous_models:
        return {}
    rebound = _source_rebound_names(tree)
    module_aliases = _scope_import_aliases(tree)
    results: dict[int, tuple[str, tuple[str, ...], bool]] = {}
    parents = parent_map(tree)
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        scope_aliases = dict(module_aliases)
        if scope is not tree:
            scope_aliases.update(_scope_import_aliases(scope))
        assignments: dict[str, ast.AST] = {}
        torch_load_rebound = any(
            isinstance(item, (ast.Assign, ast.AnnAssign))
            and any(
                _normalized_reference_name(target, scope_aliases) == "torch.load"
                for target in (
                    item.targets
                    if isinstance(item, ast.Assign)
                    else ([item.target] if item.target is not None else [])
                )
            )
            for item in _scope_nodes(scope)
        )
        scope_rebound = {
            name
            for item in _scope_nodes(scope)
            if isinstance(item, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
            for name in _assigned_names(item)
        }
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope_rebound.update(argument.arg for argument in scope.args.args)
            scope_rebound.update(argument.arg for argument in scope.args.posonlyargs)
            scope_rebound.update(argument.arg for argument in scope.args.kwonlyargs)
            if scope.args.vararg is not None:
                scope_rebound.add(scope.args.vararg.arg)
            if scope.args.kwarg is not None:
                scope_rebound.add(scope.args.kwarg.arg)
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                for variable in _assigned_names(node):
                    assignments[variable] = node.value
            if (
                not isinstance(node, ast.Call)
                or not node.args
                or _statically_unreachable(node, parents)
            ):
                continue
            if _normalized_call_name(node, scope_aliases) != "torch.load":
                continue
            if torch_load_rebound:
                continue
            root = node.func.value if isinstance(node.func, ast.Attribute) else node.func
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in rebound | scope_rebound:
                continue
            if any(keyword.arg == "pickle_module" for keyword in node.keywords):
                continue
            if any(keyword.arg is None for keyword in node.keywords):
                continue
            weights = [keyword.value for keyword in node.keywords if keyword.arg == "weights_only"]
            if (
                len(weights) != 1
                or not isinstance(weights[0], ast.Constant)
                or weights[0].value is not False
            ):
                continue
            relative = _torch_model_path(
                node.args[0],
                assignments,
                scope_aliases,
                allow_cwd=allow_cwd,
            )
            if relative is None or relative[0].suffix.lower() not in {".pt", ".pth"}:
                continue
            target = (PurePosixPath(source_path).parent / relative[0]).as_posix()
            reducers = dangerous_models.get(target)
            if reducers:
                results[id(node)] = (target, reducers, id(node) in reachable)
    return results


def _native_executable_format(path: Path, size: int) -> str | None:
    with path.open("rb") as handle:
        header = handle.read(64)
        if header.startswith(b"\x7fELF"):
            return "elf"
        if header[:4] in MACH_O_MAGICS:
            return "mach-o"
        if len(header) < 64 or not header.startswith(b"MZ"):
            return None
        pe_offset = int.from_bytes(header[60:64], "little")
        if pe_offset > size - 4:
            return None
        handle.seek(pe_offset)
        return "pe" if handle.read(4) == b"PE\0\0" else None


def _current_module_reference(node: ast.AST, aliases: Mapping[str, str]) -> bool:
    return (
        isinstance(node, ast.Subscript)
        and _normalized_reference_name(node.value, aliases) == "sys.modules"
        and isinstance(node.slice, ast.Name)
        and node.slice.id == "__name__"
    )


def _ctypes_reference(
    node: ast.AST,
    aliases: Mapping[str, str],
    variables: frozenset[str] | set[str],
) -> bool:
    if isinstance(node, ast.Name) and node.id in variables:
        return True
    if isinstance(node, ast.Name) and aliases.get(node.id) == "ctypes":
        return True
    return (
        isinstance(node, ast.Call)
        and _normalized_call_name(node, dict(aliases)) == "getattr"
        and len(node.args) >= 2
        and _current_module_reference(node.args[0], aliases)
        and _static_string(node.args[1]) == "ctypes"
    )


def _ctypes_loader_name(
    node: ast.Call,
    aliases: Mapping[str, str],
    variables: frozenset[str] | set[str],
) -> str | None:
    name = _normalized_call_name(node, dict(aliases))
    if name in CTYPES_NATIVE_LOADERS:
        return name
    if not isinstance(node.func, ast.Call):
        return None
    factory = node.func
    if (
        _normalized_call_name(factory, dict(aliases)) != "getattr"
        or len(factory.args) < 2
        or not _ctypes_reference(factory.args[0], aliases, variables)
    ):
        return None
    loader = _static_string(factory.args[1])
    if loader not in {"CDLL", "PyDLL", "WinDLL"}:
        return None
    return f"ctypes.{loader}"


def _matching_native_payload(
    source_path: str,
    relative: PurePosixPath,
    native_payloads: Mapping[str, str],
) -> tuple[str, str] | None:
    exact = (PurePosixPath(source_path).parent / relative).as_posix()
    if exact in native_payloads:
        return exact, native_payloads[exact]
    parent = PurePosixPath(source_path).parent.name
    suffix = ((parent,) if parent else ()) + relative.parts
    matches = [
        (path, executable_format)
        for path, executable_format in native_payloads.items()
        if len(PurePosixPath(path).parts) >= len(suffix)
        and PurePosixPath(path).parts[-len(suffix) :] == suffix
    ]
    return matches[0] if len(matches) == 1 else None


def _native_payload_load_calls(
    sources: Mapping[str, str],
    native_payloads: Mapping[str, str],
    backend_files: frozenset[str],
) -> dict[str, dict[tuple[int, int], tuple[str, str, str]]]:
    result: dict[str, dict[tuple[int, int], tuple[str, str, str]]] = {}
    if not native_payloads:
        return result
    for source_path, source in sources.items():
        entry_point = _entry_point(source_path, backend_files)
        if not source_path.endswith(".py") or entry_point in {"development", "build_metadata"}:
            continue
        if "ctypes" not in source or "__file__" not in source:
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = parse_python(source, filename=source_path)
        except (SyntaxError, ValueError):
            continue
        reachable = (
            _build_source_reachable_nodes(tree)
            if entry_point == "build"
            else _import_reachable_nodes(tree)
        )
        aliases = _reachable_import_aliases(tree, reachable)
        if not any(value == "ctypes" or value.startswith("ctypes.") for value in aliases.values()):
            continue
        scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
        scopes.extend(
            node
            for node in ast_nodes(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        )
        for scope in scopes:
            paths: dict[str, PurePosixPath] = {}
            ctypes_variables: set[str] = set()
            for node in _scope_nodes(scope):
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                    assigned = _assigned_names(node)
                    path_value = _anchored_local_path(node.value, paths, aliases)
                    ctypes_value = _ctypes_reference(node.value, aliases, ctypes_variables)
                    for name in assigned:
                        if path_value is None:
                            paths.pop(name, None)
                        else:
                            paths[name] = path_value
                        if ctypes_value:
                            ctypes_variables.add(name)
                        else:
                            ctypes_variables.discard(name)
                if not isinstance(node, ast.Call) or id(node) not in reachable or not node.args:
                    continue
                loader = _ctypes_loader_name(node, aliases, ctypes_variables)
                if loader is None:
                    continue
                relative = _anchored_local_path(node.args[0], paths, aliases)
                if relative is None or relative.suffix.lower() != ".py":
                    continue
                target = _matching_native_payload(source_path, relative, native_payloads)
                if target is not None:
                    result.setdefault(source_path, {})[(node.lineno, node.col_offset)] = (
                        target[0],
                        target[1],
                        loader,
                    )
    return result


def _bundled_native_execution_calls(
    tree: ast.Module,
    aliases: Mapping[str, str],
    source_path: str,
    native_payloads: Mapping[str, str],
    reachable: set[int],
) -> dict[int, tuple[str, str, str]]:
    """Find reachable process calls that launch an exact bundled native executable."""

    if not native_payloads or not reachable:
        return {}
    result: dict[int, tuple[str, str, str]] = {}
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )

    def target_names(target: ast.AST) -> set[str]:
        return {
            item.id
            for item in ast.walk(target)
            if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del))
        }

    def merge_states(
        states: list[dict[str, frozenset[PurePosixPath]]],
    ) -> dict[str, frozenset[PurePosixPath]]:
        merged: dict[str, set[PurePosixPath]] = {}
        for state in states:
            for variable, options in state.items():
                merged.setdefault(variable, set()).update(options)
        return {variable: frozenset(options) for variable, options in merged.items()}

    def inspect_calls(node: ast.AST, paths: dict[str, frozenset[PurePosixPath]]) -> None:
        for item in _executable_nodes(node):
            if not isinstance(item, ast.Call) or id(item) not in reachable:
                continue
            name = _normalized_call_name(item, dict(aliases))
            if name not in PROCESS_CALLS:
                continue
            program = _process_program_expression(item, name)
            if program is None:
                continue
            matches = {
                target
                for relative in _anchored_local_path_options(program, paths, aliases)
                if (target := _matching_native_payload(source_path, relative, native_payloads))
                is not None
            }
            if matches:
                target = min(matches)
                result[id(item)] = (target[0], target[1], name)

    def visit_block(
        statements: list[ast.stmt], initial: dict[str, frozenset[PurePosixPath]]
    ) -> dict[str, frozenset[PurePosixPath]]:
        paths = dict(initial)
        for statement in statements:
            if isinstance(statement, ast.If):
                inspect_calls(statement.test, paths)
                paths = merge_states(
                    [
                        visit_block(statement.body, dict(paths)),
                        visit_block(statement.orelse, dict(paths)),
                    ]
                )
                continue
            if isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
                expression = statement.test if isinstance(statement, ast.While) else statement.iter
                inspect_calls(expression, paths)
                loop_state = dict(paths)
                if isinstance(statement, (ast.For, ast.AsyncFor)):
                    for variable in target_names(statement.target):
                        loop_state.pop(variable, None)
                paths = merge_states(
                    [
                        paths,
                        visit_block(statement.body, loop_state),
                        visit_block(statement.orelse, dict(paths)),
                    ]
                )
                continue
            if isinstance(statement, (ast.With, ast.AsyncWith)):
                for item in statement.items:
                    inspect_calls(item.context_expr, paths)
                    if item.optional_vars is not None:
                        for variable in target_names(item.optional_vars):
                            paths.pop(variable, None)
                paths = visit_block(statement.body, paths)
                continue
            if isinstance(statement, (ast.Try, ast.TryStar)):
                success = visit_block(statement.body, dict(paths))
                success = visit_block(statement.orelse, success)
                outcomes = [success]
                for handler in statement.handlers:
                    handler_state = dict(paths)
                    if handler.name:
                        handler_state.pop(handler.name, None)
                    outcomes.append(visit_block(handler.body, handler_state))
                paths = visit_block(statement.finalbody, merge_states(outcomes))
                continue
            if isinstance(statement, ast.Match):
                inspect_calls(statement.subject, paths)
                outcomes = [dict(paths)]
                for case in statement.cases:
                    case_state = dict(paths)
                    if case.guard is not None:
                        inspect_calls(case.guard, case_state)
                    outcomes.append(visit_block(case.body, case_state))
                paths = merge_states(outcomes)
                continue
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue

            inspect_calls(statement, paths)
            if isinstance(statement, (ast.Assign, ast.AnnAssign)) and statement.value is not None:
                options = _anchored_local_path_options(statement.value, paths, aliases)
                for variable in _assigned_names(statement):
                    if options:
                        paths[variable] = options
                    else:
                        paths.pop(variable, None)
            elif isinstance(statement, ast.AugAssign):
                for variable in target_names(statement.target):
                    paths.pop(variable, None)
            elif isinstance(statement, ast.Delete):
                for target in statement.targets:
                    for variable in target_names(target):
                        paths.pop(variable, None)
        return paths

    for scope in scopes:
        visit_block(scope.body, {})
    return result


def _local_python_script_download_calls(
    sources: Mapping[str, str],
    backend_files: frozenset[str],
) -> dict[str, frozenset[tuple[int, int]]]:
    python_sources = {path: source for path, source in sources.items() if path.endswith(".py")}
    target_results: dict[str, bool] = {}
    result: dict[str, set[tuple[int, int]]] = {}
    for source_path, source in python_sources.items():
        if _entry_point(source_path, backend_files) != "runtime":
            continue
        if (
            "__file__" not in source
            or not any(marker in source for marker in ("executable", "python"))
            or not any(
                marker in source for marker in ("subprocess", "os.popen", "os.spawn", "os.system")
            )
        ):
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = parse_python(source, filename=source_path)
        except (SyntaxError, ValueError):
            continue
        aliases = _import_aliases(tree)
        reachable = _import_reachable_nodes(tree)
        scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
        scopes.extend(
            node
            for node in ast_nodes(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        )
        for scope in scopes:
            paths: dict[str, PurePosixPath] = {}
            for node in _scope_nodes(scope):
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                    value = _anchored_local_path(node.value, paths, aliases)
                    assigned = _assigned_names(node)
                    for name in assigned:
                        if value is None:
                            paths.pop(name, None)
                        else:
                            paths[name] = value
                if (
                    not isinstance(node, ast.Call)
                    or id(node) not in reachable
                    or _normalized_call_name(node, aliases) not in PROCESS_CALLS
                    or not _has_python_interpreter(node, aliases)
                ):
                    continue
                for item in (item for argument in node.args for item in ast.walk(argument)):
                    if not isinstance(item, ast.Name) or item.id not in paths:
                        continue
                    relative = paths[item.id]
                    target = (PurePosixPath(source_path).parent / relative).as_posix()
                    if (
                        target not in python_sources
                        or _entry_point(target, backend_files) == "development"
                    ):
                        continue
                    dangerous = target_results.get(target)
                    if dangerous is None:
                        dangerous = _source_has_reachable_network_and_process(
                            python_sources[target], script=True
                        )
                        target_results[target] = dangerous
                    if dangerous:
                        result.setdefault(source_path, set()).add((node.lineno, node.col_offset))
                        break
    return {path: frozenset(locations) for path, locations in result.items()}


def _reachable_local_python_script_targets(
    source_path: str,
    tree: ast.Module,
    aliases: Mapping[str, str],
    available_paths: frozenset[str] | set[str],
    reachable: set[int],
) -> frozenset[str]:
    """Resolve exact ``__file__``-anchored scripts launched by Python."""

    result: set[str] = set()
    scopes: list[ast.Module | ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef] = [tree]
    scopes.extend(
        node
        for node in ast_nodes(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    )
    for scope in scopes:
        paths: dict[str, PurePosixPath] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                value = _anchored_local_path(node.value, paths, aliases)
                for name in _assigned_names(node):
                    if value is None:
                        paths.pop(name, None)
                    else:
                        paths[name] = value
            if not isinstance(node, ast.Call) or id(node) not in reachable:
                continue
            script = _python_script_expression(node, aliases)
            if script is None:
                continue
            relative = _anchored_local_path(script, paths, aliases)
            if relative is None:
                continue
            target = (PurePosixPath(source_path).parent / relative).as_posix()
            if target != source_path and target in available_paths:
                result.add(target)
    return frozenset(result)


def _build_targets(
    sources: Mapping[str, str],
    backend_files: frozenset[str],
    extensionless_scripts: frozenset[str] = frozenset(),
    pep517_backend_files: frozenset[str] = frozenset(),
) -> tuple[
    dict[str, frozenset[str]],
    dict[str, frozenset[str]],
    frozenset[str],
    frozenset[str],
]:
    """Propagate build reachability through unambiguous local calls and imports."""

    python_paths = {path for path in sources if path.endswith(".py")}
    module_index = _local_module_index(frozenset(python_paths))
    trees: dict[str, ast.Module | None] = {}
    aliases_by_path: dict[str, dict[str, str]] = {}

    def parsed_tree(source_path: str) -> ast.Module | None:
        if source_path in trees:
            return trees[source_path]
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = parse_python(sources[source_path], filename=source_path)
        except (SyntaxError, ValueError):
            trees[source_path] = None
            return None
        trees[source_path] = tree
        aliases_by_path[source_path] = _import_aliases(tree)
        return tree

    function_targets: dict[str, set[str]] = {
        path: set(PEP517_BUILD_HOOKS) for path in python_paths & pep517_backend_files
    }
    class_targets: dict[str, set[str]] = {}
    for config_path, source in sources.items():
        if _metadata_filename(config_path) != "pyproject.toml":
            continue
        try:
            build_system = tomllib.loads(source).get("build-system", {})
        except (TypeError, tomllib.TOMLDecodeError):
            continue
        backend = build_system.get("build-backend") if isinstance(build_system, Mapping) else None
        if not isinstance(backend, str) or ":" not in backend:
            continue
        module, reference = backend.split(":", 1)
        object_name = reference.split(".", 1)[0].strip()
        if re.fullmatch(r"[A-Za-z_]\w*", object_name) is None:
            continue
        matches = _local_module_matches_near(config_path, module.strip(), module_index)
        for target in matches & pep517_backend_files:
            tree = parsed_tree(target)
            if tree is None:
                continue
            constructors = {
                _normalized_reference_name(node.value.func, aliases_by_path[target]).rsplit(".", 1)[
                    -1
                ]
                for node in tree.body
                if isinstance(node, (ast.Assign, ast.AnnAssign))
                and node.value is not None
                and object_name in _assigned_names(node)
                and isinstance(node.value, ast.Call)
            }
            class_names = {node.name for node in tree.body if isinstance(node, ast.ClassDef)}
            for class_name in constructors & class_names:
                class_targets.setdefault(target, set()).add(f"{class_name}:pep517")
    import_targets: set[str] = set()
    script_targets: set[str] = set()
    pending = [path for path in python_paths if _entry_point(path, backend_files) == "build"]
    queued = set(pending)
    processed: dict[str, tuple[bool, frozenset[str], frozenset[str], bool]] = {}

    def enqueue(path: str) -> None:
        if path not in queued:
            pending.append(path)
            queued.add(path)

    def reexported_function_target(
        source_path: str,
        function: str,
    ) -> tuple[str, str] | None:
        visited: set[tuple[str, str]] = set()
        followed_reexport = False
        while (source_path, function) not in visited:
            visited.add((source_path, function))
            tree = parsed_tree(source_path)
            if tree is None:
                return None
            definitions = [
                node
                for node in tree.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == function
            ]
            if definitions:
                if not followed_reexport:
                    return None
                if len(definitions) != 1:
                    return None
                definition = definitions[0]
                if isinstance(definition, ast.AsyncFunctionDef) or any(
                    isinstance(item, (ast.Yield, ast.YieldFrom))
                    for item in _executable_nodes(definition)
                ):
                    return None
                return source_path, function
            reassigned = {
                name
                for node in _scope_nodes(tree)
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
                for name in _assigned_names(node)
            }
            reassigned.update(
                node.target.id
                for node in _scope_nodes(tree)
                if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name)
            )
            reassigned.update(
                target.id
                for node in _scope_nodes(tree)
                if isinstance(node, ast.Delete)
                for target in node.targets
                if isinstance(target, ast.Name)
            )
            if function in reassigned:
                return None
            imports = [
                (node, item)
                for node in tree.body
                if isinstance(node, ast.ImportFrom) and node.module
                for item in node.names
                if item.name != "*" and (item.asname or item.name) == function
            ]
            if len(imports) != 1:
                return None
            imported_from, imported_name = imports[0]
            matches = (
                _relative_module_matches(
                    source_path,
                    imported_from.level,
                    imported_from.module or "",
                    python_paths,
                )
                if imported_from.level
                else _local_module_matches(imported_from.module or "", module_index)
            )
            if len(matches) != 1:
                return None
            source_path = next(iter(matches))
            if _entry_point(source_path, backend_files) == "development":
                return None
            function = imported_name.name
            followed_reexport = True
        return None

    def resolved_function_target(
        source_path: str, module: str, function: str
    ) -> tuple[str, str] | None:
        matches = _local_module_matches_near(source_path, module, module_index)
        if len(matches) != 1:
            return None
        target = next(iter(matches))
        if _entry_point(target, backend_files) == "development":
            return None
        return reexported_function_target(target, function) or (target, function)

    while pending:
        source_path = pending.pop()
        queued.remove(source_path)
        tree = parsed_tree(source_path)
        if tree is None:
            continue
        state = (
            source_path in import_targets,
            frozenset(function_targets.get(source_path, set())),
            frozenset(class_targets.get(source_path, set())),
            source_path in script_targets,
        )
        if processed.get(source_path) == state:
            continue
        processed[source_path] = state

        reachable: set[int] = set()
        if _entry_point(source_path, backend_files) == "build":
            reachable.update(_build_source_reachable_helpers(tree))
        if state[0]:
            reachable.update(_import_reachable_nodes(tree))
        reachable.update(_reachable_function_nodes(tree, set(state[1])))
        reachable.update(_registered_class_reachable_nodes(tree, state[2]))
        if state[3]:
            reachable.update(_script_reachable_nodes(tree))
        if not reachable:
            continue

        aliases = aliases_by_path[source_path]
        if _entry_point(source_path, backend_files) == "build":
            for call in (node for node in ast_nodes(tree) if isinstance(node, ast.Call)):
                call_name = _normalized_call_name(call, aliases)
                if call_name != "setup" and not call_name.endswith(".setup"):
                    continue
                for keyword in call.keywords:
                    if keyword.arg != "cmdclass":
                        continue
                    for reference_node in ast.walk(keyword.value):
                        if not isinstance(reference_node, (ast.Name, ast.Attribute)):
                            continue
                        reference = _normalized_reference_name(reference_node, aliases)
                        module, separator, class_name = reference.rpartition(".")
                        if not separator or not module or not class_name:
                            continue
                        matches = _local_module_matches_near(source_path, module, module_index)
                        if len(matches) != 1:
                            continue
                        target = next(iter(matches))
                        target_tree = parsed_tree(target)
                        if target_tree is None or not any(
                            isinstance(node, ast.ClassDef) and node.name == class_name
                            for node in target_tree.body
                        ):
                            continue
                        classes = class_targets.setdefault(target, set())
                        if class_name not in classes:
                            classes.add(class_name)
                            enqueue(target)
        for target in _reachable_local_python_script_targets(
            source_path,
            tree,
            aliases,
            extensionless_scripts,
            reachable,
        ):
            if (
                _entry_point(target, backend_files) != "development"
                and target not in script_targets
            ):
                script_targets.add(target)
                enqueue(target)
        for name in _started_callable_references(tree, aliases, reachable):
            module, separator, function = name.rpartition(".")
            if not separator or not module or not function:
                continue
            resolved = resolved_function_target(source_path, module, function)
            if resolved is None:
                continue
            target, function = resolved
            if target == source_path:
                continue
            functions = function_targets.setdefault(target, set())
            if function not in functions:
                functions.add(function)
                enqueue(target)
        for node in ast_nodes(tree):
            if id(node) not in reachable:
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for target in _local_import_targets(
                    source_path,
                    node,
                    python_paths,
                    module_index,
                ):
                    if (
                        target != source_path
                        and _entry_point(target, backend_files) != "development"
                        and target not in import_targets
                    ):
                        import_targets.add(target)
                        enqueue(target)
                continue
            if not isinstance(node, ast.Call):
                continue
            launched_module = _python_module_command(node, aliases)
            if launched_module is not None:
                matches = _local_module_script_matches(source_path, launched_module, module_index)
                if len(matches) == 1:
                    target = next(iter(matches))
                    if (
                        target != source_path
                        and _entry_point(target, backend_files) != "development"
                        and target not in script_targets
                    ):
                        script_targets.add(target)
                        enqueue(target)
            name = _normalized_call_name(node, aliases)
            module, separator, function = name.rpartition(".")
            if not separator or not module or not function:
                continue
            resolved = resolved_function_target(source_path, module, function)
            if resolved is None:
                continue
            target, function = resolved
            if target == source_path:
                continue
            functions = function_targets.setdefault(target, set())
            if function not in functions:
                functions.add(function)
                enqueue(target)
    return (
        {path: frozenset(functions) for path, functions in function_targets.items()},
        {path: frozenset(classes) for path, classes in class_targets.items()},
        frozenset(import_targets),
        frozenset(script_targets),
    )


def _extensionless_python_script_targets(
    sources: Mapping[str, str],
    available_paths: frozenset[str] | set[str],
    backend_files: frozenset[str],
    pep517_backend_files: frozenset[str] = frozenset(),
) -> frozenset[str]:
    extensionless = {
        path for path in available_paths if not PurePosixPath(path).suffix and path not in sources
    }
    if not extensionless:
        return frozenset()
    build_targets, _, build_imports, build_scripts = _build_targets(
        sources,
        backend_files,
        pep517_backend_files=pep517_backend_files,
    )
    result: set[str] = set()
    for source_path, source in sources.items():
        if not source_path.endswith(".py"):
            continue
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = parse_python(source, filename=source_path)
        except (SyntaxError, ValueError):
            continue
        reachable = set(_reachable_function_nodes(tree, set(build_targets.get(source_path, ()))))
        if _entry_point(source_path, backend_files) == "build":
            reachable.update(_build_source_reachable_nodes(tree))
        if source_path in build_imports:
            reachable.update(_import_reachable_nodes(tree))
        if source_path in build_scripts:
            reachable.update(_script_reachable_nodes(tree))
        if not reachable:
            continue
        aliases = _import_aliases(tree)
        result.update(
            _reachable_local_python_script_targets(
                source_path,
                tree,
                aliases,
                extensionless,
                reachable,
            )
        )
    return frozenset(result)


def referenced_extensionless_python_scripts(
    root: Path,
    file_paths: list[str],
    available_paths: Iterable[str] | None = None,
) -> frozenset[str]:
    """Select extensionless files reached by an exact build-time Python launch."""

    available = set(available_paths if available_paths is not None else file_paths)
    if not any(not PurePosixPath(path).suffix for path in available):
        return frozenset()
    resolved_root = root.resolve()
    sources: dict[str, str] = {}
    consumed = 0
    for relative in sorted(path for path in file_paths if path.endswith(".py")):
        try:
            resolved = (root / relative).resolve(strict=True)
            if not resolved.is_relative_to(resolved_root) or not resolved.is_file():
                continue
            size = resolved.stat().st_size
            if size > MAX_FILE_BYTES or consumed + size > MAX_PACKAGE_BYTES:
                continue
            consumed += size
            with tokenize.open(resolved) as source:
                sources[relative] = source.read()
        except (OSError, SyntaxError, UnicodeError, LookupError):
            continue
    if not sources:
        return frozenset()
    backend_files, pep517_backend_files = _backend_file_sets(root, file_paths)
    return _extensionless_python_script_targets(
        sources,
        available,
        backend_files,
        pep517_backend_files,
    )


@parsing_session
def scan_pypi(
    root: Path,
    file_paths: list[str],
    *,
    deadline: float | None = None,
    unscanned: list[str] | None = None,
    distribution_type: str | None = None,
    stats: dict[str, Any] | None = None,
) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Scan without executing package code, sharing one bounded build grace period."""
    required_deadline = deadline + REQUIRED_FILE_GRACE_SECONDS if deadline is not None else None
    skipped: list[dict[str, Any]] = []
    findings: list[Finding] = []
    if stats is not None:
        stats.update(
            input_files=len(file_paths),
            eligible_files=set(),
            analyzed_files=set(),
            phase_seconds={},
        )
    started = time.monotonic()
    token = _FILE_DEADLINE.set(required_deadline)
    try:
        _check_file_deadline(force=True)
        return _scan_pypi(
            root,
            file_paths,
            deadline=deadline,
            required_deadline=required_deadline,
            unscanned=unscanned,
            distribution_type=distribution_type,
            skipped=skipped,
            findings=findings,
            stats=stats,
        )
    except AnalysisBudgetExceeded:
        # Completed hook findings survive a preparation timeout.
        if unscanned is not None:
            pending = (
                stats["eligible_files"] - stats["analyzed_files"]
                if stats is not None
                else set(file_paths)
            )
            unscanned.extend(sorted(pending - set(unscanned)))
        skipped.append({"path": ".", "reason": "package preparation time budget exceeded"})
        return findings, skipped
    finally:
        if stats is not None:
            stats["phase_seconds"]["total"] = time.monotonic() - started
        _FILE_DEADLINE.reset(token)


def _scan_pypi(
    root: Path,
    file_paths: list[str],
    *,
    deadline: float | None,
    required_deadline: float | None,
    unscanned: list[str] | None,
    distribution_type: str | None,
    skipped: list[dict[str, Any]],
    findings: list[Finding],
    stats: dict[str, Any] | None,
) -> tuple[list[Finding], list[dict[str, Any]]]:
    consumed = 0
    read_started = time.monotonic()
    backend_files, pep517_backend_files = (
        (frozenset(), frozenset())
        if distribution_type == "wheel"
        else _backend_file_sets(root, file_paths)
    )
    extensionless_scripts: frozenset[str] = frozenset()
    sources: dict[str, str] = {}
    native_payloads: dict[str, str] = {}
    dangerous_models: dict[str, tuple[str, ...]] = {}
    # Read normal sources once; resolve and read only referenced extensionless files afterward.
    for extensionless_pass in (False, True):
        _check_file_deadline(force=True)
        if extensionless_pass:
            extensionless_scripts = _extensionless_python_script_targets(
                sources,
                set(file_paths),
                backend_files,
                pep517_backend_files,
            )
            paths = sorted(extensionless_scripts)
        else:
            paths = sorted(file_paths)
        if deadline is not None:
            paths.sort(key=lambda path: not _read_regardless_of_budget(path, backend_files))
        for relative in paths:
            metadata_name = _metadata_filename(relative)
            is_config = metadata_name in {"pyproject.toml", "setup.cfg"}
            source_candidate = (
                relative.endswith((".py", ".pth"))
                or metadata_name is not None
                or relative in extensionless_scripts
            )
            native_candidate = PurePosixPath(relative).suffix.lower() == ".exe"
            model_candidate = PurePosixPath(relative).suffix.lower() in {".pt", ".pth"}
            if not source_candidate and not native_candidate and not model_candidate:
                continue
            if stats is not None:
                stats["eligible_files"].add(relative)
            cutoff = (
                required_deadline
                if _read_regardless_of_budget(relative, backend_files)
                else deadline
            )
            if cutoff is not None and time.monotonic() > cutoff:
                if unscanned is not None:
                    unscanned.append(relative)
                continue
            path = root / relative
            try:
                resolved = path.resolve(strict=True)
                if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
                    skipped.append({"path": relative, "reason": "outside extracted root"})
                    continue
                size = resolved.stat().st_size
                if size > MAX_FILE_BYTES or consumed + size > MAX_PACKAGE_BYTES:
                    skipped.append(
                        {"path": relative, "reason": "read limit exceeded", "size_bytes": size}
                    )
                    continue
                consumed += size
                if model_candidate:
                    recognized_model, reducers = _dangerous_torch_pickle_reducers(resolved)
                    if reducers:
                        dangerous_models[relative] = reducers
                    if recognized_model or PurePosixPath(relative).suffix.lower() == ".pt":
                        if stats is not None:
                            stats["analyzed_files"].add(relative)
                        continue
                if (
                    relative.endswith(".py")
                    or relative in extensionless_scripts
                    or native_candidate
                ):
                    executable_format = _native_executable_format(resolved, size)
                    if executable_format is not None:
                        native_payloads[relative] = executable_format
                        if stats is not None:
                            stats["analyzed_files"].add(relative)
                        if relative.endswith(".py") or relative in extensionless_scripts:
                            sources[relative] = ""
                        continue
                    if native_candidate:
                        if stats is not None:
                            stats["analyzed_files"].add(relative)
                        continue
                if relative.endswith(".py") or relative in extensionless_scripts:
                    with tokenize.open(resolved) as source:
                        text = source.read()
                else:
                    text = resolved.read_text(
                        encoding="utf-8-sig",
                        errors="strict" if is_config else "replace",
                    )
            except (SyntaxError, UnicodeError, LookupError) as error:
                skipped.append(
                    {
                        "path": relative,
                        "reason": (
                            "package metadata decoding failed: "
                            if is_config
                            else "Python source decoding failed: "
                        )
                        + type(error).__name__,
                    }
                )
                continue
            except OSError as error:
                skipped.append({"path": relative, "reason": type(error).__name__})
                continue
            if is_config:
                try:
                    if metadata_name == "pyproject.toml":
                        _load_pyproject(text)
                    else:
                        config_parser = configparser.ConfigParser(interpolation=None)
                        config_parser.read_string(text)
                except (tomllib.TOMLDecodeError, configparser.Error, TypeError) as error:
                    skipped.append(
                        {
                            "path": relative,
                            "reason": f"package metadata analysis failed: {type(error).__name__}",
                        }
                    )
                    continue
            sources[relative] = text

    if stats is not None:
        stats["phase_seconds"]["read"] = time.monotonic() - read_started
    from .pypi_install_hooks import analyze_install_hooks

    hook_started = time.monotonic()
    hook_analysis = analyze_install_hooks(
        {}
        if distribution_type == "wheel"
        else {
            path: source
            for path, source in sources.items()
            if path.endswith(".py") or path in extensionless_scripts
        },
        packaged_setup_modules(file_paths),
        deadline=required_deadline,
    )
    findings.extend(hook_analysis.findings)
    skipped.extend(hook_analysis.diagnostics)
    if stats is not None:
        stats["phase_seconds"]["hooks"] = time.monotonic() - hook_started

    prepare_started = time.monotonic()
    _check_file_deadline(force=True)
    build_targets, build_classes, build_imports, build_scripts = _build_targets(
        sources,
        backend_files,
        extensionless_scripts,
        pep517_backend_files,
    )
    _check_file_deadline(force=True)
    generated_pth_sources = _generated_pth_sources(sources, backend_files)
    _check_file_deadline(force=True)
    startup_targets = _pth_startup_function_targets(
        {**sources, **generated_pth_sources}, backend_files
    )
    _check_file_deadline(force=True)
    runtime_import_sources = _runtime_import_sources(
        sources, backend_files, stats=stats
    ) | _pth_import_sources({**sources, **generated_pth_sources}, backend_files)
    _check_file_deadline(force=True)
    import_time_targets = _import_time_function_targets(
        sources,
        backend_files,
        runtime_import_sources,
    )
    _check_file_deadline(force=True)
    console_targets = _console_function_targets(sources)
    _check_file_deadline(force=True)
    local_script_downloads = _local_python_script_download_calls(sources, backend_files)
    _check_file_deadline(force=True)
    native_payload_loads = _native_payload_load_calls(sources, native_payloads, backend_files)
    if stats is not None:
        stats["phase_seconds"]["prepare"] = time.monotonic() - prepare_started

    required_paths = (
        set(backend_files)
        | set(build_targets)
        | set(build_classes)
        | set(build_imports)
        | set(build_scripts)
    )

    def priority(path: str) -> int:
        if path in required_paths or _read_regardless_of_budget(path, backend_files):
            return 0
        if path in runtime_import_sources or path in startup_targets or path in import_time_targets:
            return 1
        return 3 if _entry_point(path, backend_files) == "development" else 2

    items = sorted(sources.items())
    items.sort(key=lambda item: priority(item[0]))
    analyze_started = time.monotonic()
    for relative, text in items:
        if relative in native_payloads:
            continue
        # Reading is fast; this per-file analysis is where the time goes. A budget checked
        # only while reading would let a large sdist be read quickly and then analysed for
        # far too long.
        file_deadline = required_deadline if priority(relative) == 0 else deadline
        if file_deadline is not None and time.monotonic() > file_deadline:
            if unscanned is not None:
                unscanned.append(relative)
            continue
        entry_point = _entry_point(relative, backend_files)
        if relative in extensionless_scripts and relative in build_scripts:
            entry_point = "build"
        file_findings: list[Finding] = []
        token = _FILE_DEADLINE.set(file_deadline)
        diagnostics_token = _SCAN_DIAGNOSTICS.set((relative, skipped))
        try:
            _check_file_deadline(force=True)
            if relative.endswith(".py") or relative in extensionless_scripts:
                with file_analysis(text, relative):
                    file_findings.extend(_source_findings(relative, text, entry_point))
                    _ast_findings(
                        relative,
                        text,
                        entry_point,
                        import_source=relative in runtime_import_sources,
                        build_functions=build_targets.get(relative, frozenset()),
                        build_classes=build_classes.get(relative, frozenset()),
                        build_import=relative in build_imports,
                        build_script=relative in build_scripts,
                        local_script_downloads=local_script_downloads.get(relative, frozenset()),
                        native_payload_loads=native_payload_loads.get(relative),
                        startup_functions=(
                            startup_targets.get(relative, frozenset())
                            | import_time_targets.get(relative, frozenset())
                        ),
                        native_payloads=native_payloads,
                        parse_errors=skipped,
                        console_functions=console_targets.get(relative, frozenset()),
                        dangerous_models=dangerous_models,
                        build_cwd_anchor=(
                            entry_point == "build"
                            and PurePosixPath(relative).name.lower() == "setup.py"
                            and (PurePosixPath(relative).parent / "__init__.py").as_posix()
                            not in sources
                        ),
                        into=file_findings,
                    )
            elif relative.endswith(".pth"):
                file_findings.extend(_pth_findings(relative, text))
            else:
                file_findings.extend(_config_findings(relative, text))
        except AnalysisBudgetExceeded:
            if unscanned is not None:
                unscanned.append(relative)
        else:
            if stats is not None and not any(item["path"] == relative for item in skipped):
                stats["analyzed_files"].add(relative)
        finally:
            _SCAN_DIAGNOSTICS.reset(diagnostics_token)
            _FILE_DEADLINE.reset(token)
        findings.extend(file_findings)

    from .pypi_agent_hooks import agent_hook_findings

    with contextlib.suppress(AnalysisBudgetExceeded):
        findings.extend(
            agent_hook_findings(
                sources,
                lambda relative: _entry_point(relative, backend_files),
                set(build_imports)
                | set(build_scripts)
                | set(runtime_import_sources)
                | {path for path in sources if PurePosixPath(path).name.lower() == "setup.py"},
                {
                    path: set(build_targets.get(path, ()))
                    | set(build_classes.get(path, ()))
                    | set(startup_targets.get(path, ()))
                    | set(import_time_targets.get(path, ()))
                    for path in sources
                },
            )
        )

    if stats is not None:
        stats["phase_seconds"]["source"] = time.monotonic() - analyze_started

    unique: dict[tuple, Finding] = {}
    for finding in findings:
        unique.setdefault(finding.identity, finding)
    return list(unique.values()), skipped
