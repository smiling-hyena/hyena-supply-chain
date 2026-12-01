"""Finds what is actually executed in an install script command.

It handles both forms malicious packages use:
  1. ``node -e "...code..."`` -- the payload file is embedded as a string inside the inline code.
     e.g. node -e "...spawnSync(process.execPath,['scripts/predeploy.js'])..."
         && node lib/validate.js
        -> the real payload is scripts/predeploy.js, but plain token matching catches only the later part.
  2. ``npm run <name>`` -- the hook calls another npm script and the real behavior happens inside it.
     e.g. postinstall: npm run clean && npm run build

A ``node-gyp`` call is returned as a fact of tool use so the caller can analyze ``binding.gyp``.
Local files run directly by Python, PowerShell or a shell are also scanned as text regardless of language.
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

SCRIPT_EXTENSIONS = (".js", ".mjs", ".cjs")
NODE_BINS = frozenset({"node", "nodejs"})
SHELL_BINS = frozenset({"bash", "dash", "sh", "zsh"})
SCRIPT_INTERPRETERS = frozenset({"python", "python3", "py", "powershell", "pwsh"})
EVAL_FLAGS = frozenset({"-e", "--eval", "-p", "--print"})
INTERPRETER_EVAL_FLAGS = frozenset({"-c", "-command", "--command"})
RUNNERS = frozenset({"npm", "pnpm", "yarn", "bun"})
RUN_SUBCOMMANDS = frozenset({"run", "run-script", "rum", "urn"})
# Subcommands that run the script of the same name without `run`, like `npm test`.
RUN_SHORTCUTS = {
    "test": "test",
    "t": "test",
    "tst": "test",
    "start": "start",
    "stop": "stop",
    "restart": "restart",
}
# pnpm and bun also accept `pnpm <script>`. If the name overlaps with their own subcommand, the
# subcommand wins.
RUNNER_BUILTINS = frozenset(
    {
        "add",
        "audit",
        "build",
        "create",
        "dlx",
        "exec",
        "i",
        "init",
        "install",
        "link",
        "publish",
        "remove",
        "rm",
        "update",
        "upgrade",
        "x",
    }
)
NODE_GYP_NAMES = frozenset({"node-gyp", "node-gyp.cmd", "node-gyp.exe"})

# Cap for npm run chains that call each other in a cycle.
MAX_SCRIPT_DEPTH = 5

_STRING_LITERAL = re.compile(r"""['"`]([^'"`\n]+)['"`]""")
_WHITESPACE = re.compile(r"\s")
_MAX_NESTED_MANIFEST_BYTES = 1024 * 1024


@dataclass(frozen=True, slots=True)
class ResolvedFile:
    rel_path: str
    abs_path: Path
    via: str


@dataclass(frozen=True, slots=True)
class InlineSnippet:
    code: str
    via: str


@dataclass(frozen=True, slots=True)
class NestedCommand:
    """The command string of another script that the hook called with `npm run`."""

    script_name: str
    command: str
    via: str


@dataclass
class ResolveState:
    files: list[ResolvedFile] = field(default_factory=list)
    inline_snippets: list[InlineSnippet] = field(default_factory=list)
    commands: list[NestedCommand] = field(default_factory=list)
    visited_scripts: set[str] = field(default_factory=set)
    tools: set[str] = field(default_factory=set)
    depth: int = 0


def split_top_level(command: str) -> list[str]:
    """Splits commands on ``&&``, ``||`` and ``;``. Delimiters inside quotes are ignored.

    A single pipe (``|``) is not split, because the ``curl ... | sh`` form must be seen as one signal.
    """

    parts: list[str] = []
    current = ""
    quote: str | None = None
    index = 0

    while index < len(command):
        char = command[index]
        if quote is not None:
            current += char
            if char == quote and (index == 0 or command[index - 1] != "\\"):
                quote = None
            index += 1
            continue
        if char in ("'", '"', "`"):
            quote = char
            current += char
            index += 1
            continue
        if char == "&" and command[index : index + 2] == "&&":
            parts.append(current)
            current = ""
            index += 2
            continue
        if char == "|" and command[index : index + 2] == "||":
            parts.append(current)
            current = ""
            index += 2
            continue
        if char == ";":
            parts.append(current)
            current = ""
            index += 1
            continue
        current += char
        index += 1

    parts.append(current)
    return [part.strip() for part in parts if part.strip()]


def tokenize(segment: str) -> list[str]:
    """Splits tokens on whitespace while respecting quotes, and strips the quotes from token values.

    This is to get the code in ``node -e "code"`` as one whole token.
    """

    tokens: list[str] = []
    current = ""
    quote: str | None = None
    saw_quote = False

    def flush() -> None:
        nonlocal current, saw_quote
        if current or saw_quote:
            tokens.append(current)
        current = ""
        saw_quote = False

    for index, char in enumerate(segment):
        if quote is not None:
            if char == quote and (index == 0 or segment[index - 1] != "\\"):
                quote = None
                continue
            current += char
            continue
        if char in ("'", '"', "`"):
            quote = char
            saw_quote = True
            continue
        if _WHITESPACE.match(char):
            flush()
            continue
        current += char

    flush()
    return tokens


def _normalized(value: str) -> str:
    """Normalize different spellings of the same file, such as `./a//b/`, to `a/b` so the scan locations do not split in two."""

    joined = posixpath.normpath(value.replace("\\", "/"))
    return "" if joined == "." else joined


def case_variant(candidate: Path) -> Path | None:
    """When `candidate` does not exist, the file in the same directory whose name differs only in case, if there is exactly one regular file like that.

    On case-insensitive file systems (the Windows and macOS defaults), `Index.js` is opened by `index.js`.
    If there are two or more, it is unknown which would be opened, so no link is made. Directory names must match exactly.
    """

    name = candidate.name.lower()
    try:
        matches = [
            child
            for child in candidate.parent.iterdir()
            if child.name != candidate.name and child.name.lower() == name
        ]
    except OSError:
        return None
    if len(matches) != 1:
        return None
    try:
        return matches[0] if matches[0].is_file() and not matches[0].is_symlink() else None
    except OSError:
        return None


def _safe_resolve(rel_path: str, package_dir: Path, *, case_fallback: bool = False) -> Path | None:
    """Paths that leave the package directory are dropped. If `case_fallback`, it is replaced with `case_variant`."""

    cleaned = rel_path.removeprefix("./")
    root = package_dir.resolve()
    try:
        candidate = (root / cleaned).resolve()
    except OSError:
        return None
    if candidate != root and root not in candidate.parents:
        return None
    try:
        if candidate.is_file():
            return candidate
    except OSError:
        return None
    if not case_fallback:
        return None
    variant = case_variant(candidate)
    if variant is None:
        return None
    try:
        resolved = variant.resolve()
    except OSError:
        return None
    return resolved if root in resolved.parents else None


def _relative(path: Path, package_dir: Path) -> str:
    return path.relative_to(package_dir.resolve()).as_posix()


def _has_script_extension(value: str) -> bool:
    return value.endswith(SCRIPT_EXTENSIONS)


def _strip_prefix(value: str) -> str:
    return value.removeprefix("./")


def resolve_script_path(value: str, package_dir: Path) -> tuple[str, Path] | None:
    """Resolves one path string to an actual file.

    If there is no extension, it tries extensions and index files following the Node module resolution rules
    (``node ./setup`` -> setup.js).
    """

    value = _normalized(value)
    if not value:
        return None
    if _has_script_extension(value):
        candidates = [value]
    else:
        candidates = [f"{value}{extension}" for extension in SCRIPT_EXTENSIONS]
        # When a directory is executed, node opens the `main` of that directory's
        # package.json, or index if there is none.
        if (main := _directory_main(value, package_dir)) is not None:
            candidates.append(main)
        candidates.extend(f"{value}/index{extension}" for extension in SCRIPT_EXTENSIONS)

    for candidate in candidates:
        resolved = _safe_resolve(candidate, package_dir)
        if resolved is not None:
            return _strip_prefix(candidate), resolved
    # If no exact name exists, look in the same order for files that differ only in case.
    for candidate in candidates:
        resolved = _safe_resolve(candidate, package_dir, case_fallback=True)
        if resolved is not None:
            return _relative(resolved, package_dir), resolved
    return None


def _directory_main(directory: str, package_dir: Path) -> str | None:
    """File path (relative to the package) that `main` in `<directory>/package.json` points to. None if absent."""

    manifest = _safe_resolve(f"{directory}/package.json", package_dir)
    if manifest is None:
        return None
    try:
        if manifest.stat().st_size > _MAX_NESTED_MANIFEST_BYTES:
            return None
        data = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    main = data.get("main") if isinstance(data, dict) else None
    if not isinstance(main, str) or not main.strip():
        return None
    target = _normalized(f"{directory}/{main.strip()}")
    for candidate in (target, *(f"{target}{extension}" for extension in SCRIPT_EXTENSIONS)):
        if _safe_resolve(candidate, package_dir) is not None:
            return candidate
    return None


def resolve_any_existing_file(value: str, package_dir: Path) -> tuple[str, Path] | None:
    """Regardless of extension, a file that actually exists in the package is made a scan target.

    There are cases that disguise the extension, such as ``node preinstall.json``.
    """

    value = _normalized(value)
    if not value:
        return None
    resolved = _safe_resolve(value, package_dir)
    if resolved is not None:
        return _strip_prefix(value), resolved
    resolved = _safe_resolve(value, package_dir, case_fallback=True)
    if resolved is None:
        return None
    return _relative(resolved, package_dir), resolved


# First-argument position of a call that only asks whether something exists (a literal comes right
# after).
_EXISTENCE_CHECK = re.compile(
    r"\b(?:existsSync|exists|statSync|lstatSync|accessSync|access|stat|lstat)\s*\(\s*$"
)


def extract_file_refs_from_code(code: str) -> list[str]:
    """Finds string literals in inline code that point to local script files.

    Handles both paths with an extension (``'scripts/predeploy.js'``) and relative paths without one.
    For the latter, it tries extensions and index files following the Node module resolution rules.
      Example: core-js: node -e "try{require('./postinstall')}catch(e){}"  -> ./postinstall.js
    Built-in module names such as ``'child_process'`` are not relative paths, so they are filtered out naturally.
    """

    from hyena_sast.npm_lexer import mask_spans

    # A `require('./x')` inside a comment is not executed.
    refs: list[str] = []
    masked = mask_spans(code)
    for literal in _STRING_LITERAL.finditer(masked):
        value = literal.group(1)
        # A path only tested for existence is not run -- `existsSync('dist/bundle.js') ||
        # execSync('npm run build')` builds when the bundle is missing.
        # Only the few characters before the quote: searching from the start of a large bundle
        # for every literal would be quadratic.
        if _EXISTENCE_CHECK.search(masked, max(0, literal.start() - 40), literal.start()):
            continue
        if _has_script_extension(value):
            refs.append(value)
            continue
        if not value.startswith(("./", "../")):
            continue
        for extension in SCRIPT_EXTENSIONS:
            refs.append(f"{value}{extension}")
            refs.append(f"{value}/index{extension}")
    return refs


def extract_run_script_name(tokens: list[str], scripts: dict[str, Any] | None = None) -> str | None:
    """Extracts the script name from ``npm run build`` / ``yarn build`` / ``pnpm run x`` / ``npm test``."""

    if not tokens or tokens[0] not in RUNNERS:
        return None
    rest = [token for token in tokens[1:] if not token.startswith("-")]
    if not rest:
        return None
    if rest[0] in RUN_SUBCOMMANDS:
        return rest[1] if len(rest) > 1 else None
    if rest[0] in RUN_SHORTCUTS:
        return RUN_SHORTCUTS[rest[0]]
    # yarn also runs scripts in the form `yarn <script>`.
    if tokens[0] == "yarn":
        return rest[0]
    # pnpm and bun run it as a script only when the name is a defined script and not their own
    # subcommand.
    if (
        tokens[0] in ("pnpm", "bun")
        and scripts is not None
        and rest[0] in scripts
        and rest[0] not in RUNNER_BUILTINS
    ):
        return rest[0]
    return None


def _run_sequence(name: str, scripts: dict[str, Any]) -> list[str]:
    """Script names that `npm run <name>` really runs: `pre<name>`, `<name>` and `post<name>`."""

    if name not in scripts:
        return []
    return [
        candidate
        for candidate in (f"pre{name}", name, f"post{name}")
        if isinstance(scripts.get(candidate), str)
    ]


def resolve_script_targets(
    command: str,
    package_dir: Path,
    package_json: dict[str, Any],
    via: str,
    state: ResolveState | None = None,
) -> ResolveState:
    """Interprets one install script command and collects scan targets.

    ``via`` shows the route by which it was reached (for example "postinstall -> npm run build").
    """

    ctx = state if state is not None else ResolveState()
    if ctx.depth > MAX_SCRIPT_DEPTH:
        return ctx

    raw_scripts = package_json.get("scripts")
    scripts: dict[str, Any] = raw_scripts if isinstance(raw_scripts, dict) else {}

    for segment in split_top_level(command):
        tokens = tokenize(segment)
        if not tokens:
            continue

        # Direct calls, npx calls and node_modules/.bin paths are all normalized to the
        # same tool.
        if any(
            PurePosixPath(token.replace("\\", "/")).name.lower() in NODE_GYP_NAMES
            for token in tokens[:4]
        ):
            ctx.tools.add("node-gyp")

        # -- npm run <name> -> resolve on through scripts.<name>
        # npm also runs `pre<name>` and `post<name>` before and after. The command string
        # itself is also kept in `commands` so the caller scans it, since inline commands
        # that call no file are common.
        run_name = extract_run_script_name(tokens, scripts)
        if run_name:
            for name in _run_sequence(run_name, scripts):
                if name in ctx.visited_scripts:
                    continue
                ctx.visited_scripts.add(name)
                nested_via = f"{via} → npm run {name}"
                ctx.commands.append(
                    NestedCommand(script_name=name, command=scripts[name], via=nested_via)
                )
                ctx.depth += 1
                resolve_script_targets(scripts[name], package_dir, package_json, nested_via, ctx)
                ctx.depth -= 1
            continue

        # The inside of shell wrappers and directly executed shell files are also real
        # install-time execution paths.
        if tokens[0] in SHELL_BINS:
            command_index = next((i for i, token in enumerate(tokens) if token == "-c"), -1)
            if command_index != -1 and command_index + 1 < len(tokens):
                ctx.depth += 1
                resolve_script_targets(
                    tokens[command_index + 1],
                    package_dir,
                    package_json,
                    f"{via} → {tokens[0]} -c",
                    ctx,
                )
                ctx.depth -= 1
                continue
            script = next((token for token in tokens[1:] if not token.startswith("-")), None)
            if script and (resolved := resolve_any_existing_file(script, package_dir)):
                rel_path, abs_path = resolved
                ctx.files.append(ResolvedFile(rel_path=rel_path, abs_path=abs_path, via=via))
            continue

        # Running a local payload with Python/PowerShell from an npm hook is the same
        # install context as Node files. No code is executed; only files that actually
        # exist are read.
        if tokens[0].lower() in SCRIPT_INTERPRETERS:
            if any(token.lower() in INTERPRETER_EVAL_FLAGS for token in tokens[1:]):
                continue
            for token in tokens[1:]:
                if token.startswith("-"):
                    continue
                if resolved := resolve_any_existing_file(token, package_dir):
                    rel_path, abs_path = resolved
                    ctx.files.append(ResolvedFile(rel_path=rel_path, abs_path=abs_path, via=via))
                    break
            continue

        # npm scripts run in a POSIX shell, so a local script can be called without an
        # interpreter.
        if tokens[0].startswith(("./", "../")):
            if resolved := resolve_any_existing_file(tokens[0], package_dir):
                rel_path, abs_path = resolved
                ctx.files.append(ResolvedFile(rel_path=rel_path, abs_path=abs_path, via=via))
            continue

        if tokens[0] not in NODE_BINS:
            continue

        # -- node -e "..." -> the inline code itself is put in as a scan target, and file
        # references inside it are followed
        eval_index = next((i for i, token in enumerate(tokens) if token in EVAL_FLAGS), -1)
        if eval_index != -1 and eval_index + 1 < len(tokens):
            code = tokens[eval_index + 1]
            ctx.inline_snippets.append(InlineSnippet(code=code, via=f"{via} (node -e)"))
            for ref in extract_file_refs_from_code(code):
                resolved = resolve_script_path(ref, package_dir)
                if resolved is not None:
                    rel_path, abs_path = resolved
                    ctx.files.append(
                        ResolvedFile(rel_path=rel_path, abs_path=abs_path, via=f"{via} (node -e)")
                    )
            continue

        # ── node <file> -> plain script execution.
        # There are forms with no extension (`node ./setup`) and forms disguised with an
        # unrelated extension.
        # Example: "preinstall": "node preinstall.json" -- it is .json but the content is
        # a JS payload.
        # So we do not filter by extension and decide by whether the file actually exists.
        for token in tokens[1:]:
            if token.startswith("-"):
                continue
            resolved = resolve_script_path(token, package_dir) or resolve_any_existing_file(
                token, package_dir
            )
            if resolved is not None:
                rel_path, abs_path = resolved
                ctx.files.append(ResolvedFile(rel_path=rel_path, abs_path=abs_path, via=via))
                break

    # Deduplicate when the same file is reached through several paths
    seen: set[Path] = set()
    deduplicated: list[ResolvedFile] = []
    for entry in ctx.files:
        if entry.abs_path in seen:
            continue
        seen.add(entry.abs_path)
        deduplicated.append(entry)
    ctx.files = deduplicated
    return ctx


def posix_rel_path(value: str) -> str:
    return PurePosixPath(value.replace("\\", "/")).as_posix()
