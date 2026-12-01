"""Loading package.json and extracting install lifecycle hooks."""

from __future__ import annotations

import json
import posixpath
import re
from pathlib import Path
from typing import Any

from hyena_sast.npm_build_resolver import blank_gyp_comments

# Only hooks that run on the victim machine **when the package is installed as a dependency** are
# considered.
#
# `prepublish` / `prepublishOnly` are left out. By the npm CLI, `prepublish` runs only on a bare
# `npm install`
# of the root project and not for dependencies, and `prepublishOnly` runs only on the publisher's
# machine at
# `npm publish` time. So neither is a path of "install it and you are hit". Treating these two as
# install paths only adds benign false positives, and those paths do not run on the victim
# machine.
#
# `prepare` is kept. It does run when installed as a git dependency (`npm i user/repo`).
INSTALL_SCRIPT_KEYS = (
    "preinstall",
    "install",
    "postinstall",
    "prepare",
)


# A dependency confusion attack only works if a **higher version** than the internal version in
# the private
# registry is uploaded to the public registry. So attackers inflate the version heavily.
#
# Year-style majors (CalVer, e.g. `2026.8.28`) are excluded. It is a proper versioning scheme used
# in
# normal ecosystems, but a threshold alone catches all of them -- removing them lowers the benign
# rate a lot
# and loses no malware.
VERSION_OUTLIER_MAJOR = 50
CALVER_MAJOR_RANGE = (1990, 2100)


class ManifestError(RuntimeError):
    pass


def version_is_outlier(version: str | None) -> bool:
    """Whether the major version is abnormally large. A structural trace of dependency confusion.

    Only the major component is examined. The minor and patch parts, pre-release and build metadata are not needed for the comparison.
    The value is accumulated up to the threshold without big-integer conversion, so the same rule applies to abnormally long versions.
    """
    if not version:
        return False
    head = version.split(".", 1)[0].split("-", 1)[0].split("+", 1)[0]
    # isdigit() also includes ², which int() does not accept. Existing decimal digit
    # characters are kept.
    if not head.isdecimal():
        return False
    major = 0
    upper_bound = max(VERSION_OUTLIER_MAJOR, CALVER_MAJOR_RANGE[1])
    for digit in head:
        major = major * 10 + int(digit)
        if major > upper_bound:
            return True
    if CALVER_MAJOR_RANGE[0] <= major <= CALVER_MAJOR_RANGE[1]:
        return False
    return major >= VERSION_OUTLIER_MAJOR


def load_package_json(package_dir: Path) -> dict[str, Any]:
    manifest_path = package_dir / "package.json"
    if not manifest_path.is_file():
        raise ManifestError(f"package.json not found at {manifest_path}")
    try:
        # npm handles a package.json with a BOM normally. A strict parser fails.
        # Leaving this difference as it is lets a single BOM byte evade analysis entirely.
        raw = manifest_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError) as error:
        raise ManifestError(f"cannot read package.json: {error}") from error
    try:
        parsed = json.loads(raw)
    except ValueError as error:
        raise ManifestError(f"package.json is not valid JSON: {error}") from error
    if not isinstance(parsed, dict):
        raise ManifestError("package.json must be a JSON object")
    return parsed


# node-gyp command substitution. It is run by the shell at build time.
# "sources": ["<!(node index.js > /dev/null 2>&1 && echo stub.c)"]
_GYP_COMMAND_SUBSTITUTION = re.compile(r"<!@?\(([^)]*)\)")

# The file name node-gyp is run from. If this file exists, npm runs `node-gyp rebuild` even when
# `scripts` has nothing -- it is an **undeclared install hook**.
GYP_MANIFEST = "binding.gyp"
GYP_SCRIPT_KEY = "gyp:binding"


def extract_gyp_commands(package_dir: Path) -> list[str]:
    """Extracts command substitutions inside `binding.gyp`.

    ## Why this is needed
    Treating only `scripts.{pre,post}install` as install hooks is not enough. **When `binding.gyp` is present, npm
    runs `node-gyp rebuild` automatically**, and gyp's `<!(...)` is executed by a shell at that point. That is, even with `scripts` empty,
    arbitrary commands run on install alone.

    This shape can leave no other signal at all. It is rare in benign packages. Example:
        "sources": ["<!(node index.js > /dev/null 2>&1 && echo stub.c)"]
    The root `index.js` is not in `main`/`exports`, so entry resolution did not reach it,
    and scanning that file directly hits `eval-dynamic` at once. **It was a gap in scope, not a gap in rules.**
    """
    path = package_dir / GYP_MANIFEST
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    # Not parsed as JSON -- gyp allows comments and trailing commas, so a standard parser
    # often breaks.
    # A `<!(...)` inside a comment is not run by node-gyp, so it is not treated as an install
    # command.
    text = blank_gyp_comments(text)
    return [
        m.group(1).strip() for m in _GYP_COMMAND_SUBSTITUTION.finditer(text) if m.group(1).strip()
    ]


# Hooks that actually run when a published tarball is installed. `prepare` is not here -- it runs
# only for git dependencies and
# for `npm install` in the package directory, and not for a tarball fetched from the registry.
# Including it would catch benign packages that call build tools as they are.
# `preprepare` and `postprepare` are also left out -- npm runs them only together with prepare. On
# a registry tarball install, the only hooks npm
# runs are preinstall, install and postinstall, so this is not extended.
RUNNING_INSTALL_HOOKS = ("preinstall", "install", "postinstall")

# Only the file the hook **tries to run** is looked at. If every file word on the command line
# were checked,
# output arguments (`-o out.js`) and build targets would be caught too -- those are normally
# absent at install time.
_INTERPRETERS = ("node", "nodejs", "sh", "bash", "python", "python3", "source", ".")
_RUNNABLE_SUFFIXES = (".js", ".cjs", ".mjs", ".sh", ".py")
_NODE_INTERPRETERS = ("node", "nodejs")
# Split by shell operators and look at commands one at a time.
_COMMAND_SPLIT = re.compile(r"&&|\|\||[;&|]")


def _run_target(segment: str) -> str | None:
    """The local file this command fragment tries to run. None if there is none."""

    words = segment.split()
    if not words:
        return None
    if words[0] in _INTERPRETERS:
        # The first non-option word after an interpreter. Things that are not files, such
        # as `node -e "..."`, are filtered out.
        for word in words[1:]:
            if word.startswith("-"):
                return None
            # node runs whatever file it is given, whatever its suffix: `node lib/README.md`
            # executes that file (dependency-confusion probes use it to hide the payload).
            if words[0] in _NODE_INTERPRETERS:
                return word
            return word if word.endswith(_RUNNABLE_SUFFIXES) else None
        return None
    # A form that is run directly, such as `./scripts/postinstall.js`.
    if words[0].startswith("./") and words[0].endswith(_RUNNABLE_SUFFIXES):
        return words[0]
    return None


# A bundled native executable. A text scan cannot see what is inside it.
_NATIVE_SUFFIXES = (
    ".exe",
    ".bat",
    ".cmd",
    ".com",
    ".scr",
    ".ps1",
    ".node",
    ".dll",
    ".so",
    ".dylib",
)


def bundled_binary_hooks(
    package_json: dict[str, Any], inventory: set[str]
) -> list[tuple[str, str]]:
    """A place where an install hook **directly runs an executable binary bundled with the package**.

    The file itself is executed without going through an interpreter -- `"postinstall": ".\\x\\x.exe"`.
    What is inside cannot be seen with a text scan. **The shape alone is grounds.**

    It is rare in benign packages.

    It goes only as far as promotion -- the room for a benign package targeting Windows to do this cannot be excluded.
    """

    scripts = package_json.get("scripts")
    if not isinstance(scripts, dict):
        return []

    def _norm(path: str) -> str:
        # In other versions of the same campaign there are ones with doubled slashes such
        # as `x//y.exe`.
        return re.sub(r"/+", "/", path.replace("\\", "/")).lstrip("./")

    paths = {_norm(path) for path in inventory}
    found: list[tuple[str, str]] = []
    for hook in RUNNING_INSTALL_HOOKS:
        command = scripts.get(hook)
        if not isinstance(command, str) or not command:
            continue
        for segment in _COMMAND_SPLIT.split(command):
            words = segment.strip().split()
            if not words or words[0] in _INTERPRETERS:
                continue
            target = _norm(words[0])
            if not target.lower().endswith(_NATIVE_SUFFIXES):
                continue
            if target in paths or any(p.endswith("/" + target) for p in paths):
                found.append((hook, words[0]))
    return found


def _resolve_relative(target: str) -> str | None:
    """The path of a hook target relative to the package root. None if it is outside the package (absolute or parent)."""

    normalized = posixpath.normpath(target.replace("\\", "/"))
    if normalized.startswith(("/", "../")) or normalized == "..":
        return None
    return normalized


def _node_target_present(relative: str, paths: set[str]) -> bool:
    """Whether the file a hook runs is in the package, the way node resolves it.

    `node .` and `node lib` run a directory's entry and `node setup` tries `setup.js`, so
    a directory or a `.js`/`.cjs`/`.mjs` sibling counts as present. An exact path always does.
    """

    if relative == "." or relative in paths:
        return True
    if any(relative + suffix in paths for suffix in (".js", ".cjs", ".mjs", ".json")):
        return True
    prefix = relative.rstrip("/") + "/"
    return any(path.startswith(prefix) for path in paths)


def missing_hook_targets(
    package_json: dict[str, Any], inventory: set[str]
) -> list[tuple[str, str]]:
    """The place where an install hook tries to run a **file that is not in the package.**

    As declared the install would fail -- i.e. that hook is not explained by code inside the tarball.
    It is a shape that almost never appears in benign packages.

    `inventory` is a set of paths relative to the package root.
    """

    scripts = package_json.get("scripts")
    if not isinstance(scripts, dict):
        return []
    paths = {path.replace("\\", "/") for path in inventory}
    found: list[tuple[str, str]] = []
    for hook in RUNNING_INSTALL_HOOKS:
        command = scripts.get(hook)
        if not isinstance(command, str) or not command:
            continue
        for segment in _COMMAND_SPLIT.split(command):
            target = _run_target(segment.strip())
            if target is None:
                continue
            # Dev dependencies and parent paths are normally absent from the published
            # package.
            if "node_modules/" in target or target.startswith("../"):
                continue
            # The resolved relative path counts as "present" only if it really exists.
            # A file with the same name in another
            # directory does not mean the hook has a file to run (with `node
            # setup.js`, if only
            # `lib/setup.js` exists, the install fails).
            relative = _resolve_relative(target)
            if relative is None or _node_target_present(relative, paths):
                continue
            found.append((hook, target))
    return found


def extract_install_scripts(package_json: dict[str, Any]) -> dict[str, str]:
    scripts = package_json.get("scripts")
    if not isinstance(scripts, dict):
        return {}
    found: dict[str, str] = {}
    for key in INSTALL_SCRIPT_KEYS:
        command = scripts.get(key)
        # The registry also has scripts values that are not strings. Leaving them as they
        # are would crash later stages.
        if isinstance(command, str) and command:
            found[key] = command
    return found
