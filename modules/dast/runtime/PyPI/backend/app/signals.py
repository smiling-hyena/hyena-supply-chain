import ast
import re
import shlex
import sys
from datetime import datetime, timezone
from typing import Any

from .instrumentation import (
    CODE_LOG_NAME,
    ENV_LOG_NAME,
    STAGE_LAUNCHER_NAME,
)
from .runner_source import (
    CALL_SWEEP_CANDIDATES_NAME,
    CALL_SWEEP_PROGRESS_NAME,
    CALL_SWEEP_RESULTS_NAME,
    CALL_SWEEP_SCRIPT_NAME,
    CALL_SWEEP_TARGETS_NAME,
    FILE_SWEEP_LOG_NAME,
    FILE_SWEEP_SCRIPT_NAME,
    FILE_SWEEP_TARGETS_NAME,
    IMPORT_SWEEP_LOG_NAME,
    IMPORT_SWEEP_SCRIPT_NAME,
    IMPORT_SWEEP_TARGETS_NAME,
)
from .sinkhole import capture_host, scan_credential_patterns
from .static_scan import shannon_entropy
from dast_common.request_evidence import body_decoded, carries_values, lowercase_headers, request_carries

_SHELLS = {"sh", "bash", "dash", "zsh", "ksh"}
_DOWNLOADERS = {"curl", "wget", "certutil"}
_BUILD_TOOLS = {"make", "gmake", "ninja", "cmake", "meson", "cc", "gcc", "g++", "clang", "clang++"}
_DOWNLOADER_COMMAND = re.compile(r"(?:^|[;&|\s])(?:curl|wget|certutil)(?:\s|$)|\burlopen\s*\(")
_COMPILER_COMMAND = re.compile(r"(?:^|[;&|\s])(?:cc|gcc|g\+\+|clang|clang\+\+|gcc-ar|cmake\s+-E)(?:\s|$)")
_HARNESS_PIP_STAGES = {"build", "build_retry", "install", "dependency_install"}
_EXFIL_DOMAINS = ("webhook.site", "discord.com", "telegram.org", "pastebin.com", "ngrok.io", "ngrok-free.app", "requestbin.com", "transfer.sh", "file.io", "ptpb.pw", "0x0.st")
_AUTORUN_PATTERNS = (".bashrc", ".bash_profile", ".profile", "/etc/cron", "/etc/systemd", ".config/systemd", ".config/autostart", "/etc/rc.local", "/etc/init.d")
_CI_ENV_KEYS = {"CI", "GITHUB_ACTIONS", "TRAVIS", "JENKINS_URL", "GITLAB_CI", "BUILDKITE", "CIRCLECI"}
_STDLIB = set(getattr(sys, "stdlib_module_names", ()))  # host stdlib set; sandbox runs CPython 3.12 too, close enough
_TIME_NEAR_WINDOW = 5.0
# Outbound activity for the correlations below: gVisor-observed connects plus requests the sinkhole answered.
_NETWORK_OUT = ("network.connect", "network.sinkholed_request")
# Our own scaffolding written into the workspace around the sandboxed run (downloaded artifacts, build
# output, instrumentation logs, static-scan extraction) — excluded from "outside package dir" so that
# signal reflects what the analyzed code itself wrote, not our own tooling sharing the same workspace.
# `fallback-root` is where run_setup_install_fallback tells legacy setup.py to
# install (`--root /workspace/fallback-root`). It is an install destination we
# chose, exactly like `site`, so writes landing there are not "outside the
# package directory" any more than the package's own install tree is.
_INFRA_TOP_LEVEL_DIRS = ("built", "_src", "_prev_release", "_build_retry", "_bootstrap", "fallback-root")
# CPython byte-compiles our own sitecustomize.py on first import and drops the
# result here. Matched by name rather than by excluding the whole __pycache__
# directory, so a payload dropped beside it is still reported.
_INFRA_PYCACHE_PREFIX = "__pycache__/sitecustomize."
_INFRA_FILES = {
    "network.pcap",
    "sitecustomize.py",
    ENV_LOG_NAME,
    CODE_LOG_NAME,
    STAGE_LAUNCHER_NAME,
    # Written by sinkhole.py and sandbox.py around the run, not by the package.
    # In a sandbox run of a typical package, these three plus CPython's __pycache__ copy of
    # our own sitecustomize.py were the *only* "outside package dir" writes,
    # which is a SUSPICIOUS-class behavior -- so every PyPI package, benign or not,
    # rolled up to MEDIUM on our own scaffolding.
    "mitm-ca.pem",
    "mitm-ca.key",
    "sinkhole-resolv.conf",
    # The import/file/call sweeps: their runner scripts and the JSONL they stream
    # results into. Named from the constants the runners use, so a renamed file
    # cannot quietly start counting as package activity.
    IMPORT_SWEEP_SCRIPT_NAME,
    IMPORT_SWEEP_TARGETS_NAME,
    IMPORT_SWEEP_LOG_NAME,
    FILE_SWEEP_SCRIPT_NAME,
    FILE_SWEEP_TARGETS_NAME,
    FILE_SWEEP_LOG_NAME,
    CALL_SWEEP_SCRIPT_NAME,
    CALL_SWEEP_TARGETS_NAME,
    CALL_SWEEP_CANDIDATES_NAME,
    CALL_SWEEP_PROGRESS_NAME,
    CALL_SWEEP_RESULTS_NAME,
}
_ARTIFACT_SUFFIXES = (".whl", ".tar.gz", ".tgz", ".zip")
# Where the workspace is mounted inside the sandbox (instrumentation.stage_env).
CONTAINER_WORKSPACE = "/workspace"
# Files the call sweep creates to hand a callable something to open. Kept out of
# /tmp's dropper signal deliberately (the same prefix npm's extractor skips), or
# our own argument generator reads as the package dropping files.
_PROBE_PATH_PREFIX = "/tmp/.dast-probe"
# pip talks to a PEP 517 build backend through a mkdtemp directory holding
# `input.json` and `output.json`. The backend child runs the package's setup.py
# too, so this matches the protocol's own filenames under a mkdtemp-shaped
# parent rather than excusing everything that process writes.
_HOOK_COMMS_RE = re.compile(r"^/tmp/tmp[A-Za-z0-9_]{6,}/(input|output)\.json$")


# CPython builds classes by compiling generated source at runtime -- every
# `collections.namedtuple` does it, and so does `dataclasses`. During pip install
# those compile events come from the interpreter itself, not the package. Counting those as "the package
# called eval" makes the signal fire on every package, benign or not.
#
# The caller frame is what separates them, so this matches on who asked for the
# compile, never on what was compiled: a package that builds a payload string
# and evals it is still reported, however ordinary the source looks. pip's own
# tree and the isolated build environment it creates for a build backend count
# as the runtime here; a package installed into site-packages does not.
_STDLIB_CALLER_RE = re.compile(r"/lib(?:64)?/python3\.\d+/(?!site-packages/)")
_RUNTIME_CALLER_MARKERS = (
    "/site-packages/pip/",
    "/pip/_vendor/",
    "/tmp/pip-build-env-",
    "/site-packages/setuptools/",
    "/_in_process.py",
    "/__pip-runner__.py",
)

_PACKAGE_CODE_MARKERS = ("/workspace/_src/",)


def _normalized_package_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _code_owner(caller_file: Any, runtime_roots: tuple[str, ...], package_roots: tuple[str, ...] = (),
                package_name: str | None = None) -> str:
    if _is_runtime_internal_caller(caller_file, runtime_roots):
        return "build_tool"
    if not caller_file:
        return "unknown"
    path = str(caller_file).replace("\\", "/")
    if any(path.startswith(root.replace("\\", "/").rstrip("/") + "/") for root in package_roots):
        return "package"
    if any(marker in path for marker in _PACKAGE_CODE_MARKERS):
        return "package"
    target = _normalized_package_name(package_name or "")
    if target:
        for marker in ("/workspace/site/", "/tmp/pip-install-"):
            if marker not in path:
                continue
            tail = path.split(marker, 1)[1]
            parts = tail.split("/")
            candidate = parts[1] if marker == "/tmp/pip-install-" and len(parts) > 1 else parts[0]
            if _normalized_package_name(candidate).startswith(target):
                return "package"
    return "unknown"


def _harness_c_programs(events: list[dict]) -> frozenset[str]:
    """The `python -c` programs DAST itself launched, read from its own exec records.

    The interpreter compiles its command line before running it, so every probe
    DAST starts this way shows up as one dynamic compile -- and one is enough,
    because a SUSPICIOUS-class behavior needs no repetition to raise a package's
    rollup severity.
    """
    programs: set[str] = set()
    for event in events:
        data = event.get("data") or {}
        if event.get("type") != "process.exec" or not data.get("harness"):
            continue
        argv = [str(a) for a in (data.get("argv") or [])]
        for index, arg in enumerate(argv[:-1]):
            if arg == "-c":
                programs.add(argv[index + 1])
    return frozenset(programs)


def _compiled_text(data: dict) -> str | None:
    """The compiled source, unwrapped from the repr the hook recorded.

    Returns None when the preview was truncated, which leaves the event in the
    signal: guessing at a half-string would be how a real payload slips out.
    """
    head = data.get("source_head")
    if not head:
        return None
    try:
        value = ast.literal_eval(str(head))
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return None
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    return value if isinstance(value, str) else None


def _is_harness_launched_compile(data: dict, programs: frozenset[str]) -> bool:
    """True for the interpreter compiling a command line DAST itself passed.

    Requires *both* that no caller frame exists and that the source matches one
    of those commands exactly. A package calling eval always has a caller frame,
    and a package spawning its own `python -c` payload has a command DAST never
    launched, so neither can take this path.
    """
    if not programs or data.get("caller_file"):
        return False
    text = _compiled_text(data)
    if text is None:
        return False
    return text.strip() in {program.strip() for program in programs}


def _runtime_roots(events: list[dict]) -> tuple[str, ...]:
    """Stdlib directories the sandboxed interpreter reported about itself.

    Empty for a run recorded before the hook reported them; the caller then
    falls back to the path pattern.
    """
    roots = []
    for event in events:
        if event.get("type") != "code.runtime_paths":
            continue
        root = (event.get("data") or {}).get("stdlib")
        if root:
            roots.append(str(root).replace("\\", "/").rstrip("/"))
    return tuple(dict.fromkeys(roots))


def _is_runtime_internal_caller(caller_file: Any, runtime_roots: tuple[str, ...] = ()) -> bool:
    """True when the interpreter or the installer asked for the compile, not the package.

    An unknown caller is never treated as internal. Attribution that failed must
    leave the evidence in place, or a hook that silently stops recording callers
    would read as "no package ever called eval again".
    """
    if not caller_file:
        return False
    path = str(caller_file).replace("\\", "/")
    if path.endswith("/sitecustomize.py") or path == "sitecustomize.py":
        return True  # our own instrumentation
    if any(marker in path for marker in _RUNTIME_CALLER_MARKERS):
        return True
    # site-packages sits *inside* the stdlib tree on some layouts, and that is
    # where packages get installed -- checked first so a package can never be
    # excused for living there.
    if "/site-packages/" in path or "/dist-packages/" in path:
        return False
    if any(path.startswith(root + "/") for root in runtime_roots):
        return True
    return bool(_STDLIB_CALLER_RE.search(path))


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def _parse_ts(ts: str) -> datetime | None:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def _time_near(events: list[dict], type_a: str, type_b: str | tuple[str, ...], window_s: float = _TIME_NEAR_WINDOW) -> list[dict]:
    """Pairs each type_a event with the nearest later type_b event within window_s seconds.

    Remote gVisor events use the syscall point's ContextData.time_ns, while instrumentation events
    carry their own time.time() timestamp, so both sources retain event-level timing.
    """
    a_events = [e for e in events if e["type"] == type_a]
    b_types = (type_b,) if isinstance(type_b, str) else type_b
    b_events = [(e, _parse_ts(e["timestamp"])) for e in events
                if e["type"] in b_types and not (e.get("data") or {}).get("relay")]
    pairs = []
    for a in a_events:
        ta = _parse_ts(a["timestamp"])
        if ta is None:
            continue
        best = None
        for b, tb in b_events:
            if tb is None or tb < ta:
                continue
            gap = (tb - ta).total_seconds()
            if gap <= window_s and (best is None or gap < best[1]):
                best = (b, gap)
        if best:
            pairs.append({"a": a, "b": best[0], "gap_seconds": round(best[1], 3)})
    return pairs


def build_events_jsonl(events: list[Any], fs_diff: dict, resource_usage: dict, pcap_flows: list[dict], dns_domains: list[str], env_log: list[dict], code_log: list[dict], sni_records: list[dict], finished_at: str, sinkhole_records: list[dict] | None = None, sinkhole_dns_records: list[dict] | None = None, stage_resolver=None, sandbox_values: dict[str, str] | None = None) -> list[dict]:
    resolve = stage_resolver or (lambda _timestamp: None)
    merged: list[dict] = [e.model_dump() if hasattr(e, "model_dump") else dict(e) for e in events]
    for kind in ("created", "modified", "deleted"):
        for entry in fs_diff.get(kind, []):
            merged.append({"timestamp": finished_at, "source": "fs-diff", "category": "filesystem", "type": f"filesystem.{kind}", "stage": "filesystem", "pid": None, "data": entry})
    for point in resource_usage.get("proc", {}).get("series", []):
        merged.append({"timestamp": point["t"], "source": "host", "category": "resource", "type": "resource.proc_sample", "stage": "resource", "pid": None, "data": point})
    for point in resource_usage.get("cgroup", {}).get("series", []):
        merged.append({"timestamp": point["t"], "source": "host", "category": "resource", "type": "resource.cgroup_sample", "stage": "resource", "pid": None, "data": point})
    for flow in pcap_flows:
        merged.append({"timestamp": finished_at, "source": "pcap", "category": "network", "type": "network.flow", "stage": "network", "pid": None, "data": flow})
    for domain in dns_domains:
        merged.append({"timestamp": finished_at, "source": "pcap", "category": "dns", "type": "dns.domain_resolved", "stage": "network", "pid": None, "data": {"domain": domain}})
    for record in sni_records:
        merged.append({"timestamp": finished_at, "source": "pcap", "category": "network", "type": "network.tls_sni", "stage": "network", "pid": None, "data": record})
    for row in env_log:
        event_type = "env.bulk_access" if row.get("event") == "bulk_iteration" else "env.key_access"
        merged.append({"timestamp": _iso(row["timestamp"]), "source": "instrumentation", "category": "env", "type": event_type, "stage": row.get("stage", "unknown"), "pid": None, "data": row})
    for row in code_log:
        merged.append({"timestamp": _iso(row["timestamp"]), "source": "instrumentation", "category": "code", "type": f"code.{row.get('event', 'unknown')}", "stage": row.get("stage", "unknown"), "pid": None, "data": row})
    # npm's events.go: netsim captures become network/sinkholed_request, DNS log entries dns/<kind>.
    for record in sinkhole_records or []:
        event_record = dict(record)
        event_record["headers"] = lowercase_headers(record.get("headers"))
        event_record["body_decoded"] = body_decoded(event_record)
        event_record["carries"] = request_carries(event_record, sandbox_values or {})
        # The PyPI sinkhole does not yet identify the requesting process. A URL
        # and a later exec alone cannot prove that response bytes made that file.
        event_record["downloads_executable"] = None
        event_record["download_verification"] = "request_actor_unattributed"
        hits = sorted(
            {match["pattern"] for match in _credential_matches_for_capture(record)}
        )
        if hits:
            event_record["exfil_pattern_hits"] = hits
        merged.append({"timestamp": record.get("time", finished_at), "source": "sinkhole", "category": "network", "type": "network.sinkholed_request", "stage": resolve(str(record.get("time", ""))) or "unknown", "pid": None, "data": event_record})
    for record in sinkhole_dns_records or []:
        dns_record = dict(record)
        if record.get("kind") == "query":
            dns_record["carries"] = carries_values([str(record.get("domain") or "")], sandbox_values or {})
        merged.append({"timestamp": record.get("time", finished_at), "source": "sinkhole-dns", "category": "dns", "type": f"dns.{record.get('kind', 'query')}", "stage": resolve(str(record.get("time", ""))) or "unknown", "pid": None, "data": dns_record})
    merged.sort(key=lambda e: e.get("timestamp") or "")
    return merged


def _exec_exe(data: dict) -> str:
    exe = str(data.get("exe", data.get("comm", data.get("executable", ""))))
    return exe.rsplit("/", 1)[-1].lower()


def _exec_tokens(data: dict) -> list[str]:
    value = data.get("argv", data.get("args", ""))
    if isinstance(value, list):
        return [str(part).lower() for part in value]
    try:
        return [part.lower() for part in shlex.split(str(value))]
    except ValueError:
        return str(value).lower().split()


def _is_harness_process_event(event: dict) -> bool:
    return (
        event.get("category") == "process"
        and bool((event.get("data") or {}).get("harness"))
    )


def _is_runtime_package_install(event: dict) -> bool:
    """True when analyzed code invokes pip outside DAST's own install harness."""
    if event.get("stage") in _HARNESS_PIP_STAGES:
        return False
    data = event.get("data") or {}
    exe = _exec_exe(data)
    tokens = _exec_tokens(data)
    if exe == "pip" or exe.startswith("pip3"):
        return "install" in tokens[1:]
    if not (exe == "python" or exe.startswith("python3")):
        return False
    return any(
        tokens[index] == "-m"
        and (tokens[index + 1] == "pip" or tokens[index + 1].startswith("pip3"))
        and "install" in tokens[index + 2:]
        for index in range(len(tokens) - 1)
    )


def _tree_depths(tree: dict[int, dict]) -> dict[int, int]:
    """Recursive parent-chain depth with memoization and a cycle-guard (seen-set) — mirrors the npm
    sibling's buildProcessTree. A pid whose ppid never itself shows up as a node here (parent never
    exec'd anything we observed) is depth 0, same as a pid with no known parent at all."""
    depth: dict[int, int] = {}

    def resolve(pid: int, seen: set[int]) -> int:
        if pid in depth:
            return depth[pid]
        ppid = tree.get(pid, {}).get("ppid")
        if ppid is None or ppid not in tree or ppid in seen:
            depth[pid] = 0
            return 0
        d = resolve(ppid, seen | {ppid}) + 1
        depth[pid] = d
        return d

    for pid in tree:
        resolve(pid, {pid})
    return depth


def build_process_signals(events: list[dict]) -> dict:
    all_commands = [e for e in events if e["type"] == "process.exec"]
    harness_commands = [e for e in all_commands if _is_harness_process_event(e)]
    commands = [e for e in all_commands if not _is_harness_process_event(e)]
    package_events = [e for e in events if not _is_harness_process_event(e)]
    shell_spawns = [e for e in commands if _exec_exe(e["data"]) in _SHELLS]
    downloader_invocations = [e for e in commands if _exec_exe(e["data"]) in _DOWNLOADERS]
    runtime_package_installs = [e for e in commands if _is_runtime_package_install(e)]
    chmod_exec_pairs = _time_near(package_events, "file.chmod", "process.exec", window_s=10.0)
    chmod_then_exec = [p for p in chmod_exec_pairs if p["a"]["data"].get("path") and p["a"]["data"]["path"] in str(p["b"]["data"])]
    tree: dict[int, dict] = {}
    for e in commands:
        if e.get("pid") is not None:
            tree.setdefault(e["pid"], {"pid": e["pid"], "exe": _exec_exe(e["data"]), "stage": e["stage"]})
    for e in package_events:
        if e["type"] == "process.fork" and e["data"].get("child_pid") in tree:
            tree[e["data"]["child_pid"]]["ppid"] = e.get("pid")
    depths = _tree_depths(tree)
    for pid, node in tree.items():
        node["depth"] = depths[pid]
    return {
        "commands": [{"stage": e["stage"], "pid": e.get("pid"), "exe": _exec_exe(e["data"]), "argv": e["data"].get("argv") or e["data"].get("args"), "owner": e["data"].get("owner", "unknown"), "parent_processes": e["data"].get("parent_processes", []), "lineage_complete": e["data"].get("lineage_complete", False), "build_tool_step": e["data"].get("build_tool_step", False), "downloads": e["data"].get("downloads", False)} for e in commands],
        "shell_spawns": [{"stage": e["stage"], "pid": e.get("pid"), "argv": e["data"].get("argv") or e["data"].get("args"), "owner": e["data"].get("owner", "unknown"), "parent_processes": e["data"].get("parent_processes", []), "lineage_complete": e["data"].get("lineage_complete", False), "build_tool_step": e["data"].get("build_tool_step", False), "downloads": e["data"].get("downloads", False)} for e in shell_spawns],
        "downloader_invocations": [{"stage": e["stage"], "pid": e.get("pid"), "argv": e["data"].get("argv") or e["data"].get("args"), "owner": e["data"].get("owner", "unknown"), "parent_processes": e["data"].get("parent_processes", []), "lineage_complete": e["data"].get("lineage_complete", False), "build_tool_step": e["data"].get("build_tool_step", False), "downloads": True} for e in downloader_invocations],
        "runtime_package_installs": [
            {
                "stage": e["stage"],
                "pid": e.get("pid"),
                "exe": _exec_exe(e["data"]),
                "argv": e["data"].get("argv") or e["data"].get("args"),
            }
            for e in runtime_package_installs
        ],
        "harness_commands_excluded": len(harness_commands),
        "chmod_then_exec": [{"path": p["a"]["data"].get("path"), "stage": p["a"]["stage"], "gap_seconds": p["gap_seconds"]} for p in chmod_then_exec],
        "process_tree": list(tree.values()),
    }


def _has_exec_bit(mode: str | None) -> bool:
    """mode is the oct(...) string ('0o755') FilesystemCollector/gvisor produce — never contains a literal
    'x', so exec permission has to be read off the bits, not matched as a symbolic-notation substring."""
    if not mode:
        return False
    try:
        return bool(int(mode, 8) & 0o111)
    except ValueError:
        return False


def _is_own_infra(path: str, workspace_root: str) -> bool:
    # The same file has two names: the before/after snapshot reads the host
    # path (/tmp/pypi-dast-xxxx/...) while the syscall trace sees the container's
    # mount of it (/workspace/...). Comparing against
    # the host root alone left the sweep's own result log reported as a package
    # write on every single run.
    if path.rstrip("/\\") in {workspace_root.rstrip("/\\"), CONTAINER_WORKSPACE}:
        return True
    for root in (workspace_root, CONTAINER_WORKSPACE):
        if root and path.startswith(root):
            rel = path[len(root):].lstrip("/\\")
            break
    else:
        rel = path
    normalized = path.replace("\\", "/")
    if normalized.startswith(_PROBE_PATH_PREFIX) or _HOOK_COMMS_RE.match(normalized):
        return True
    top = rel.split("/", 1)[0].split("\\", 1)[0]
    if top in _INFRA_TOP_LEVEL_DIRS or rel in _INFRA_FILES:
        return True
    # CPython byte-compiles whichever of our scripts it imports, not just
    # sitecustomize: the call sweep's runner lands here as well.
    cached = rel.replace("\\", "/")
    if cached.startswith("__pycache__/"):
        stem = cached.split("/", 1)[1].split(".", 1)[0]
        if stem == "sitecustomize" or f"{stem}.py" in _INFRA_FILES:
            return True
    return "/" not in rel and "\\" not in rel and rel.endswith(_ARTIFACT_SUFFIXES)


_PYCACHE_RE = re.compile(r"/__pycache__/[^/]+\.pyc(\.\d+)?$")


def _is_runtime_bytecode_cache(path: str, runtime_roots: tuple[str, ...]) -> bool:
    """True for CPython caching its own stdlib as it imports it.

    Most writes reported outside the package directory are `.pyc` files the
    interpreter writes under its own stdlib tree. Every run produces them, for every package, so counting
    them as package activity makes the signal say nothing.

    Deliberately narrow. Only `__pycache__` bytecode under a directory the
    interpreter named as its own is excused; a package overwriting a stdlib
    *source* file is shadowing the standard library and stays reported.
    """
    if not runtime_roots:
        return False
    normalized = str(path).replace("\\", "/")
    if not any(normalized.startswith(root + "/") for root in runtime_roots):
        return False
    return bool(_PYCACHE_RE.search(normalized))


def _write_owner(write: dict, execs: dict[int, dict], package_name: str | None = None) -> str:
    """Attribute a syscall write without treating an entire pip subtree as pip."""
    pid = write.get("pid")
    process = execs.get(pid, {}) if isinstance(pid, int) else {}
    data = process.get("data") or {}
    if data.get("harness"):
        return "harness"
    argv = [str(arg).replace("\\", "/") for arg in data.get("argv") or ()]
    cwd = str((write.get("data") or {}).get("cwd") or data.get("cwd") or "").replace("\\", "/")
    exe = str(data.get("exe") or "").replace("\\", "/")
    if any(_code_owner(path, (), package_name=package_name) == "package" for path in (exe, cwd, *argv)):
        return "package"
    command = " ".join(argv)
    if " -m pip " in f" {command} " or any(
        marker in command for marker in ("/_in_process.py", "/__pip-runner__.py", "/site-packages/pip/")
    ):
        return "build_tool"
    return "unknown"


def build_filesystem_signals(fs_diff: dict, events: list[dict], workspace_root: str, declared_deps: set[str],
                             package_name: str | None = None) -> dict:
    created = fs_diff.get("created", [])
    modified = fs_diff.get("modified", [])
    site_prefix = workspace_root.rstrip("/\\") + "/site"
    runtime_roots = _runtime_roots(events)
    execs = {e["pid"]: e for e in events if e.get("type") == "process.exec" and isinstance(e.get("pid"), int)}
    realtime_writes = [e for e in events if e["type"] == "file.write_outside_site"]

    def package_write(path: str) -> bool:
        """One rule for both sources of evidence.

        The before/after snapshot and the syscall trace report the same writes
        through different paths, and until this was shared the trace path went
        unfiltered: nearly all writes left after filtering the snapshot came in
        through the trace, most of them CPython caching its own stdlib.
        """
        return not (
            not path
            or path.startswith(site_prefix)
            or _is_own_infra(path, workspace_root)
            or _is_runtime_bytecode_cache(path, runtime_roots)
        )

    observed_outside = [e for e in created + modified if package_write(e["path"])]
    classified_writes = [
        {"path": e["data"].get("path"), "stage": e["stage"], "pid": e.get("pid"),
         "owner": e["data"].get("owner") or _write_owner(e, execs, package_name)}
        for e in realtime_writes if package_write(str(e["data"].get("path") or ""))
    ]
    outside = [e for e in classified_writes if e["owner"] == "package"]
    autorun = [e for e in outside if any(pattern in e["path"] for pattern in _AUTORUN_PATTERNS)]
    sensitive_access = [e for e in events if e["type"] in ("file.read", "file.write")]
    chmod_events = {e["data"].get("path") for e in events if e["type"] == "file.chmod" and _has_exec_bit(e["data"].get("mode"))}
    exec_drop_chmod = [e for e in created if _has_exec_bit(e.get("mode")) and e["path"] in chmod_events]
    loaded_top_modules = {str(e["data"].get("module", "")).split(".")[0] for e in events if e["type"] == "code.import" and e["data"].get("module")}
    undeclared = sorted(m for m in loaded_top_modules if m and m not in _STDLIB and m not in declared_deps and m != "sitecustomize")
    return {
        "created": created,
        "modified": modified,
        "deleted": fs_diff.get("deleted", []),
        "outside_package_dir": outside,
        "outside_package_dir_observed": observed_outside,
        "outside_package_dir_by_owner": {
            owner: sum(e["owner"] == owner for e in classified_writes)
            for owner in ("package", "build_tool", "harness", "unknown")
        },
        "sensitive_path_access": [{"stage": e["stage"], "type": e["type"], "path": e["data"].get("path")} for e in sensitive_access],
        "autorun_location_write": autorun,
        "exec_drop_chmod": exec_drop_chmod,
        "declared_vs_loaded_modules": {"declared": sorted(declared_deps), "loaded_undeclared": undeclared},
    }


def _credential_matches_for_capture(record: dict) -> list[dict]:
    head = "\r\n".join(f"{key}: {value}" for key, value in (record.get("headers") or {}).items()).encode("utf-8", errors="replace")
    body = str(record.get("body", "")).encode("utf-8", errors="replace")
    return scan_credential_patterns(head, body)


def _http_body_credential_patterns(sinkhole_records, network_mode, sinkhole_status) -> dict:
    """Separates the three outcomes the old single stub collapsed into "not enabled": the sinkhole
    was never asked for, it was asked for and failed, or it ran and nothing was sent to it. A run
    whose sinkhole worked perfectly reported "sinkhole network mode not enabled", which reads as an
    observation gap rather than the observation it is."""
    if sinkhole_records:
        return {"status": "success", "captures": [{**r, "credential_matches": _credential_matches_for_capture(r)} for r in sinkhole_records]}
    if network_mode != "sinkhole":
        return {"status": "not_implemented", "reason": f"sinkhole network mode not enabled for this analysis (network={network_mode}); only DNS + SNI + flow metadata are observed on the wire"}
    if sinkhole_status and str(sinkhole_status).startswith("success"):
        return {"status": "success", "captures": [], "note": "sinkhole was active and intercepted nothing: no HTTP/HTTPS request reached it during this analysis"}
    return {"status": "unavailable", "reason": f"sinkhole did not come up for this analysis: {sinkhole_status or 'unknown'}"}


# PyPI resolves exactly these for real (Sinkhole's DNS allowlist); everything else
# is answered by the sinkhole. Traffic to them is pip doing its job, so it is
# labelled rather than counted as a destination the package chose -- and labelled
# rather than dropped, so the array still audits against the raw logs.
_REGISTRY_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})


def _registry_answer_ips(dns_records: list[dict], dns_answers: dict[str, list[str]]) -> set[str]:
    """The addresses this run's DNS actually answered for an index host.

    PyPI is behind a CDN, so its addresses are neither fixed nor knowable up front.
    Without this they classify as "external" and pip's own downloads swamp the
    destinations the package chose, most of them the registry's CDN. Derived
    the same way the sinkhole's own NAT allowlist is, from real resolutions.
    """
    ips = {ip for host, answers in (dns_answers or {}).items() if host in _REGISTRY_HOSTS for ip in answers}
    for record in dns_records:
        if record.get("kind") == "reply" and record.get("domain") in _REGISTRY_HOSTS and record.get("address"):
            ips.add(record["address"])
    return ips


def _ioc_observe(by_key: dict, kind: str, value: str, source: str, timestamp: str | None, infra: set[str], registry_ips: set[str]) -> dict | None:
    """Folds one sighting into that destination's row, creating it on first use."""
    if not value:
        return None
    key = (kind, value)
    ioc = by_key.get(key)
    if ioc is None:
        if kind == "ip" and value in infra:
            classification = "infrastructure"
        elif kind == "ip" and value in registry_ips:
            classification = "registry"
        elif kind == "domain" and value in _REGISTRY_HOSTS:
            classification = "registry"
        else:
            classification = "external"
        ioc = by_key[key] = {
            "type": kind, "value": value, "classification": classification,
            "observed_via": [], "ports": [], "schemes": [], "methods": [], "paths": [],
            "resolved_ips": [], "body_sha256": [], "sensitive_pattern_hits": [],
            "first_seen": "", "last_seen": "", "attempts": 0,
            # Only the index is let through to the real internet; every other
            # destination is answered by the sinkhole. See Sinkhole's DNS allowlist.
            "reached_real_destination": classification == "registry",
        }
    if source not in ioc["observed_via"]:
        ioc["observed_via"].append(source)
    ioc["attempts"] += 1
    if timestamp:
        if not ioc["first_seen"] or timestamp < ioc["first_seen"]:
            ioc["first_seen"] = timestamp
        if timestamp > ioc["last_seen"]:
            ioc["last_seen"] = timestamp
    return ioc


def _ioc_add(ioc: dict | None, field: str, value) -> None:
    if ioc is not None and value not in (None, "") and value not in ioc[field]:
        ioc[field].append(value)


def build_network_iocs(dns_records: list[dict], sni_records: list[dict], sinkholed: list[dict], connect_targets: list[dict], dns_answers: dict[str, list[str]], infra: set[str]) -> list[dict]:
    """Every destination above, joined by destination instead of by signal.

    npm's signals_network_iocs.go builds the identical array from the identical
    inputs; its header comment is the contract for both, including what this does
    not claim. Nothing here is a new detector -- each field traces back to a row
    in one of the arrays passed in, so an IoC can always be walked back to the
    raw observation behind it. `external` is structural ("not this run's plumbing
    and not the index pip installs from"), never reputational.
    """
    by_key: dict = {}
    registry_ips = _registry_answer_ips(dns_records, dns_answers)
    for record in dns_records:
        if record.get("kind") == "query":
            _ioc_observe(by_key, "domain", record.get("domain"), "dns_query", record.get("time"), infra, registry_ips)
    # A reply is the resolver answering, not the package trying again: context on
    # the row, never an attempt of its own.
    for domain, ips in (dns_answers or {}).items():
        ioc = by_key.get(("domain", domain))
        for ip in ips:
            _ioc_add(ioc, "resolved_ips", ip)
    for record in dns_records:
        if record.get("kind") == "reply":
            _ioc_add(by_key.get(("domain", record.get("domain"))), "resolved_ips", record.get("address"))
    for record in sni_records:
        ioc = _ioc_observe(by_key, "domain", record.get("sni"), "tls_sni", None, infra, registry_ips)
        _ioc_add(ioc, "ports", record.get("dst_port"))
        _ioc_add(ioc, "schemes", "https")
    for record in sinkholed:
        ioc = _ioc_observe(by_key, "domain", record.get("host"), "sinkholed_request", record.get("time"), infra, registry_ips)
        _ioc_add(ioc, "schemes", record.get("scheme"))
        _ioc_add(ioc, "methods", record.get("method"))
        _ioc_add(ioc, "paths", record.get("path"))
        _ioc_add(ioc, "body_sha256", record.get("body_sha256"))
        for hit in record.get("exfil_pattern_hits") or []:
            _ioc_add(ioc, "sensitive_pattern_hits", hit)
    for target in connect_targets:
        ioc = _ioc_observe(by_key, "ip", target.get("ip"), "connect", target.get("time"), infra, registry_ips)
        _ioc_add(ioc, "ports", target.get("port"))

    for ioc in by_key.values():
        for field in ("observed_via", "ports", "schemes", "methods", "paths", "resolved_ips", "body_sha256", "sensitive_pattern_hits"):
            ioc[field] = sorted(ioc[field])
    # External first, then by value: the rows a reader came for lead, and two runs
    # over the same logs produce the same order.
    rank = {"external": 0, "registry": 1, "infrastructure": 2}
    return sorted(by_key.values(), key=lambda i: (rank[i["classification"]], i["value"], i["type"]))


def external_iocs(iocs: list[dict]) -> list[dict]:
    return [i for i in iocs if i["classification"] == "external"]


_NETWORK_KNOWN_GAPS = [
    "carries matches captured plaintext and bounded URL/base64/gzip/JSON decodings against known values for this run; encrypted or truncated values can remain unseen.",
    "downloads_executable stays unknown on PyPI because sinkhole captures are not tied to a requesting process and saved response file.",
    "connection_failures is always empty: the remote gVisor session only subscribes to connect enter, so a connect() carries no exit/errno to judge failure by (the same gap npm reports).",
    "ip_hardcode_bypass_attempts compares connect()'s raw destination IP (captured before the sinkhole's DNAT rewrites it) against IPs this run's DNS answered -- a resolution that predates the sinkhole's DNS log makes a benign miss possible, so treat a hit as a lead, not proof.",
    "sni_mismatches only sees plaintext ClientHello SNI -- a client that sends no SNI, or a non-TLS protocol on port 443, is not covered.",
    "sni_records drops any ClientHello whose hostname the capture snaplen (tcpdump -s, PYPI_PCAP_SNAPLEN, 512 by default) cut short: a truncated name is indistinguishable from a real lookalike domain, so it is not reported at all. Those connections still appear by IP in destinations and raw_connect_targets, just without a hostname.",
    "dns_queries and sinkholed_requests are recorded by the sinkhole itself, so both stay empty unless network=sinkhole was active for this analysis.",
    "With the sinkhole active the capture runs on `any`, so tcpdump sees each packet twice (veth and bridge). sni_records is deduplicated per connection 4-tuple, but the packet counts in destinations, and retry_failure_patterns which is derived from them, are not -- read those counts as roughly double. PcapCollector.observation reports the same thing as counts_may_include_interface_duplicates.",
    "network_iocs is a join over the arrays above, not a new detector: it adds no destination none of them saw. A destination whose hostname never appeared in DNS, SNI or a Host header shows up as an ip row only.",
    "network_iocs classification is structural, not reputational: 'external' means 'not this run's plumbing and not the index pip installs from', never 'known bad'. Nothing here consults any threat feed.",
]


def build_network_signals(events: list[dict], pcap_flows: list[dict], dns_domains: list[str], sni_records: list[dict], sni_mismatch_records: list[dict], sinkhole_records: list[dict] | None = None, dns_answers: dict[str, list[str]] | None = None, network_mode: str | None = None, sinkhole_status: str | None = None, dns_records: list[dict] | None = None, infra_ips: set[str] | None = None, stage_resolver=None, relay_endpoint: tuple[str, int] | None = None, sandbox_values: dict[str, str] | None = None) -> dict:
    """npm's network_signals.json keys and entry shapes (npm/analysis/extractor/signals_network.go), with
    PyPI's own extra keys (destinations, dns_domains, exfil_channel_matches, http_body_credential_patterns,
    retry_failure_patterns, connection_events) kept alongside."""
    sinkhole_records = sinkhole_records or []
    dns_records = dns_records or []
    resolve = stage_resolver or (lambda _timestamp: None)

    def staged(entry: dict) -> dict:
        return {**entry, "stage": resolve(str(entry.get("time", ""))) or "unknown"}

    sinkholed = []
    for record in sinkhole_records:
        entry = {"time": record.get("time"), "scheme": record.get("scheme"), "sni": record.get("sni"), "host": capture_host(record), "method": record.get("method"), "path": record.get("path"), "body_preview": str(record.get("body") or "")[:500], "body_sha256": record.get("body_sha256"), "body_decoded": body_decoded(record), "carries": request_carries(record, sandbox_values or {}), "downloads_executable": None, "download_verification": "request_actor_unattributed"}
        hits = sorted({match["pattern"] for match in _credential_matches_for_capture(record)})
        if hits:
            entry["exfil_pattern_hits"] = hits
        sinkholed.append(staged(entry))
    queried = {d["domain"] for d in dns_records if d.get("kind") == "query" and d.get("domain")}
    sinkhole_hosts = {host for host in (capture_host(r) for r in sinkhole_records) if host}
    domains = sorted(queried | {r["sni"] for r in sinkhole_records if r.get("sni")} | set(dns_domains))
    domain_entropy = [{"domain": d, "entropy": round(shannon_entropy(d.lower()), 3)} for d in domains]
    resolved_ips = {ip for ips in (dns_answers or {}).values() for ip in ips} | {d["address"] for d in dns_records if d.get("kind") == "reply" and d.get("address")}
    infra = {"127.0.0.1", *(infra_ips or ())}
    relay_connections = [e for e in events if e["type"] == "network.connect" and e["data"].get("relay")]
    connections = [e for e in events if e["type"] == "network.connect" and not e["data"].get("relay")]
    relay_endpoints = {
        (e["data"].get("dst_ip"), e["data"].get("dst_port")) for e in relay_connections
    }
    if relay_endpoint is not None:
        relay_endpoints.add(relay_endpoint)
    relay_pcap_flows = [f for f in pcap_flows if (f.get("dst"), f.get("dst_port")) in relay_endpoints]
    pcap_flows = [f for f in pcap_flows if (f.get("dst"), f.get("dst_port")) not in relay_endpoints]
    sni_records = [r for r in sni_records if (r.get("dst"), r.get("dst_port")) not in relay_endpoints]
    sni_mismatch_records = [
        r for r in sni_mismatch_records if (r.get("dst"), r.get("dst_port")) not in relay_endpoints
    ]
    restricted_network_attempts = [
        e
        for e in connections
        if "169.254.169.254" in str(e.get("data") or {}).lower()
        or bool((e.get("data") or {}).get("blocked"))
    ]
    connect_targets = [
        {"time": e["timestamp"], "pid": e.get("pid"), "ip": e["data"]["dst_ip"], "port": e["data"].get("dst_port"), "exit_errorno": "", "dns_resolved": e["data"]["dst_ip"] in resolved_ips, "stage": e["stage"]}
        for e in connections if e["data"].get("dst_ip")
    ]
    exfil_matches = sorted({d for d in set(dns_domains) | queried | sinkhole_hosts if any(known in d for known in _EXFIL_DOMAINS)})
    dst_counts: dict[str, int] = {}
    for f in pcap_flows:
        dst_counts[f["dst"]] = dst_counts.get(f["dst"], 0) + 1
    domain_counts: dict[str, int] = {}
    for d in dns_domains:
        domain_counts[d] = domain_counts.get(d, 0) + 1
    retry_patterns = [{"target": k, "count": v} for k, v in {**dst_counts, **domain_counts}.items() if v > 3]
    return {
        "dns_queries": [
            staged({**d, "carries": carries_values([str(d.get("domain") or "")], sandbox_values or {})})
            if d.get("kind") == "query" else staged(d)
            for d in dns_records
        ],
        "sinkholed_requests": sinkholed,
        "domain_entropy": domain_entropy,
        "raw_connect_targets": connect_targets,
        "registry_relay_connects": len(relay_connections),
        "registry_relay_pcap_flows": relay_pcap_flows,
        "restricted_network_attempts": [
            {
                "time": e.get("timestamp"),
                "stage": e.get("stage"),
                "pid": e.get("pid"),
                "ip": (e.get("data") or {}).get("dst_ip"),
                "port": (e.get("data") or {}).get("dst_port"),
                "blocked": bool((e.get("data") or {}).get("blocked")),
                "reason": (
                    "cloud_metadata"
                    if "169.254.169.254" in str(e.get("data") or {}).lower()
                    else "blocked"
                ),
            }
            for e in restricted_network_attempts
        ],
        # The sinkhole's own address answers every non-registry lookup, so it is infrastructure, not a C2.
        "ip_hardcode_bypass_attempts": [t for t in connect_targets if not t["dns_resolved"] and t["ip"] not in infra],
        "connection_failures": [],
        "sni_records": sni_records,
        "sni_mismatches": sni_mismatch_records,
        "network_iocs": build_network_iocs(dns_records, sni_records, sinkholed, connect_targets, dns_answers or {}, infra),
        "known_gaps": _NETWORK_KNOWN_GAPS,
        "destinations": pcap_flows,
        "dns_domains": dns_domains,
        "exfil_channel_matches": exfil_matches,
        "http_body_credential_patterns": _http_body_credential_patterns(sinkhole_records, network_mode, sinkhole_status),
        "retry_failure_patterns": retry_patterns,
        "connection_events": len(connections),
    }


def build_env_signals(events: list[dict]) -> dict:
    env_events = [e for e in events if e["category"] == "env"]
    bulk = [e for e in env_events if e["type"] == "env.bulk_access"]
    key_access: dict[str, int] = {}
    for e in env_events:
        if e["type"] == "env.key_access" and e["data"].get("key"):
            key_access[e["data"]["key"]] = key_access.get(e["data"]["key"], 0) + 1
    correlated = _time_near(events, "env.bulk_access", _NETWORK_OUT)
    return {
        "bulk_iteration_count": len(bulk),
        "bulk_iteration_events": [{"stage": e["stage"], "via": e["data"].get("via")} for e in bulk],
        "keys_accessed": key_access,
        "network_after_bulk_access": [{"stage": p["a"]["stage"], "gap_seconds": p["gap_seconds"]} for p in correlated],
    }


def build_timing_signals(resource_usage: dict, stages: list[Any]) -> dict:
    stage_dicts = [s.model_dump() if hasattr(s, "model_dump") else dict(s) for s in stages]
    proc = resource_usage.get("proc", {})
    cgroup = resource_usage.get("cgroup", {})
    series = proc.get("series", [])
    residual = []
    for s in stage_dicts:
        finished = _parse_ts(s["finished_at"])
        if finished is None:
            continue
        after = [p for p in series if (_parse_ts(p["t"]) or finished) > finished]
        if after and any(p["processes"] > 0 for p in after):
            residual.append({"stage": s["name"], "samples_after_exit": len(after)})
    cpu_ratio = None
    if cgroup.get("cpu_usec") and stage_dicts:
        total_duration = sum(s["duration_seconds"] for s in stage_dicts) or 1
        cpu_ratio = round((cgroup["cpu_usec"] / 1_000_000) / total_duration, 3)
    pid_spike = proc.get("processes", 0) >= 8
    return {
        "residual_processes_after_exit": residual,
        "max_processes": proc.get("processes"),
        "max_rss_kb": proc.get("rss_kb"),
        "cpu_seconds_per_wall_second": cpu_ratio,
        "pid_spike": pid_spike,
    }


def build_evasion_signals(events: list[dict]) -> dict:
    env_events = [e for e in events if e["type"] == "env.key_access"]
    ci_checks = [e for e in env_events if e["data"].get("key") in _CI_ENV_KEYS]
    probes = [e for e in events if e["type"] == "evasion.probe"]
    sleeps = [e for e in events if e["type"] == "process.sleep"]
    sleep_then_activity = []
    for sleep in sleeps:
        ts = _parse_ts(sleep["timestamp"])
        if ts is None:
            continue
        after = [e for e in events if e is not sleep and (_parse_ts(e["timestamp"]) or ts) >= ts and e["stage"] == sleep["stage"]]
        if len(after) > 3:
            sleep_then_activity.append({"stage": sleep["stage"], "duration_s": sleep["data"].get("duration_s"), "events_after": len(after)})
    return {
        "ci_env_checks": [{"stage": e["stage"], "key": e["data"]["key"]} for e in ci_checks],
        "virtualization_probes": [{"stage": e["stage"], "path": e["data"].get("path")} for e in probes],
        "long_sleep_requests": [
            {"stage": e["stage"], "duration_s": e["data"].get("duration_s")}
            for e in sleeps
            if float(e["data"].get("duration_s", 0) or 0) >= 60
        ],
        "sleep_then_activity": sleep_then_activity,
    }


_DECODER_MODULES = ("base64", "binascii")
# How long after importing a decoder a compile still counts as "the decoded data
# was executed". A dropper decodes and runs its payload immediately; a package
# that imported base64 at startup and compiles something a minute later is doing
# two unrelated things.
_DECODE_EXEC_WINDOW_S = 10.0


def _base64_then_exec(eval_exec_calls: list[dict], imports: list[dict]) -> list[dict]:
    """Dynamic code execution that the *same file* set up by importing a decoder.

    The old rule asked only whether some import of base64 and some dynamic
    compile happened in the same stage. A stage is tens of seconds of hundreds
    of operations, so two unrelated files satisfied it routinely: it fired on more
    benign packages than malicious ones, while
    carrying ATTACK severity. Nearly all of the benign packages that reached HIGH
    reached it on this rule alone.

    Three conditions replace the stage check, all from evidence already
    recorded: the same caller file did both, the import came first, and the two
    were close in time. A caller we could not attribute never matches, so a
    broken attribution loses the signal instead of firing it on everything.
    """
    decoder_imports: dict[str, list[float]] = {}
    for event in imports:
        data = event.get("data") or {}
        if str(data.get("module", "")).split(".")[0] not in _DECODER_MODULES:
            continue
        caller = data.get("caller_file")
        moment = _parse_ts(event.get("timestamp"))
        if caller and moment is not None:
            decoder_imports.setdefault(str(caller), []).append(moment.timestamp())

    matched = []
    for event in eval_exec_calls:
        data = event.get("data") or {}
        caller = data.get("caller_file")
        moment = _parse_ts(event.get("timestamp"))
        if not caller or moment is None:
            continue
        when = moment.timestamp()
        if any(
            0 <= when - decoded <= _DECODE_EXEC_WINDOW_S
            for decoded in decoder_imports.get(str(caller), ())
        ):
            matched.append(event)
    return matched


def build_code_signals(events: list[dict], declared_deps: set[str], package_roots: tuple[str, ...] = (),
                       package_name: str | None = None) -> dict:
    compiles = [e for e in events if e["type"] == "code.compile"]
    dynamic = [e for e in compiles if not str(e["data"].get("filename") or "").endswith(".py")]
    runtime_roots = _runtime_roots(events)
    harness_programs = _harness_c_programs(events)
    by_owner = {owner: [] for owner in ("package", "build_tool", "harness", "unknown")}
    for event in dynamic:
        data = event["data"]
        owner = "harness" if _is_harness_launched_compile(data, harness_programs) else _code_owner(
            data.get("caller_file"), runtime_roots, package_roots, package_name
        )
        by_owner[owner].append(event)
    eval_exec_calls = by_owner["package"]
    runtime_internal = len(by_owner["build_tool"])
    harness_launched = len(by_owner["harness"])
    imports = [e for e in events if e["type"] == "code.import"]
    base64_then_exec = _base64_then_exec(eval_exec_calls, imports)
    loaded_top = {str(e["data"].get("module", "")).split(".")[0] for e in imports if e["data"].get("module")}
    dynamic_imports = sorted(m for m in loaded_top if m and m not in _STDLIB and m not in declared_deps and m != "sitecustomize")
    return {
        "eval_exec_calls": [{"stage": e["stage"], "filename": e["data"].get("filename"), "source_preview": e["data"].get("source_head"), "caller_file": e["data"].get("caller_file"), "caller_line": e["data"].get("caller_line")} for e in eval_exec_calls],
        "base64_then_exec": [{"stage": e["stage"], "filename": e["data"].get("filename")} for e in base64_then_exec],
        "dynamic_imports_undeclared": dynamic_imports,
        # Reported, not hidden: a reader can see how much was attributed to the
        # interpreter, and a sudden change in this number means the caller
        # attribution broke rather than that packages changed behavior.
        "runtime_internal_compiles_excluded": runtime_internal,
        "harness_launched_compiles_excluded": harness_launched,
        "unattributed_compiles": len(by_owner["unknown"]),
        "compiles_by_owner": {owner: len(rows) for owner, rows in by_owner.items()},
    }


def build_reputation_context(registry_meta: dict, download_stats: dict, typosquat: dict, static_scan_result: dict, diff_previous: dict, domain_intel: dict) -> dict:
    return {
        "registry": registry_meta,
        "download_stats": download_stats,
        "typosquat": typosquat,
        "static_scan": static_scan_result,
        "diff_against_previous_release": diff_previous,
        "domain_intel": domain_intel,
    }


def _correlation(title: str, confidence: float, pair: dict) -> dict:
    left_pid = pair["a"].get("pid")
    right_pid = pair["b"].get("pid")
    verified = left_pid is not None and left_pid == right_pid
    return {
        "title": title,
        "confidence": confidence,
        "gap_seconds": pair["gap_seconds"],
        "events": [pair["a"], pair["b"]],
        "verified": verified,
        "verification_reason": (
            f"same acting process pid={left_pid}"
            if verified
            else "time order observed, but a common acting process was not verified"
        ),
    }


def build_correlations(events: list[dict]) -> dict:
    decision_events = [e for e in events if not _is_harness_process_event(e)]
    chains = []
    for pair in _time_near(decision_events, "file.read", _NETWORK_OUT):
        chains.append(_correlation("Sensitive file read followed by network activity", 0.83, pair))
    for pair in _time_near(decision_events, "env.bulk_access", _NETWORK_OUT):
        chains.append(_correlation("Bulk environment variable access followed by network activity", 0.7, pair))
    for pair in _time_near(decision_events, "file.chmod", "process.exec", window_s=10.0):
        chains.append(_correlation("File permission change followed by execution", 0.75, pair))
    for pair in _time_near(decision_events, "code.import", _NETWORK_OUT):
        if str(pair["a"]["data"].get("module", "")) not in ("urllib", "http", "requests", "socket", "ssl"):
            chains.append(_correlation("Dynamically imported module followed by network activity", 0.6, pair))
    return {"chains": chains}


_BEHAVIOR_FLOW_LIMIT = 20


def _behavior_flow_target(event: dict) -> dict | None:
    data = event.get("data") or {}
    if event.get("category") == "network":
        for kind, names in (
            ("domain", ("domain", "host", "sni")),
            ("ip", ("dst_ip", "ip")),
            ("url", ("url", "path")),
        ):
            for name in names:
                value = data.get(name)
                if value:
                    return {"kind": kind, "value": str(value)}
    for kind, names in (
        ("path", ("path", "pathname", "caller_file", "filename")),
        ("module", ("module", "specifier")),
        ("exe", ("exe",)),
    ):
        for name in names:
            value = data.get(name)
            if value:
                return {"kind": kind, "value": str(value)}
    if event.get("type") == "env.bulk_access":
        return {"kind": "name", "value": "environment"}
    return None


def _behavior_flow(correlations: dict) -> dict:
    raw_chains = correlations.get("chains") or []
    chains = []
    for raw in raw_chains[:_BEHAVIOR_FLOW_LIMIT]:
        steps = []
        for event in raw.get("events") or []:
            data = event.get("data") or {}
            step = {
                "stage": event.get("stage"),
                "time": event.get("timestamp"),
                "source": event.get("category") or event.get("source") or "unknown",
                "action": event.get("type") or "unknown",
                "owner": event.get("owner") or data.get("owner"),
                "pid": event.get("pid"),
                "target": _behavior_flow_target(event),
                "carries": data.get("carries") or None,
                "downloads_executable": data.get("downloads_executable") or None,
                "build_tool_step": data.get("build_tool_step") or None,
                "parent_processes": data.get("parent_processes") or None,
                "downloads": data.get("downloads") or None,
            }
            steps.append({key: value for key, value in step.items() if value is not None})
        chain = {
            "title": raw.get("title") or "Observed behavior flow",
            "verified": bool(raw.get("verified")),
            "confidence": raw.get("confidence"),
            "gap_seconds": raw.get("gap_seconds"),
            "verified_by": ["time_order", "actor_lineage"]
            if raw.get("verified")
            else [],
            "verification_reason": raw.get("verification_reason"),
            "steps": steps,
        }
        chains.append({key: value for key, value in chain.items() if value is not None})
    return {
        "source": "correlations",
        "chains": chains,
        "omitted_chains": max(0, len(raw_chains) - len(chains)),
    }


def build_summary(all_signals: dict) -> dict:
    """Compressed factual digest, deliberately not a verdict/score — judgment is out of scope here."""
    process = all_signals["process_signals"]
    fs = all_signals["filesystem_signals"]
    network = all_signals["network_signals"]
    env = all_signals["env_signals"]
    timing = all_signals["timing_signals"]
    evasion = all_signals["evasion_signals"]
    code = all_signals["code_signals"]
    reputation = all_signals["reputation_context"]
    events = all_signals["events"]
    counts = {
        "commands": len(process["commands"]),
        "harness_commands_excluded": process["harness_commands_excluded"],
        "shell_spawns": len(process["shell_spawns"]),
        "downloader_invocations": len(process["downloader_invocations"]),
        "runtime_package_installs": len(process["runtime_package_installs"]),
        "sensitive_path_access": len(fs["sensitive_path_access"]),
        "outside_package_dir_writes": len(fs["outside_package_dir"]),
        "autostart_writes": len(fs["autorun_location_write"]),
        "loaded_undeclared_modules": len(fs["declared_vs_loaded_modules"]["loaded_undeclared"]),
        "exfil_channel_matches": len(network["exfil_channel_matches"]),
        "sni_ip_mismatches": len(network["sni_mismatches"]),
        # Distinct destinations the package itself aimed at, with this run's own
        # plumbing and the index pip installs from excluded. Destinations, not requests.
        "external_network_iocs": len(external_iocs(network["network_iocs"])),
        "ip_hardcode_bypass_attempts": len(network["ip_hardcode_bypass_attempts"]),
        "restricted_network_attempts": len(network["restricted_network_attempts"]),
        # Used by hyena_dast.pypi_adapter to decide network_sinkholed the same way npm does.
        "sinkholed_requests": len(network["sinkholed_requests"]),
        "exfil_pattern_requests": sum(
            bool(request.get("exfil_pattern_hits"))
            for request in network["sinkholed_requests"]
        ),
        "env_bulk_iterations": env["bulk_iteration_count"],
        "eval_exec_calls": len(code["eval_exec_calls"]),
        "base64_decode_then_exec": len(code["base64_then_exec"]),
        "ci_env_checks": len(evasion["ci_env_checks"]),
        "virtualization_probes": len(evasion["virtualization_probes"]),
        "correlation_chains": len(all_signals["correlations"]["chains"]),
        "verified_correlation_chains": sum(
            bool(chain.get("verified"))
            for chain in all_signals["correlations"]["chains"]
        ),
        "long_sleep_requests": len(evasion["long_sleep_requests"]),
        "sleep_then_activity": len(evasion["sleep_then_activity"]),
        "sandbox_escape_attempts": sum(
            event["type"] == "sandbox.escape_syscall" for event in events
        ),
        "privilege_change_attempts": sum(
            event["type"] == "privilege.change" for event in events
        ),
    }
    notable = []
    if process["shell_spawns"]:
        notable.append(f"{len(process['shell_spawns'])} shell process(es) spawned")
    if process["runtime_package_installs"]:
        notable.append(
            f"{len(process['runtime_package_installs'])} runtime package installation attempt(s)"
        )
    if fs["sensitive_path_access"]:
        notable.append(f"{len(fs['sensitive_path_access'])} sensitive path access(es)")
    if fs["declared_vs_loaded_modules"]["loaded_undeclared"]:
        notable.append("undeclared modules loaded at runtime: " + ", ".join(fs["declared_vs_loaded_modules"]["loaded_undeclared"][:10]))
    external = external_iocs(network["network_iocs"])
    if external:
        # Names the destinations instead of only counting them: the counted
        # arrays above could say "3 sinkholed requests" and never say to where.
        shown = ", ".join(
            i["value"] + (f":{i['ports'][0]}" if i["ports"] else "") + (f" {i['paths'][0]}" if i["paths"] else "")
            for i in external[:5]
        )
        more = f" (+{len(external) - 5} more)" if len(external) > 5 else ""
        notable.append(f"{len(external)} outbound destination(s) attempted: {shown}{more} -- all sinkholed, none reached the real host")
    if network["exfil_channel_matches"]:
        notable.append("possible exfil channel domains: " + ", ".join(network["exfil_channel_matches"][:10]))
    if network["sni_mismatches"]:
        notable.append(f"{len(network['sni_mismatches'])} TLS SNI/resolved-IP mismatch(es)")
    if network["ip_hardcode_bypass_attempts"]:
        notable.append(f"{len(network['ip_hardcode_bypass_attempts'])} connection(s) to an IP never seen in a DNS answer (possible hardcoded C2 address)")
    if network["restricted_network_attempts"]:
        notable.append(
            f"{len(network['restricted_network_attempts'])} metadata or restricted network access attempt(s)"
        )
    typosquat = reputation.get("typosquat", {})
    if typosquat.get("candidate"):
        notable.append(f"name resembles popular package '{typosquat['candidate']}' (edit distance {typosquat['distance']})")
    if reputation.get("registry", {}).get("days_since_publish") is not None and reputation["registry"]["days_since_publish"] < 3:
        notable.append(f"analyzed version published only {reputation['registry']['days_since_publish']} day(s) ago")
    if timing["residual_processes_after_exit"]:
        notable.append("process activity observed after a stage's own exit code was returned")
    if evasion["ci_env_checks"] or evasion["virtualization_probes"]:
        notable.append("CI/virtualization detection probes observed")
    # The destinations behind the network counts, carried in the digest rather than only
    # in network_signals.json: summary.json is what travels downstream. External only --
    # the index and this run's own plumbing stay in network_signals.json, auditable.
    return {
        "counts": counts,
        "notable": notable,
        "network_iocs": external,
        "behavior_flow": _behavior_flow(all_signals["correlations"]),
    }


def mark_relay_connections(events: list[dict], endpoint: tuple[str, int] | None) -> None:
    if not endpoint:
        return
    for event in events:
        data = event.get("data") or {}
        if event.get("type") == "network.connect" and (data.get("dst_ip"), data.get("dst_port")) == endpoint:
            data["relay"] = True


def mark_event_owners(events: list[dict], package_name: str | None) -> None:
    execs: dict[int, dict] = {}
    runtime_roots = _runtime_roots(events)
    harness_programs = _harness_c_programs(events)
    for event in events:
        data = event.get("data") or {}
        if event.get("type") == "process.exec" and isinstance(event.get("pid"), int):
            execs[event["pid"]] = event
        elif event.get("type") == "file.write_outside_site":
            data["owner"] = _write_owner(event, execs, package_name)
        elif event.get("type") == "code.compile":
            data["owner"] = (
                "harness" if _is_harness_launched_compile(data, harness_programs)
                else _code_owner(data.get("caller_file"), runtime_roots, package_name=package_name)
            )
    _annotate_process_ancestry(events, package_name)


def _annotate_process_ancestry(events: list[dict], package_name: str | None) -> None:
    """Keep observed ancestors on each exec; never infer a missing parent."""
    latest: dict[int, dict] = {}
    fork_parent: dict[int, int] = {}
    for event in events:
        data = event.get("data") or {}
        pid = event.get("pid")
        if event.get("type") == "process.fork" and isinstance(pid, int):
            child = data.get("child_pid")
            if isinstance(child, int):
                fork_parent[child] = pid
            continue
        if event.get("type") != "process.exec" or not isinstance(pid, int) or data.get("failed"):
            continue
        chain: list[dict] = []
        ancestor_pid = event.get("ppid") or fork_parent.get(pid)
        seen = {pid}
        while isinstance(ancestor_pid, int) and ancestor_pid > 1 and ancestor_pid not in seen and len(chain) < 16:
            seen.add(ancestor_pid)
            parent = latest.get(ancestor_pid)
            if parent is None:
                break
            parent_data = parent.get("data") or {}
            parent_argv = parent_data.get("argv") or []
            if isinstance(parent_argv, str):
                parent_argv = _exec_tokens(parent_data)
            chain.append({
                "pid": ancestor_pid,
                "comm": parent_data.get("comm") or _exec_exe(parent_data),
                "argv0": str(parent_argv[0]) if parent_argv else str(parent_data.get("exe") or ""),
            })
            ancestor_pid = parent.get("ppid") or fork_parent.get(ancestor_pid)
        data["parent_processes"] = chain
        data["lineage_complete"] = len(chain) >= 2 and ancestor_pid == 1
        data["build_tool_step"] = any(
            str(node[field]).rsplit("/", 1)[-1].lower() in _BUILD_TOOLS
            for node in chain
            for field in ("comm", "argv0")
        )
        command = " ".join(_exec_tokens(data))
        data["downloads"] = _exec_exe(data) in _DOWNLOADERS or bool(_DOWNLOADER_COMMAND.search(command))
        if data.get("harness"):
            owner = "harness"
        elif any(
            _code_owner(str(part), (), package_name=package_name) == "package"
            for part in (data.get("exe"), *_exec_tokens(data))
            if isinstance(part, str) and part.startswith("/")
        ):
            owner = "package"
        elif data["build_tool_step"] and not data["downloads"] and (
            _exec_exe(data) in _BUILD_TOOLS or _COMPILER_COMMAND.search(command)
        ):
            owner = "build_tool"
        else:
            owner = "unknown"
        data["owner"] = owner
        event["owner"] = owner
        latest[pid] = event


def build_all(sources: dict) -> dict:
    finished_at = sources["finished_at"]
    events = build_events_jsonl(
        sources["events"], sources["fs_diff"], sources["resource_usage"], sources["pcap_flows"], sources["dns_domains"],
        sources["env_log"], sources["code_log"], sources["sni_records"], finished_at, sources.get("sinkhole_records"),
        sources.get("sinkhole_dns_records"), sources.get("stage_resolver"),
        sources.get("sandbox_values"),
    )
    mark_relay_connections(events, sources.get("relay_endpoint"))
    mark_event_owners(events, sources.get("package_name"))
    sni_mismatch_records = sources.get("sni_mismatch_records", [])
    declared = set(sources.get("declared_deps", ()))
    result: dict[str, Any] = {"events": events}
    result["process_signals"] = build_process_signals(events)
    result["filesystem_signals"] = build_filesystem_signals(sources["fs_diff"], events, sources["workspace_root"], declared, sources.get("package_name"))
    result["network_signals"] = build_network_signals(events, sources["pcap_flows"], sources["dns_domains"], sources["sni_records"], sni_mismatch_records, sources.get("sinkhole_records"), sources.get("dns_answers"), sources.get("network_mode"), sources.get("sinkhole_status"), sources.get("sinkhole_dns_records"), sources.get("infra_ips"), sources.get("stage_resolver"), sources.get("relay_endpoint"), sources.get("sandbox_values"))
    result["env_signals"] = build_env_signals(events)
    result["timing_signals"] = build_timing_signals(sources["resource_usage"], sources["stages"])
    result["evasion_signals"] = build_evasion_signals(events)
    result["code_signals"] = build_code_signals(events, declared, package_name=sources.get("package_name"))
    result["reputation_context"] = build_reputation_context(
        sources.get("registry_meta", {}), sources.get("download_stats", {}), sources.get("typosquat", {}),
        sources.get("static_scan", {}), sources.get("diff_previous", {}), sources.get("domain_intel", {}),
    )
    result["correlations"] = build_correlations(events)
    result["summary"] = build_summary(result)
    return result
