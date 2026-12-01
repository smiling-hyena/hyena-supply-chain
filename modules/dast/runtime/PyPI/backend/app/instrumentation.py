import json
from pathlib import Path

ENV_LOG_NAME = "_env-access.log"
CODE_LOG_NAME = "_code-exec.log"
STAGE_LAUNCHER_NAME = "_dast_stage_launcher.py"
HARNESS_PROCESS_MARKER = "DAST_HARNESS_PROCESS:"


# Runs before each sandboxed stage.  It records only the PID Docker assigned to
# the command DAST itself launched, then replaces itself with that command.  A
# package-created child gets a different PID and is therefore not attributed to
# the harness.  ``python -S`` runs this file so sitecustomize does not record the
# launcher's own imports/environment access as package behavior.
_STAGE_LAUNCHER_SOURCE = '''\
import json, os, sys, time

if len(sys.argv) < 3:
    raise SystemExit("usage: launcher STAGE COMMAND [ARG ...]")

stage = sys.argv[1]
command = sys.argv[2:]
row = {
    "pid": os.getpid(),
    "stage": stage,
    "command": command,
    "timestamp": time.time(),
}
payload = (%(marker)r + json.dumps(row, ensure_ascii=True) + "\\n").encode("utf-8")
# This pipe terminates at the trusted host-side docker client.  A workspace
# file would be writable by the analyzed package (same sandbox UID), allowing
# it to forge harness PIDs and hide its own processes.
os.write(2, payload)

os.execvpe(command[0], command, os.environ)
''' % {"marker": HARNESS_PROCESS_MARKER}

# Auto-imported by CPython's site module at interpreter startup (via PYTHONPATH=/workspace) for every
# sandboxed invocation (-m pip, -c, console-script probes) without needing to rewrite each stage's command.
# sys.addaudithook covers compile/exec/import (real CPython audit events); plain os.environ reads are NOT
# audited by CPython, so env access is caught by wrapping os.environ in a logging proxy instead (mirrors the
# Node.js process.env Proxy approach). Every hook body is wrapped in try/except: raising from an audit hook
# propagates into the audited program and would break pip install itself.
_SITECUSTOMIZE_SOURCE = '''\
import json, os, sys, time

_STAGE = os.environ.get("DAST_STAGE", "unknown")
_WORKSPACE = os.environ.get("DAST_WORKSPACE", "/workspace")
_ENV_LOG = os.path.join(_WORKSPACE, "%(env_log)s")
_CODE_LOG = os.path.join(_WORKSPACE, "%(code_log)s")
# Raised from 2000. The call sweep now invokes hundreds of functions per run
# instead of five, and a run that hits this cap goes quiet partway through:
# every call after that point looks like it produced no behavior, which is
# indistinguishable from a call that genuinely did nothing. That distinction is
# the entire measurement, so the cap has to sit well above a normal run.
# A JSONL line here is a few hundred bytes, so the cap stays small against the /tmp
# tmpfs.
_MAX_LINES = 20000
_counts = {"env": 0, "code": 0}
# When the cap was first hit, so a consumer can tell "nothing happened after
# this" from "we stopped looking after this". Silence past this timestamp is
# not evidence.
_capped_at = {"env": None, "code": None}


def _write(path, kind, row):
    if _counts[kind] >= _MAX_LINES:
        if _capped_at[kind] is None:
            _capped_at[kind] = time.time()
            try:
                with open(path, "a", encoding="utf-8") as f:
                    f.write(json.dumps({"event": "log_capped", "limit": _MAX_LINES,
                                        "timestamp": _capped_at[kind], "stage": _STAGE}) + "\\n")
            except OSError:
                pass
        return
    _counts[kind] += 1
    row["timestamp"] = time.time()
    row["stage"] = _STAGE
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, default=str) + "\\n")
    except OSError:
        pass


def _s(value, limit=200):
    try:
        return str(value)[:limit]
    except Exception:
        return None


def _s_or_none(value, limit=200):
    """Like _s, but keeps a missing value missing.

    `_s(None)` is the string "None", and a caller recorded as the literal
    "None" is not recognizable as unattributed downstream -- it reads as a file
    with that name, so the host-side filter keeps it as package activity.
    """
    return _s(value, limit) if value is not None else None


class _EnvProxy(os._Environ):
    def __init__(self, real):
        self.__dict__.update(real.__dict__)

    def __iter__(self):
        try:
            _write(_ENV_LOG, "env", {"event": "bulk_iteration", "via": "__iter__"})
        except Exception:
            pass
        return super().__iter__()

    def keys(self):
        try:
            _write(_ENV_LOG, "env", {"event": "bulk_iteration", "via": "keys"})
        except Exception:
            pass
        return super().keys()

    def items(self):
        try:
            _write(_ENV_LOG, "env", {"event": "bulk_iteration", "via": "items"})
        except Exception:
            pass
        return super().items()

    def __getitem__(self, key):
        try:
            _write(_ENV_LOG, "env", {"event": "access", "key": _s(key, 100)})
        except Exception:
            pass
        return super().__getitem__(key)

    def get(self, key, default=None):
        try:
            _write(_ENV_LOG, "env", {"event": "access", "key": _s(key, 100)})
        except Exception:
            pass
        return super().get(key, default)


_SELF = globals().get("__file__") or "sitecustomize.py"


def _caller():
    """Which file asked for this compile/exec, skipping our own frames.

    Without it a compile event says only that one happened, and the analyzed
    package cannot be told apart from the interpreter. Compile events
    come from CPython itself building namedtuple classes during pip install, and
    without the caller each would be reported as the package running eval.

    Deliberately records the frame and judges nothing -- which callers count as
    the runtime's own is decided host-side in signals.py, where it can be
    changed without touching code that runs inside the sandbox.
    """
    try:
        frame = sys._getframe(1)
        while frame is not None:
            name = frame.f_code.co_filename
            if name != _SELF:
                return name, frame.f_lineno
            frame = frame.f_back
    except Exception:
        pass
    return None, None


def _audit_hook(event, args):
    try:
        if event == "compile":
            source, filename = (args[0] if args else None), (args[1] if len(args) > 1 else None)
            src = _s(source)
            caller_file, caller_line = _caller()
            _write(_CODE_LOG, "code", {"event": "compile", "filename": _s(filename), "source_head": src, "source_len": len(src) if src else 0, "caller_file": _s_or_none(caller_file, 300), "caller_line": caller_line})
        elif event == "exec":
            code = args[0] if args else None
            caller_file, caller_line = _caller()
            _write(_CODE_LOG, "code", {"event": "exec", "filename": _s(getattr(code, "co_filename", None)), "caller_file": _s_or_none(caller_file, 300), "caller_line": caller_line})
        elif event == "import":
            module = args[0] if args else None
            filename = args[1] if len(args) > 1 else None
            # Recorded for the same reason as on compile: "base64 was imported"
            # and "this file imported base64" are different facts, and only the
            # second one can be tied to the file that later ran decoded code.
            caller_file, caller_line = _caller()
            _write(_CODE_LOG, "code", {"event": "import", "module": _s(module, 200), "filename": _s(filename), "caller_file": _s_or_none(caller_file, 300), "caller_line": caller_line})
    except Exception:
        pass


try:
    # Where this interpreter keeps its own code, asked of the interpreter rather
    # than guessed from the path shape. The host-side filter needs it to tell
    # "the runtime compiled this" from "the package compiled this", and the
    # layout differs by platform, by distro and by virtualenv -- a pattern that
    # matches /usr/local/lib/python3.12/ silently matches nothing on a build
    # that installs elsewhere, and silently attributing CPython's own work to
    # the package is exactly the failure this records against.
    _write(_CODE_LOG, "code", {
        "event": "runtime_paths",
        "stdlib": _s(os.path.dirname(os.__file__), 300),
        "base_prefix": _s(sys.base_prefix, 300),
        "prefix": _s(sys.prefix, 300),
    })
except Exception:
    pass
try:
    os.environ = _EnvProxy(os.environ)
except Exception:
    pass
try:
    sys.addaudithook(_audit_hook)
except Exception:
    pass
'''


def bootstrap_source() -> str:
    return _SITECUSTOMIZE_SOURCE % {"env_log": ENV_LOG_NAME, "code_log": CODE_LOG_NAME}


def write_bootstrap(workspace: Path) -> None:
    """Writes sitecustomize.py into the workspace so PYTHONPATH=/workspace auto-loads it for every
    sandboxed python invocation (pip install, -c, console-script probes) without touching stage commands."""
    (workspace / "sitecustomize.py").write_text(bootstrap_source(), encoding="utf-8")


def write_stage_launcher(workspace: Path) -> None:
    """Writes the PID-recording wrapper used by sandboxed ``run_stage`` calls."""
    (workspace / STAGE_LAUNCHER_NAME).write_text(_STAGE_LAUNCHER_SOURCE, encoding="utf-8")


def stage_env(workspace_container_path: str = "/workspace", stage: str = "", ca_path: str | None = None) -> dict[str, str]:
    # PYTHONDONTWRITEBYTECODE: the sandbox images derive from the official python:X-slim images,
    # which ship the standard library without its __pycache__, and the root filesystem is read-only.
    # Every interpreter start then tried to write the stdlib's .pyc files -- thousands of refused
    # writes under /usr/local/lib per run, enough to fill the remote collector's typed-event cap so
    # the run's network connects were dropped. A package that writes a .pyc on purpose is still observed.
    env = {
        "PYTHONPATH": workspace_container_path,
        "DAST_WORKSPACE": workspace_container_path,
        "DAST_STAGE": stage,
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if ca_path:
        # Trusts the sinkhole's per-analysis MITM CA so its dynamically-issued leaf certs verify. Covers
        # the stdlib ssl module (SSL_CERT_FILE) and requests/urllib3 (REQUESTS_CA_BUNDLE overrides
        # certifi's bundled CAs) and curl-based tools (CURL_CA_BUNDLE) — code that pins its own CA bundle
        # or disables verification outright still won't be interceptable, same limitation any MITM has.
        env.update(SSL_CERT_FILE=ca_path, REQUESTS_CA_BUNDLE=ca_path, CURL_CA_BUNDLE=ca_path)
    return env


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows
