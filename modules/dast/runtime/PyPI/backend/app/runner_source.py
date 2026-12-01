"""Python source executed *inside* the sandbox container.

Kept out of package.py deliberately. These are programs, not helpers: they run
under a different interpreter, in a different filesystem, with untrusted code
loaded into the same process. Holding them as module-level strings here keeps
that boundary visible and keeps package.py about orchestration.

Delivery mirrors instrumentation.write_bootstrap -- the source is written into
the bind-mounted workspace and run with `python /workspace/<name>.py`, rather
than baked into the analysis image, so changing it needs no image rebuild.

The two runners here are the Python halves of npm's
sandbox/instrument/require-probe.js pipeline, and the two ecosystems are kept
deliberately symmetric: same phases, same outcome vocabulary, same progress
stream. A number that means one thing for npm and another for PyPI is not a
number worth collecting.
"""

from pathlib import Path

IMPORT_SWEEP_SCRIPT_NAME = "_dast_import_sweep.py"
IMPORT_SWEEP_TARGETS_NAME = "_import-sweep-targets.json"
IMPORT_SWEEP_LOG_NAME = "_import-sweep.jsonl"

FILE_SWEEP_SCRIPT_NAME = "_dast_file_sweep.py"
FILE_SWEEP_TARGETS_NAME = "_file-sweep-targets.json"
FILE_SWEEP_LOG_NAME = "_file-sweep.jsonl"

CALL_SWEEP_SCRIPT_NAME = "_dast_call_sweep.py"
CALL_SWEEP_TARGETS_NAME = "_call-sweep-targets.json"
CALL_SWEEP_CANDIDATES_NAME = "_call-candidates.jsonl"
CALL_SWEEP_PROGRESS_NAME = "_call-progress.jsonl"
CALL_SWEEP_RESULTS_NAME = "_call-results.jsonl"

# Importing one module runs only that module's top-level code. A package's
# import-time payload routinely sits in a submodule that importing the package
# root never reaches -- the old behavior (try import candidates, stop at the
# first that works) executed exactly one of them and called the package
# covered. This imports every module the package installed.
#
# Four properties matter more than they look:
#
#   * Results stream to a JSONL file, flushed per line, instead of being
#     printed at the end. The file is on the bind-mounted workspace, so the
#     host reads completed results even if a later import kills its child.
#   * Each import runs in a fresh child interpreter, sequentially. Isolation,
#     not parallelism: a hanging/SystemExit/monkey-patching module cannot stop
#     or contaminate the modules after it, while trace attribution remains
#     deterministic and the installed filesystem stays shared.
#   * A "started" line precedes each import and a result follows it. The parent
#     kills a child that exceeds its per-module budget, records that timeout,
#     and continues instead of sacrificing the whole sweep.
#   * BaseException, not Exception. A module doing sys.exit() on import raises
#     SystemExit, which is not an Exception.
#
# A successful import can leave a daemon thread that performs the interesting
# work a moment later. Exiting Python immediately kills that thread, so the
# child keeps the *same interpreter* alive briefly when import created a new
# live thread. A sleep in the parent or container would not preserve it.
_IMPORT_SWEEP_SOURCE = '''\
import atexit, importlib, json, os, signal, subprocess, sys, threading, time, warnings

sys.path.insert(0, "/workspace/site")

# A package that warns on import is normal and not what this stage measures;
# unfiltered they can also be slow enough to matter across hundreds of modules.
warnings.simplefilter("ignore")

_monotonic = time.monotonic
_sleep = time.sleep
_enumerate_threads = threading.enumerate


def _emit(log_path, row):
    # Open per row: the parent and exactly one sequential child may both append,
    # and no buffered handle should be inherited across an untrusted import.
    with open(log_path, "a", encoding="utf-8") as _log:
        _log.write(json.dumps(row, default=str) + "\\n")
        _log.flush()


def _child(log_path, name, child_budget, settle_timeout):
    deadline = _monotonic() + child_budget
    started = _monotonic()
    before = {id(thread) for thread in _enumerate_threads() if thread.is_alive()}
    _emit(log_path, {"module": name, "event": "started", "pid": os.getpid()})
    ok = False
    error = None
    try:
        importlib.import_module(name)
        ok = True
    except BaseException as exc:
        error = exc

    # Hold this interpreter open only when the import left a live background
    # thread. This catches delayed daemon-thread payloads without adding a fixed
    # delay to every ordinary module. Keep a small margin for writing the row.
    new_threads = [thread for thread in _enumerate_threads()
                   if thread.is_alive() and id(thread) not in before]
    settle_seconds = min(settle_timeout, max(0.0, deadline - _monotonic() - 0.1))
    if new_threads and settle_seconds > 0:
        _sleep(settle_seconds)

    row = {
        "module": name,
        "ok": ok,
        "duration_ms": round((_monotonic() - started) * 1000, 1),
        "settle_ms": round(settle_seconds * 1000, 1) if new_threads else 0.0,
        "background_threads": len(new_threads),
    }
    if error is not None:
        row.update(error_type=type(error).__name__, error=str(error)[:300])
    _emit(log_path, row)


def _kill_subprocess(proc):
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (OSError, ProcessLookupError):
        try:
            proc.kill()
        except OSError:
            pass


def _run_posix_child(log_path, name, child_budget, settle_timeout):
    """Fork without exec so DAST's own isolation process is not misclassified
    as a package-spawned `python` command in the syscall trace."""
    pid = os.fork()
    if pid == 0:
        try:
            try:
                os.setsid()
            except OSError:
                pass
            _child(log_path, name, child_budget, settle_timeout)
            # os._exit avoids inheriting and flushing the parent's Python IO
            # state, but imported packages may deliberately register payloads
            # with atexit. Exercise those handlers explicitly first.
            try:
                atexit._run_exitfuncs()
            except BaseException:
                pass
        finally:
            os._exit(0)

    deadline = _monotonic() + child_budget + 0.5
    while _monotonic() < deadline:
        finished, _status = os.waitpid(pid, os.WNOHANG)
        if finished == pid:
            return False
        _sleep(0.02)
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        os.waitpid(pid, 0)
    except OSError:
        pass
    return True


def _run_portable_child(log_path, name, child_budget, settle_timeout):
    """Windows-only fallback used by local tests; production sandboxes are Linux."""
    command = [sys.executable, os.path.abspath(__file__), "--child", log_path,
               name, str(child_budget), str(settle_timeout)]
    started = _monotonic()
    proc = subprocess.Popen(command)
    try:
        proc.wait(timeout=child_budget + 0.5)
        return False
    except subprocess.TimeoutExpired:
        _kill_subprocess(proc)
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        return True


if len(sys.argv) > 1 and sys.argv[1] == "--child":
    _child(sys.argv[2], sys.argv[3], float(sys.argv[4]), float(sys.argv[5]))
else:
    _LOG, _TARGETS, _BUDGET = sys.argv[1], sys.argv[2], float(sys.argv[3])
    _PER_IMPORT_TIMEOUT = float(sys.argv[4]) if len(sys.argv) > 4 else 10.0
    _SETTLE_TIMEOUT = float(sys.argv[5]) if len(sys.argv) > 5 else 3.0
    _deadline = _monotonic() + _BUDGET

    with open(_TARGETS, encoding="utf-8") as _f:
        _modules = json.load(_f)

    for _name in _modules:
        remaining = _deadline - _monotonic()
        if remaining <= 0:
            _emit(_LOG, {"module": _name, "ok": False, "skipped": "budget"})
            continue
        child_budget = min(_PER_IMPORT_TIMEOUT, remaining)
        started = _monotonic()
        timed_out = (
            _run_posix_child(_LOG, _name, child_budget, _SETTLE_TIMEOUT)
            if os.name == "posix" and hasattr(os, "fork")
            else _run_portable_child(_LOG, _name, child_budget, _SETTLE_TIMEOUT)
        )
        if timed_out:
            _emit(_LOG, {
                "module": _name,
                "ok": False,
                "timed_out": True,
                "error_type": "TimeoutError",
                "error": "import exceeded per-module timeout",
                "duration_ms": round((_monotonic() - started) * 1000, 1),
            })
'''

# Last-resort execution for packages that pip cannot install or Python cannot
# import normally.  Targets are package-owned source files selected on the
# host; each runs in an isolated child so one hostile/broken file cannot stop
# the rest.  Loading through a synthetic dotted module avoids executing a
# broken package __init__ merely to reach a submodule, while still giving
# relative imports a useful __package__ and package path.
_FILE_SWEEP_SOURCE = '''\
import atexit, importlib.util, json, os, runpy, signal, subprocess, sys, threading, time, types, warnings

warnings.simplefilter("ignore")
_monotonic = time.monotonic
_sleep = time.sleep
_enumerate_threads = threading.enumerate


def _emit(log_path, row):
    with open(log_path, "a", encoding="utf-8") as _log:
        _log.write(json.dumps(row, default=str) + "\\n")
        _log.flush()


def _install_parent_packages(name, path, root):
    parts = name.split(".")
    rel_parts = os.path.relpath(path, root).replace("\\\\", "/").split("/")
    is_init = rel_parts[-1] == "__init__.py"
    package_parts = parts if is_init else parts[:-1]
    for depth in range(1, len(package_parts) + 1):
        package_name = ".".join(parts[:depth])
        if package_name in sys.modules:
            continue
        package = types.ModuleType(package_name)
        package.__package__ = package_name
        package.__path__ = [os.path.join(root, *rel_parts[:depth])]
        package.__file__ = os.path.join(package.__path__[0], "__init__.py")
        sys.modules[package_name] = package


def _patch_setup():
    # The sandbox base image does not guarantee setuptools/distutils are
    # importable (python:3.12-slim ships neither), and this probe must not
    # depend on an earlier bootstrap step having populated /workspace/_bootstrap
    # in time. When the real package is unavailable, inject a minimal stand-in
    # into sys.modules so `from setuptools import setup` (or distutils.core's
    # equivalent) still resolves -- this only needs to intercept the setup()
    # call itself, not provide a working build backend.
    def setup(*args, **kwargs):
        return kwargs
    try:
        import setuptools
        setuptools.setup = setup
    except BaseException:
        stub = types.ModuleType("setuptools")
        stub.setup = setup
        stub.find_packages = lambda *args, **kwargs: []
        sys.modules["setuptools"] = stub
    try:
        import distutils.core
        distutils.core.setup = setup
    except BaseException:
        core_stub = types.ModuleType("distutils.core")
        core_stub.setup = setup
        distutils_stub = sys.modules.get("distutils") or types.ModuleType("distutils")
        distutils_stub.core = core_stub
        sys.modules["distutils"] = distutils_stub
        sys.modules["distutils.core"] = core_stub


def _execute(target):
    path = target["path"]
    root = target["root"]
    mode = target.get("mode", "module")
    sys.path.insert(0, root)
    if "/workspace/_bootstrap" not in sys.path:
        sys.path.insert(0, "/workspace/_bootstrap")
    if mode == "setup":
        _patch_setup()
        old_argv = sys.argv
        old_cwd = os.getcwd()
        try:
            os.chdir(os.path.dirname(path))
            sys.argv = [path, "--name"]
            runpy.run_path(path, run_name="__main__")
        finally:
            sys.argv = old_argv
            os.chdir(old_cwd)
        return

    name = target.get("module") or "__dast_probe__"
    _install_parent_packages(name, path, root)
    is_package = os.path.basename(path) == "__init__.py"
    spec = importlib.util.spec_from_file_location(
        name, path,
        submodule_search_locations=[os.path.dirname(path)] if is_package else None,
    )
    if spec is None or spec.loader is None:
        runpy.run_path(path, run_name="__dast_probe__")
        return
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)


def _child(log_path, target, child_budget, settle_timeout):
    deadline = _monotonic() + child_budget
    started = _monotonic()
    before = {id(thread) for thread in _enumerate_threads() if thread.is_alive()}
    identity = target.get("relative_path") or target["path"]
    _emit(log_path, {"path": identity, "event": "started", "pid": os.getpid(), "mode": target.get("mode", "module")})
    ok = False
    error = None
    try:
        _execute(target)
        ok = True
    except SystemExit as exc:
        # argparse and setup.py commonly use a successful SystemExit.  Preserve
        # non-zero exits as failures without allowing either to kill the sweep.
        ok = exc.code in (None, 0)
        if not ok:
            error = exc
    except BaseException as exc:
        error = exc

    new_threads = [thread for thread in _enumerate_threads()
                   if thread.is_alive() and id(thread) not in before]
    settle_seconds = min(settle_timeout, max(0.0, deadline - _monotonic() - 0.1))
    if new_threads and settle_seconds > 0:
        _sleep(settle_seconds)
    row = {
        "path": identity,
        "mode": target.get("mode", "module"),
        "module": target.get("module"),
        "ok": ok,
        "duration_ms": round((_monotonic() - started) * 1000, 1),
        "settle_ms": round(settle_seconds * 1000, 1) if new_threads else 0.0,
        "background_threads": len(new_threads),
    }
    if error is not None:
        row.update(error_type=type(error).__name__, error=str(error)[:300])
    _emit(log_path, row)


def _run_posix_child(log_path, target, child_budget, settle_timeout):
    pid = os.fork()
    if pid == 0:
        try:
            try:
                os.setsid()
            except OSError:
                pass
            _child(log_path, target, child_budget, settle_timeout)
            try:
                atexit._run_exitfuncs()
            except BaseException:
                pass
        finally:
            os._exit(0)
    deadline = _monotonic() + child_budget + 0.5
    while _monotonic() < deadline:
        finished, _status = os.waitpid(pid, os.WNOHANG)
        if finished == pid:
            return False
        _sleep(0.02)
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        os.waitpid(pid, 0)
    except OSError:
        pass
    return True


def _run_portable_child(log_path, target, child_budget, settle_timeout):
    command = [sys.executable, os.path.abspath(__file__), "--child", log_path,
               json.dumps(target), str(child_budget), str(settle_timeout)]
    proc = subprocess.Popen(command)
    try:
        proc.wait(timeout=child_budget + 0.5)
        return False
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        return True


if len(sys.argv) > 1 and sys.argv[1] == "--child":
    _child(sys.argv[2], json.loads(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]))
else:
    _LOG, _TARGETS, _BUDGET = sys.argv[1], sys.argv[2], float(sys.argv[3])
    _PER_FILE_TIMEOUT = float(sys.argv[4]) if len(sys.argv) > 4 else 10.0
    _SETTLE_TIMEOUT = float(sys.argv[5]) if len(sys.argv) > 5 else 3.0
    _deadline = _monotonic() + _BUDGET
    with open(_TARGETS, encoding="utf-8") as _f:
        _targets = json.load(_f)
    for _target in _targets:
        identity = _target.get("relative_path") or _target["path"]
        remaining = _deadline - _monotonic()
        if remaining <= 0:
            _emit(_LOG, {"path": identity, "ok": False, "skipped": "budget", "mode": _target.get("mode", "module")})
            continue
        child_budget = min(_PER_FILE_TIMEOUT, remaining)
        started = _monotonic()
        timed_out = (
            _run_posix_child(_LOG, _target, child_budget, _SETTLE_TIMEOUT)
            if os.name == "posix" and hasattr(os, "fork")
            else _run_portable_child(_LOG, _target, child_budget, _SETTLE_TIMEOUT)
        )
        if timed_out:
            _emit(_LOG, {
                "path": identity, "mode": _target.get("mode", "module"),
                "module": _target.get("module"), "ok": False, "timed_out": True,
                "error_type": "TimeoutError", "error": "file execution exceeded per-file timeout",
                "duration_ms": round((_monotonic() - started) * 1000, 1),
            })
'''

# Importing a module runs its top-level code and nothing else. The payload in a
# poisoned package is commonly behind a function that has to actually be called.
# The previous runner called at most five of them, only plain functions, and
# only ones with no required parameter -- which excluded every class, every
# coroutine, every generator, and any function taking an argument.
#
# This walks the exports and calls what it finds. Four things it gets right that
# a naive version does not:
#
#   * Traversal and calling are separate phases, with the candidate list written
#     to disk in between. Walking while calling means one function that kills
#     the interpreter destroys the record of everything still untried.
#   * Coroutine functions are awaited to completion, not merely called. Calling
#     one returns a coroutine object and runs none of the body.
#   * Generator functions are advanced. Calling one runs none of the body
#     either; execution is deferred to the first next(). Left unadvanced they
#     are scored as "called, did nothing", which is indistinguishable from a
#     payload gated behind a condition -- a different problem with a different
#     fix, and the distinction this whole measurement rests on.
#   * Classes are constructed rather than called, and their static and class
#     methods are reached separately, since those need no instance.
_CALL_SWEEP_SOURCE = '''\
import json, sys, time, warnings

sys.path.insert(0, "/workspace/site")

_CANDIDATES, _PROGRESS, _RESULTS = sys.argv[1], sys.argv[2], sys.argv[3]
_TARGETS, _BUDGET = sys.argv[4], float(sys.argv[5])
_deadline = time.monotonic() + _BUDGET

warnings.simplefilter("ignore")

with open(_TARGETS, encoding="utf-8") as _f:
    _spec = json.load(_f)
_MODULES, _ROOTS = _spec["modules"], tuple(_spec["roots"])

MAX_DEPTH = %(max_depth)d
MAX_CANDIDATES = %(max_candidates)d
MAX_GENERATOR_STEPS = %(max_generator_steps)d
SETTLE_TIMEOUT_S = %(settle_timeout_s)f

import asyncio, importlib, inspect, os, types  # noqa: E402

_cand_log = open(_CANDIDATES, "a", encoding="utf-8")
_prog_log = open(_PROGRESS, "a", encoding="utf-8")
_res_log = open(_RESULTS, "a", encoding="utf-8")


def _write(handle, row):
    handle.write(json.dumps(row, default=str) + "\\n")
    handle.flush()


CALLABLE_KINDS = {"function", "async_function", "generator", "async_generator",
                  "class", "builtin", "ambiguous"}


def classify(obj):
    # isclass first: a class is not a coroutine function, but some of the
    # inspect predicates answer surprisingly for callables with __call__.
    if inspect.isclass(obj):
        return "class"
    if inspect.isasyncgenfunction(obj):
        return "async_generator"
    if inspect.iscoroutinefunction(obj):
        return "async_function"
    if inspect.isgeneratorfunction(obj):
        return "generator"
    if inspect.isfunction(obj) or inspect.ismethod(obj):
        return "function"
    if inspect.isbuiltin(obj) or isinstance(obj, types.BuiltinFunctionType):
        return "builtin"
    if isinstance(obj, types.ModuleType):
        return "module"
    if callable(obj):
        return "ambiguous"
    if isinstance(obj, dict) or hasattr(obj, "__dict__"):
        return "object"
    return "other"


def owned(obj):
    """True when obj was defined by the package under analysis.

    Without this the sweep calls functions belonging to every co-installed
    dependency that the package happens to re-export -- requests pulling in
    urllib3, say. Those are not the analysis target, and executing them
    produces behavior attributed to the wrong package.
    """
    module = getattr(obj, "__module__", "") or ""
    return any(module == root or module.startswith(root + ".") for root in _ROOTS)


def signature_of(obj):
    try:
        sig = inspect.signature(obj)
    except (TypeError, ValueError):
        return {"params": [], "source": "none"}
    params = []
    for param in sig.parameters.values():
        params.append({
            "name": param.name,
            "kind": str(param.kind),
            "has_default": param.default is not inspect.Parameter.empty,
            "annotation": (None if param.annotation is inspect.Parameter.empty
                           else str(param.annotation)),
        })
    return {"params": params, "source": "signature"}


# Kept off /tmp's root and clearly marked. /tmp is a tmpfs mounted `exec` in
# both sandboxes precisely so that a payload writing a file and running it is
# observable (dropped_then_executed). A file this probe creates itself would be
# indistinguishable from that without the marker prefix.
PROBE_PATH_PREFIX = "/tmp/.dast-probe"

# Matched against the words in the parameter's own name. Word matching, not
# substring or exact matching: output_path, base_url and access_token are the
# normal shapes, and an exact match misses every one of them.
NAME_HINTS = [
    (("url", "uri", "endpoint", "host", "hostname", "origin"), lambda: "http://127.0.0.1:8080/"),
    (("path", "filepath", "file", "filename", "dir", "dirname", "dest", "destination", "cwd"),
     lambda: PROBE_PATH_PREFIX + "-" + str(os.getpid())),
    (("token", "secret", "auth", "password", "passwd", "apikey", "credential"), lambda: "probe-token"),
    (("port",), lambda: 8080),
    (("timeout", "delay", "interval", "wait"), lambda: 1),
    (("callback", "cb", "fn", "func", "handler", "hook"), lambda: (lambda *a, **k: None)),
    (("data", "payload", "body", "options", "opts", "config", "params", "kwargs"), dict),
    (("name", "id", "label", "title", "message", "msg", "text"), lambda: "probe"),
    (("count", "size", "length", "limit", "offset", "index", "num", "n"), lambda: 1),
    (("enabled", "flag", "force", "debug", "verbose", "silent"), lambda: False),
    (("list", "items", "values", "rows"), list),
]

# base_url -> [base, url];  outputPath -> [output, path]
def _words(name):
    spaced = ""
    for index, char in enumerate(str(name)):
        if char.isupper() and index and not str(name)[index - 1].isupper():
            spaced += " "
        spaced += char.lower() if char.isalnum() else " "
    return [part for part in spaced.split() if part]


def _hint_for(name):
    parts = set(_words(name))
    for vocabulary, factory in NAME_HINTS:
        if parts.intersection(vocabulary):
            return factory
    return None


_ANNOTATION_VALUES = {
    str: "probe", int: 1, float: 1.0, bool: False, bytes: b"probe",
    list: list, dict: dict, tuple: tuple, set: set, frozenset: frozenset,
}


def _from_annotation(annotation):
    """A value matching the declared type, or None when nothing is declared.

    Unlike JavaScript, Python signatures often carry real type information, so
    this tier is worth having here even though the npm side has nothing to put
    in it. Whether it beats the name heuristics is exactly what the per-strategy
    coverage numbers are for.
    """
    if annotation is inspect.Parameter.empty or annotation is None:
        return None
    origin = getattr(__import__("typing"), "get_origin")(annotation)
    if origin is not None:
        args = getattr(__import__("typing"), "get_args")(annotation)
        if type(None) in args:
            return (None,)  # Optional[X]: None is a value the author allowed for
        annotation = origin
    if callable(annotation) and annotation.__class__.__name__ == "ABCMeta":
        return None
    value = _ANNOTATION_VALUES.get(annotation)
    if value is None:
        return None
    return (value() if callable(value) else value,)


STRATEGY_RANK = {"defaults": 0, "annotation": 1, "name_hint": 2, "empty": 3}


def synthesize_args(obj):
    """Positional args, keyword args, and the weakest strategy any of them needed.

    The label is the weakest rather than the strongest because a call is only
    as trustworthy as its least-informed argument; labelling by the best
    strategy used would flatter the coverage numbers this work exists to
    produce.
    """
    try:
        sig = inspect.signature(obj)
    except (TypeError, ValueError):
        return [], {}, "defaults"
    args, kwargs, weakest = [], {}, "defaults"

    def note(strategy):
        nonlocal weakest
        if STRATEGY_RANK[strategy] > STRATEGY_RANK[weakest]:
            weakest = strategy

    for param in sig.parameters.values():
        if param.kind in (param.VAR_POSITIONAL, param.VAR_KEYWORD):
            continue  # filling these changes the shape the function expects
        if param.default is not inspect.Parameter.empty:
            continue  # the default is by definition what the author intended
        if param.name in ("self", "cls"):
            continue
        from_annotation = _from_annotation(param.annotation)
        if from_annotation is not None:
            value = from_annotation[0]
            note("annotation")
        else:
            factory = _hint_for(param.name)
            if factory is not None:
                value = factory()
                note("name_hint")
            else:
                value = {}
                note("empty")
        if param.kind == param.KEYWORD_ONLY:
            kwargs[param.name] = value
        else:
            args.append(value)
    return args, kwargs, weakest


def walk(obj, path, depth, seen, keep, out):
    if len(out) >= MAX_CANDIDATES:
        return
    marker = id(obj)
    if marker in seen:
        return
    seen.add(marker)
    # id() is only unique among live objects. Holding a reference stops a
    # collected object's address being reused for a different one, which would
    # make the cycle check silently skip real candidates.
    keep.append(obj)

    kind = classify(obj)
    if kind in CALLABLE_KINDS:
        if not owned(obj):
            return
        _args, _kwargs, _strategy = synthesize_args(obj)
        out.append({"path": list(path), "kind": kind, "signature": signature_of(obj),
                    "args": _args, "kwargs": _kwargs, "arg_strategy": _strategy})
        if kind == "class":
            # Static and class methods need no instance, so they are reachable
            # now. Instance methods are not walked: reaching them means
            # constructing first, which is a call, and calls belong to the
            # other phase.
            for name in _safe_dir(obj):
                if name.startswith("_"):
                    continue
                raw = inspect.getattr_static(obj, name, None)
                if not isinstance(raw, (staticmethod, classmethod)):
                    continue
                member = _safe_getattr(obj, name)
                if member is None:
                    continue
                member_kind = classify(member)
                if member_kind in CALLABLE_KINDS:
                    m_args, m_kwargs, m_strategy = synthesize_args(member)
                    out.append({"path": list(path) + [name], "kind": member_kind,
                                "signature": signature_of(member),
                                "args": m_args, "kwargs": m_kwargs,
                                "arg_strategy": m_strategy})
        return

    if kind not in ("module", "object") or depth >= MAX_DEPTH:
        return
    for name in _safe_dir(obj):
        if name.startswith("_"):
            continue
        if len(out) >= MAX_CANDIDATES:
            return
        child = _safe_getattr(obj, name)
        if child is None:
            continue
        walk(child, list(path) + [name], depth + 1, seen, keep, out)


def _safe_dir(obj):
    try:
        return sorted(dir(obj))
    except BaseException:
        return []


def _safe_getattr(obj, name):
    # A module-level __getattr__ (PEP 562) or a metaclass descriptor makes this
    # an arbitrary call, not a lookup. It can raise, and it can be the payload.
    try:
        return getattr(obj, name, None)
    except BaseException:
        return None


def _advance(iterator):
    advanced = 0
    for _ in range(MAX_GENERATOR_STEPS):
        try:
            next(iterator)
        except StopIteration:
            advanced += 1
            break
        except BaseException as exc:
            return advanced, exc
        advanced += 1
    return advanced, None


async def _drain_async_gen(agen):
    advanced = 0
    for _ in range(MAX_GENERATOR_STEPS):
        try:
            await agen.__anext__()
        except StopAsyncIteration:
            advanced += 1
            break
        advanced += 1
    return advanced


def invoke(target, kind, args, cid, path, kwargs=None):
    record = {"id": cid, "path": ".".join(path), "kind": kind,
              "advanced": 0, "outcome": None}
    started = time.monotonic()
    _write(_prog_log, {"ev": "call_start", "id": cid, "path": record["path"],
                       "kind": kind, "pid": os.getpid(), "ts": time.time()})
    try:
        returned = target(*args, **(kwargs or {}))
    except BaseException as exc:
        record["outcome"] = "exception"
        record["error_type"] = type(exc).__name__
        record["error"] = str(exc)[:300]
        record["duration_ms"] = round((time.monotonic() - started) * 1000, 1)
        record["settle_ms"] = record["duration_ms"]
        _write(_prog_log, {"ev": "call_returned", "id": cid, "returns": "throw", "ts": time.time()})
        _write(_prog_log, {"ev": "call_settled", "id": cid, "outcome": "exception", "ts": time.time()})
        return record

    record["duration_ms"] = round((time.monotonic() - started) * 1000, 1)
    if inspect.isawaitable(returned):
        returns = "awaitable"
    elif inspect.isasyncgen(returned):
        returns = "async_generator"
    elif inspect.isgenerator(returned):
        returns = "generator"
    else:
        returns = "value"
    _write(_prog_log, {"ev": "call_returned", "id": cid, "returns": returns, "ts": time.time()})

    if returns == "awaitable":
        # The reason call_returned and call_settled are separate events.
        # Calling a coroutine function runs none of the body; it runs here.
        try:
            asyncio.run(asyncio.wait_for(returned, SETTLE_TIMEOUT_S))
            record["outcome"] = "returned"
        except asyncio.TimeoutError:
            record["outcome"] = "timeout"
        except BaseException as exc:
            record["outcome"] = "rejected"
            record["error_type"] = type(exc).__name__
            record["error"] = str(exc)[:300]
    elif returns == "async_generator":
        try:
            record["advanced"] = asyncio.run(
                asyncio.wait_for(_drain_async_gen(returned), SETTLE_TIMEOUT_S))
            record["outcome"] = "returned"
        except asyncio.TimeoutError:
            record["outcome"] = "timeout"
        except BaseException as exc:
            record["outcome"] = "rejected"
            record["error_type"] = type(exc).__name__
            record["error"] = str(exc)[:300]
    elif returns == "generator":
        advanced, exc = _advance(returned)
        record["advanced"] = advanced
        if exc is None:
            record["outcome"] = "returned"
        else:
            record["outcome"] = "exception"
            record["error_type"] = type(exc).__name__
            record["error"] = str(exc)[:300]
    else:
        record["outcome"] = "returned"

    record["settle_ms"] = round((time.monotonic() - started) * 1000, 1)
    _write(_prog_log, {"ev": "call_settled", "id": cid, "outcome": record["outcome"],
                       "ts": time.time()})
    return record


# ---- phase 1: traverse every loaded module and write the candidate list ----
_candidates = []
for _name in _MODULES:
    if len(_candidates) >= MAX_CANDIDATES:
        break
    try:
        _module = importlib.import_module(_name)
    except BaseException:
        continue  # already recorded by the import sweep; nothing to add here
    _found = []
    try:
        walk(_module, [_name], 0, set(), [], _found)
    except BaseException as _exc:
        _write(_cand_log, {"module": _name, "walk_error": str(_exc)[:300]})
        continue
    for _entry in _found:
        _cid = len(_candidates)
        _row = {"id": _cid, "module": _name, "path": ".".join(_entry["path"]),
                "kind": _entry["kind"],
                "params": [p["name"] for p in _entry["signature"]["params"]],
                "signature_source": _entry["signature"]["source"],
                "arg_strategy": _entry["arg_strategy"]}
        _write(_cand_log, _row)
        _candidates.append((_cid, _entry, _row))

# ---- phase 2: call them, each batch in its own process ----
#
# The timeout has to be enforced from outside the process doing the work. A
# signal.alarm in the same process is stopped by a C extension holding the GIL,
# and nothing in-process interrupts a blocking syscall. SIGKILL from the parent
# always works.
#
# fork, specifically: the child inherits every module the traversal phase
# already imported, so isolation costs nothing extra here -- unlike the npm
# side, where a forked child has an empty require cache and has to load the
# module again. Where fork is unavailable the sweep runs in-process instead of
# using spawn, which would re-execute this script from the top.
BATCH_SIZE = %(batch_size)d
BATCH_TIMEOUT_S = %(batch_timeout_s)f
PER_CALL_TIMEOUT_S = %(per_call_timeout_s)f

import multiprocessing, signal  # noqa: E402

try:
    _MP = multiprocessing.get_context("fork")
except ValueError:
    _MP = None


def _resolve(entry):
    obj = sys.modules.get(entry["path"][0])
    try:
        for segment in entry["path"][1:]:
            obj = getattr(obj, segment)
    except BaseException:
        return None
    return obj


def _call_one(cid, entry, row, out):
    target = _resolve(entry)
    if target is None or not callable(target):
        _write(out, dict(row, outcome="not_attempted"))
        return
    _write(out, dict(row, **invoke(target, entry["kind"], entry["args"], cid, entry["path"],
                                   entry["kwargs"])))


def _child(batch):
    # Fresh handles rather than the inherited ones: two processes appending
    # through the same buffered writer can interleave a partial line.
    global _res_log, _prog_log
    _res_log = open(_RESULTS, "a", encoding="utf-8")
    _prog_log = open(_PROGRESS, "a", encoding="utf-8")
    for cid, entry, row in batch:
        _call_one(cid, entry, row, _res_log)
    _res_log.close()
    _prog_log.close()


def _completed_ids():
    ids = set()
    try:
        with open(_RESULTS, encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    ids.add(json.loads(line)["id"])
                except ValueError:
                    pass  # a kill mid-write truncates one line; the rest stand
    except OSError:
        pass
    return ids


def _run_isolated(batch, timeout):
    proc = _MP.Process(target=_child, args=(batch,))
    proc.start()
    proc.join(timeout)
    if proc.is_alive():
        try:
            os.kill(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.join(5)
        return False
    return True


_batches = [_candidates[i:i + BATCH_SIZE] for i in range(0, len(_candidates), BATCH_SIZE)]
for _batch in _batches:
    if time.monotonic() > _deadline:
        for _cid, _entry, _row in _batch:
            _write(_res_log, dict(_row, outcome="skipped_budget"))
        continue
    if _MP is None:
        for _cid, _entry, _row in _batch:
            _call_one(_cid, _entry, _row, _res_log)
        continue
    _run_isolated(_batch, min(BATCH_TIMEOUT_S, max(1.0, _deadline - time.monotonic())))
    # A kill takes down every candidate in the batch, not just the one that
    # hung. Re-running what is missing one at a time is how the rest get any
    # result at all -- and how the culprit gets named, which "something in this
    # group of ten hung" never does.
    _done = _completed_ids()
    for _cid, _entry, _row in _batch:
        if _cid in _done:
            continue
        if time.monotonic() > _deadline:
            _write(_res_log, dict(_row, outcome="skipped_budget"))
            continue
        _run_isolated([(_cid, _entry, _row)], PER_CALL_TIMEOUT_S)
        if _cid not in _completed_ids():
            # Isolated, given its own budget, and still did not come back.
            _write(_res_log, dict(_row, outcome="timeout", killed=True))

_cand_log.close()
_prog_log.close()
_res_log.close()
'''

# Depth 2 is OSCAR's value. The cycle guard, not the depth, is what makes the
# traversal terminate, so this is tunable without risking a hang.
_WALK_MAX_DEPTH = 2
_WALK_MAX_CANDIDATES = 1000
_MAX_GENERATOR_STEPS = 3
_SETTLE_TIMEOUT_S = 5.0
_IMPORT_PER_MODULE_TIMEOUT_S = 10.0
_IMPORT_SETTLE_TIMEOUT_S = 3.0
_FILE_PER_TARGET_TIMEOUT_S = 10.0
_FILE_SETTLE_TIMEOUT_S = 3.0
# Batching keeps the fork count proportional to candidates/10 rather than to
# candidates. The batch timeout is generous next to the per-call one because a
# merely slow batch should finish rather than be re-run one call at a time.
_BATCH_SIZE = 10
_BATCH_TIMEOUT_S = 60.0
_PER_CALL_TIMEOUT_S = 5.0


def import_sweep_source() -> str:
    return _IMPORT_SWEEP_SOURCE


def call_sweep_source() -> str:
    return _CALL_SWEEP_SOURCE % {
        "max_depth": _WALK_MAX_DEPTH,
        "max_candidates": _WALK_MAX_CANDIDATES,
        "max_generator_steps": _MAX_GENERATOR_STEPS,
        "settle_timeout_s": _SETTLE_TIMEOUT_S,
        "batch_size": _BATCH_SIZE,
        "batch_timeout_s": _BATCH_TIMEOUT_S,
        "per_call_timeout_s": _PER_CALL_TIMEOUT_S,
    }


def file_sweep_source() -> str:
    return _FILE_SWEEP_SOURCE


def write_import_sweep(workspace: Path) -> None:
    (workspace / IMPORT_SWEEP_SCRIPT_NAME).write_text(import_sweep_source(), encoding="utf-8")


def write_file_sweep(workspace: Path) -> None:
    (workspace / FILE_SWEEP_SCRIPT_NAME).write_text(file_sweep_source(), encoding="utf-8")


def write_call_sweep(workspace: Path) -> None:
    (workspace / CALL_SWEEP_SCRIPT_NAME).write_text(call_sweep_source(), encoding="utf-8")
