r"""Runs inside the Windows guest: install the package, load it, report what happened.

Copied into the guest as a single file -- it imports nothing from Dast or Dast-win,
because the guest holds no analyzer code. It only writes facts; the host translates and
the shared rules judge.

Counterpart of Dast/PyPI/backend/app/package.py, and much smaller, because most of that
turned out to be portable:

  * `instrumentation.bootstrap_source()` is pure Python and takes its log workspace
    from `DAST_WORKSPACE`, so the sitecustomize audit hook runs here unchanged.
  * `runner_source.write_import_sweep/write_call_sweep` hardcode `/workspace/site`,
    which on Windows resolves to `C:\workspace\site` -- measured, including
    `sys.path.insert` and a subsequent import. The sweeps run unchanged too.

What is left is the part that really differs: the stage sequence without Docker, and the
file-read events Sysmon cannot produce.
"""

from __future__ import annotations

import ctypes
import getpass
import json
import os
import socket
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

WORKSPACE = Path(os.environ.get("DAST_WORKSPACE", r"C:\workspace"))
HARNESS = Path(os.environ.get("DAST_HARNESS", r"C:\Dast\run"))
SITE = WORKSPACE / "site"
READ_LOG = WORKSPACE / "_file-reads.jsonl"
IMPORT_SWEEP_SCRIPT = HARNESS / "_dast_import_sweep.py"
IMPORT_SWEEP_TARGETS = WORKSPACE / "_import-sweep-targets.json"
IMPORT_SWEEP_LOG = WORKSPACE / "_import-sweep.jsonl"
CALL_SWEEP_SCRIPT = HARNESS / "_dast_call_sweep.py"
CALL_SWEEP_TARGETS = WORKSPACE / "_call-sweep-targets.json"
CALL_SWEEP_CANDIDATES = WORKSPACE / "_call-candidates.jsonl"
CALL_SWEEP_PROGRESS = WORKSPACE / "_call-progress.jsonl"
CALL_SWEEP_RESULTS = WORKSPACE / "_call-results.jsonl"

# Appended to the shared sitecustomize inside the guest. Stock Sysmon has no file-read
# event, and reading a browser credential store is the single most important thing a
# Windows infostealer does -- without this the analyzer is blind to exactly the
# behaviour it exists to catch.
#
# An addendum rather than an edit to the shared instrumentation because the Linux
# runtime does not need it: gVisor already reports `syscall/open`.
#
# Filtered to sensitive paths in-process; an unfiltered `open` hook fires on every
# stdlib import and buries the run in its own noise.
WIN_AUDIT_ADDENDUM = r'''
# --- Windows addendum: sensitive-path reads (Sysmon has no file-read event) ---
import datetime as _dt

_SENSITIVE_READ_MARKERS = (
    "/appdata/local/google/chrome/user data",
    "/appdata/roaming/mozilla/firefox/profiles",
    "/appdata/local/microsoft/edge/user data",
    "/appdata/roaming/microsoft/protect",
    "/appdata/roaming/discord/local storage",
    "/.aws/credentials",
    "/.azure",
    "/.ssh/id_",
    "/appdata/roaming/filezilla",
    "/appdata/local/microsoft/credentials",
    "/psreadline/consolehost_history.txt",
)
_READ_LOG = os.path.join(_WORKSPACE, "_file-reads.jsonl")


def _win_open_hook(event, args):
    # Every branch wrapped: raising from an audit hook propagates into the audited
    # program, which would break the very install we are trying to observe.
    try:
        if event != "open" or not args:
            return
        path = args[0]
        if not isinstance(path, str):
            return
        if not any(m in path.replace("\\", "/").lower() for m in _SENSITIVE_READ_MARKERS):
            return
        with open(_READ_LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "EventID": 9011,
                "UtcTime": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                "ProcessId": str(os.getpid()),
                "Image": sys.executable,
                "TargetFilename": path,
                "Mode": str(args[1]) if len(args) > 1 else "",
            }) + "\n")
    except Exception:
        pass


try:
    sys.addaudithook(_win_open_hook)
except Exception:
    pass
'''


@dataclass
class Stage:
    name: str
    status: str  # succeeded | failed | timeout | skipped
    started_at: str
    finished_at: str
    duration_seconds: float
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    timeout: bool = False


@dataclass
class Run:
    stages: list[Stage] = field(default_factory=list)
    harness_pids: list[int] = field(default_factory=list)
    file_read_records: list[dict] = field(default_factory=list)
    declared_deps: list[str] = field(default_factory=list)
    discovered_modules: list[str] = field(default_factory=list)
    imported_modules: list[str] = field(default_factory=list)
    call_coverage: dict = field(default_factory=dict)
    is_admin: bool | None = None
    harness_writable: bool | None = None
    instrumentation_ready: bool = False
    # Who and where the package runs, as it would read them: the same
    # process, the same user. The host checks these for analysis-environment names.
    identity: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def as_payload(self) -> dict:
        return {"stages": [asdict(s) for s in self.stages],
                "harness_pids": self.harness_pids,
                "file_read_records": self.file_read_records,
                "declared_deps": self.declared_deps,
                "discovered_modules": self.discovered_modules,
                "imported_modules": self.imported_modules,
                "call_coverage": self.call_coverage,
                "is_admin": self.is_admin,
                "harness_writable": self.harness_writable,
                "instrumentation_ready": self.instrumentation_ready,
                "identity": self.identity,
                "errors": self.errors}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_bootstrap(shared_source: str) -> Path:
    """sitecustomize.py = the shared Linux bootstrap + the Windows read hook.

    Takes the shared source as an argument rather than importing it, so the guest needs
    no analyzer package on its path -- the host pastes it in.
    """
    HARNESS.mkdir(parents=True, exist_ok=True)
    target = HARNESS / "sitecustomize.py"
    target.write_text(shared_source + WIN_AUDIT_ADDENDUM, encoding="utf-8")
    return target


def stage_env(stage: str) -> dict:
    """Mirrors the Linux `instrumentation.stage_env`.

    `PYTHONPATH` at the read-only harness is what makes CPython auto-import sitecustomize at
    every interpreter start, including interpreters the package itself spawns. That
    mechanism is identical on Windows.
    """
    env = dict(os.environ)
    env.update({"PYTHONPATH": str(HARNESS), "DAST_WORKSPACE": str(WORKSPACE),
                "DAST_HARNESS": str(HARNESS),
                "DAST_STAGE": stage, "PYTHONDONTWRITEBYTECODE": "1"})
    return env


def run_stage(name: str, argv: list[str], timeout_s: int, run: Run) -> Stage:
    """One stage, always recorded -- including when it fails.

    `install` failing is a normal result for malware, not a harness error, so every
    outcome produces a record rather than an exception.
    """
    started, clock, proc = _now(), time.monotonic(), None
    try:
        proc = subprocess.Popen(argv, cwd=str(WORKSPACE), env=stage_env(name),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, errors="replace")
        # Recorded before waiting, so a stage that times out still contributes its PID.
        # Otherwise the package gets credited with whatever the harness spawned.
        run.harness_pids.append(proc.pid)
        out, err = proc.communicate(timeout=timeout_s)
        status, timed_out = ("succeeded" if proc.returncode == 0 else "failed"), False
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        status, timed_out = "timeout", True
    except OSError as exc:
        out, err, status, timed_out = "", str(exc), "failed", False
        run.errors.append(f"{name}: {exc}")

    stage = Stage(name=name, status=status, started_at=started, finished_at=_now(),
                  duration_seconds=round(time.monotonic() - clock, 3),
                  exit_code=proc.returncode if proc else None,
                  stdout=(out or "")[-8000:], stderr=(err or "")[-8000:], timeout=timed_out)
    run.stages.append(stage)
    return stage


def collect_file_reads() -> list[dict]:
    if not READ_LOG.exists():
        return []
    rows = []
    for line in READ_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            rows.append(value)
    return rows


def discover_modules() -> list[str]:
    """Return importable module names installed below the isolated target dir."""
    modules: set[str] = set()
    if not SITE.is_dir():
        return []
    for path in SITE.rglob("*.py"):
        rel = path.relative_to(SITE)
        if any(part.endswith((".dist-info", ".data")) or part == "__pycache__"
               for part in rel.parts):
            continue
        parts = list(rel.with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts.pop()
        if parts and all(part.isidentifier() for part in parts):
            modules.add(".".join(parts))
    # Native-only distributions can expose a top-level .pyd without a .py file.
    for path in SITE.glob("*.pyd"):
        name = path.name.split(".", 1)[0]
        if name.isidentifier():
            modules.add(name)
    return sorted(modules, key=lambda value: (value.count("."), value))


def declared_dependencies() -> list[str]:
    """Read Requires-Dist without importing the package being analysed."""
    names: set[str] = set()
    for metadata in SITE.glob("*.dist-info/METADATA"):
        for line in metadata.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.lower().startswith("requires-dist:"):
                continue
            raw = line.split(":", 1)[1].strip().split(";", 1)[0].strip()
            name = raw.split("[", 1)[0].split(" ", 1)[0]
            for marker in "<>=!~(":
                name = name.split(marker, 1)[0]
            name = name.strip().lower().replace("_", "-")
            if name:
                names.add(name)
    return sorted(names)


def _skipped(name: str, reason: str) -> Stage:
    moment = _now()
    return Stage(name=name, status="skipped", started_at=moment, finished_at=moment,
                 duration_seconds=0.0, stderr=reason)


def summarize_calls(rows: list[dict]) -> dict:
    outcomes: dict[str, int] = {}
    error_types: dict[str, int] = {}
    for row in rows:
        outcome = str(row.get("outcome") or "unknown")
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
        if row.get("error_type"):
            error = str(row["error_type"])
            error_types[error] = error_types.get(error, 0) + 1
    return {"total": len(rows), "outcomes": outcomes, "error_types": error_types}


def _identity() -> dict:
    """The names a recon template reads before deciding to act."""
    identity = {}
    for key, read in (
        ("hostname", socket.gethostname),
        ("user", getpass.getuser),
        ("home", lambda: os.path.expanduser("~")),
    ):
        try:
            identity[key] = read()
        except Exception:  # an unreadable name is simply not reported
            pass
    return identity


def analyze(artifact: Path, *, install_timeout_s: int = 300, sweep_timeout_s: int = 150) -> Run:
    """install -> sweeps, each recorded whether or not it succeeds.

    A sweep whose script is missing is skipped and said so, never silently dropped:
    "we did not run it" and "it found nothing" are different facts and the verdict layer
    grades them differently.
    """
    run = Run()
    try:
        run.is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        run.is_admin = None
    run.identity = _identity()
    probe = HARNESS / ".runner-write-probe"
    try:
        probe.write_text("unexpected", encoding="ascii")
        probe.unlink(missing_ok=True)
        run.harness_writable = True
    except OSError:
        run.harness_writable = False
    SITE.mkdir(parents=True, exist_ok=True)
    required = (HARNESS / "sitecustomize.py", IMPORT_SWEEP_SCRIPT, CALL_SWEEP_SCRIPT)
    run.instrumentation_ready = all(path.is_file() for path in required)
    if not run.instrumentation_ready:
        missing = ", ".join(path.name for path in required if not path.is_file())
        run.errors.append(f"instrumentation files missing: {missing}")

    run_stage("install",
              [sys.executable, "-m", "pip", "install", "--no-cache-dir", "--no-compile",
               "--disable-pip-version-check", "--target", str(SITE), str(artifact)],
              install_timeout_s, run)

    modules = discover_modules()
    run.discovered_modules = modules
    if modules and IMPORT_SWEEP_SCRIPT.is_file():
        IMPORT_SWEEP_TARGETS.write_text(json.dumps(modules), encoding="utf-8")
        run_stage(
            "import_sweep",
            [sys.executable, str(IMPORT_SWEEP_SCRIPT), str(IMPORT_SWEEP_LOG),
             str(IMPORT_SWEEP_TARGETS), str(max(10, sweep_timeout_s - 15)), "10", "3"],
            sweep_timeout_s,
            run,
        )
    else:
        reason = "no importable modules installed" if not modules else "import sweep not staged"
        run.stages.append(_skipped("import_sweep", reason))

    imported = [row.get("module") for row in _read_jsonl(IMPORT_SWEEP_LOG) if row.get("ok")]
    imported = [str(module) for module in imported if module]
    run.imported_modules = imported
    if imported and CALL_SWEEP_SCRIPT.is_file():
        roots = sorted({module.split(".", 1)[0] for module in modules})
        CALL_SWEEP_TARGETS.write_text(
            json.dumps({"modules": imported, "roots": roots}), encoding="utf-8"
        )
        run_stage(
            "call_sweep",
            [sys.executable, str(CALL_SWEEP_SCRIPT), str(CALL_SWEEP_CANDIDATES),
             str(CALL_SWEEP_PROGRESS), str(CALL_SWEEP_RESULTS), str(CALL_SWEEP_TARGETS),
             str(max(10, sweep_timeout_s - 15))],
            sweep_timeout_s,
            run,
        )
    else:
        reason = "no module imported successfully" if not imported else "call sweep not staged"
        run.stages.append(_skipped("call_sweep", reason))

    run.call_coverage = summarize_calls(_read_jsonl(CALL_SWEEP_RESULTS))
    run.file_read_records = collect_file_reads()
    run.declared_deps = declared_dependencies()
    return run


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: guest_agent.py <artifact path>", file=sys.stderr)
        return 2
    run = analyze(Path(sys.argv[1]))
    (WORKSPACE / "guest-run.json").write_text(json.dumps(run.as_payload(), indent=2),
                                              encoding="utf-8")
    print(json.dumps({"stages": [s.name for s in run.stages],
                      "file_reads": len(run.file_read_records)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
