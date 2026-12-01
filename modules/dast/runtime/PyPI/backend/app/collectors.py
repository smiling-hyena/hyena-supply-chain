from pathlib import Path
from collections import Counter
from datetime import datetime, timezone
import base64
import hashlib
import ipaddress
import json
import os
import posixpath
import re
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Callable
from .instrumentation import STAGE_LAUNCHER_NAME
from . import runner_source
from .schemas import NormalizedEvent
from .signals import _AUTORUN_PATTERNS
from .config import settings
from . import runner_source


class Collector:
    name = "collector"
    def start(self) -> None: pass
    def stop(self) -> None: pass
    def collect(self) -> list[NormalizedEvent]: return []


class FilesystemCollector(Collector):
    name = "filesystem"
    def snapshot(self, roots: list[Path]) -> dict[str, dict[str, Any]]:
        result = {}
        for root in roots:
            if not root.exists():
                continue
            for path in root.rglob("*"):
                if path.is_file():
                    try:
                        result[str(path)] = {"size": path.stat().st_size, "hash": hashlib.sha256(path.read_bytes()).hexdigest(), "mode": oct(path.stat().st_mode & 0o777)}
                    except OSError:
                        pass
        return result

    def diff(self, before: dict[str, Any], after: dict[str, Any]) -> dict[str, list[Any]]:
        created = [dict(path=p, **after[p]) for p in after.keys() - before.keys()]
        deleted = [dict(path=p, **before[p]) for p in before.keys() - after.keys()]
        modified = [dict(path=p, before=before[p], after=after[p]) for p in after.keys() & before.keys() if after[p] != before[p]]
        return {"created": created, "modified": modified, "deleted": deleted}


class RuntimeCollector(Collector):
    name = "runtime"
    def event(self, stage: str, event_type: str, data: dict[str, Any], category: str = "runtime") -> NormalizedEvent:
        return NormalizedEvent(source=self.name, category=category, type=event_type, stage=stage, data=data)


def _int(value: Any, default: int = 0) -> int:
    """protojson renders int64 values as strings; accept both JSON representations."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _harness_process_index(records: list[dict] | None) -> dict[tuple[int, str], list[str]]:
    """Indexes the root command PID recorded by the stage launcher.

    The stage is part of the key so a PID reused by a later docker-exec cannot
    inherit an earlier command's harness attribution.
    """
    result: dict[tuple[int, str], list[str]] = {}
    for record in records or []:
        pid = _int(record.get("pid"))
        stage = str(record.get("stage") or "")
        command = record.get("command")
        if pid and stage and isinstance(command, list) and command:
            result[(pid, stage)] = [str(part) for part in command]
    return result


def _same_command(observed_argv: list[Any], observed_exe: str, expected: list[str]) -> bool:
    """Matches a recorded root command without depending on PATH resolution."""
    observed = [str(part) for part in observed_argv]
    if not observed:
        return os.path.basename(observed_exe) == os.path.basename(expected[0])
    return (
        len(observed) == len(expected)
        and os.path.basename(observed[0]) == os.path.basename(expected[0])
        and observed[1:] == expected[1:]
    )


def _is_harness_exec(
    pid: int | None,
    stage: str,
    exe: str,
    argv: list[Any],
    harness_processes: dict[tuple[int, str], list[str]],
) -> bool:
    expected = harness_processes.get((pid or 0, stage))
    if expected is None:
        return False
    # The launcher and the target command share one PID because the launcher
    # uses execvpe.  A later package os.exec* in that PID has different argv and
    # remains package behavior.
    if any(os.path.basename(str(part)) == STAGE_LAUNCHER_NAME for part in argv):
        return True
    return _same_command(argv, exe, expected)


def _decode_sockaddr(value: Any) -> tuple[str | None, int | None]:
    """Decodes the Linux sockaddr bytes carried by gVisor's remote Connect point."""
    if not value:
        return None, None
    try:
        raw = base64.b64decode(value, validate=True) if isinstance(value, str) else bytes(value)
    except (ValueError, TypeError):
        return None, None
    if len(raw) < 4:
        return None, None
    family = int.from_bytes(raw[:2], "little")
    port = int.from_bytes(raw[2:4], "big")
    try:
        if family == socket.AF_INET and len(raw) >= 8:
            return str(ipaddress.ip_address(raw[4:8])), port
        if family == socket.AF_INET6 and len(raw) >= 24:
            return str(ipaddress.ip_address(raw[8:24])), port
    except ValueError:
        pass
    return None, port


def _remote_path(data: dict[str, Any], context: dict[str, Any]) -> str:
    pathname = str(data.get("pathname") or "")
    if pathname.startswith("/"):
        return posixpath.normpath(pathname)
    base = str(data.get("fdPath") or context.get("cwd") or "")
    if pathname and base.startswith("/"):
        return posixpath.normpath(posixpath.join(base, pathname))
    return pathname or base


def _parse_iso(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None


def build_stage_resolver(stages: list[Any], default_stage: str = "post_stages") -> Callable[[str], str | None]:
    """Builds f(timestamp) -> stage name from the stages' own recorded start/finish times.

    The remote transport writes events continuously, but labels are assigned during the bounded
    post-run normalization pass. This keeps labels tied to the syscall occurrence clock instead of
    socket delivery time or whichever stage was current when the collector read a message.

    Two boundary choices worth stating, because both are load-bearing:

      - A stage owns the window from its own start until the *next* stage's start, not until its own
        recorded finish. run_stage's timeout stops waiting without stopping the process it started,
        so work genuinely belonging to a stage keeps running past that stage's recorded end; and our
        own harness activity between stages must not fall into an unnamed bucket, since process signal
        normalization exempts harness stages from runtime-package-install detection and would otherwise
        report our own pip invocation as the package installing something at runtime.
      - Anything before the first stage started resolves to None, meaning "drop this event". This
        alone does not cover the container's own startup: host-side stages (resolve/download/inspect)
        start before the container exists, so that window would be labelled with the last of them.
        GvisorRemoteCollector.collect_all's `not_before` (the moment the container became
        exec-ready) is what drops its keep-alive main process and exec-readiness probes.
    """
    marks: list[tuple[datetime, str]] = []
    last_finish: datetime | None = None
    for stage in stages:
        name = getattr(stage, "name", None) if not isinstance(stage, dict) else stage.get("name")
        raw_start = getattr(stage, "started_at", None) if not isinstance(stage, dict) else stage.get("started_at")
        raw_finish = getattr(stage, "finished_at", None) if not isinstance(stage, dict) else stage.get("finished_at")
        started = _parse_iso(raw_start)
        if not name or started is None:
            continue
        marks.append((started, str(name)))
        finished = _parse_iso(raw_finish)
        if finished is not None and (last_finish is None or finished > last_finish):
            last_finish = finished
    marks.sort(key=lambda m: m[0])

    def resolve(timestamp: str) -> str | None:
        if not marks:
            return default_stage
        ts = _parse_iso(timestamp)
        if ts is None:
            return default_stage
        if ts < marks[0][0]:
            return None
        if last_finish is not None and ts > last_finish:
            # Preserve activity after the final tracked command but before container teardown.
            return default_stage
        name = marks[0][1]
        for started, stage_name in marks:
            if started > ts:
                break
            name = stage_name
        return name

    return resolve


_SENSITIVE = (".aws", ".ssh", ".netrc", "/etc/passwd", "/etc/shadow")
_EVASION_PATHS = ("/proc/cpuinfo", "/sys/class/dmi/id/product_name", "/proc/scsi/scsi", "/sys/hypervisor", "/proc/xen")
# Real-time counterpart to the before/after fs-diff snapshot: a dropper that writes, chmod+x's, execs,
# and deletes itself within one analysis never shows up in a before/after diff (absent from both sides of
# it), so "outside package dir" / "autorun location write" need this syscall-level view too.
#
# Scope matches npm's buildFilesystemSignals (analysis/extractor/signals_filesystem.go): everything
# that is not the package directory itself, minus the ecosystem's own install housekeeping. This rule
# used to additionally require "/workspace" in the path, which silently excluded the entire writable
# tmpfs -- /tmp is where a dropper lands by default, and /etc + $HOME autorun targets were outside the
# rule as well. The container rootfs is read-only with only /workspace and /tmp writable (sandbox.py),
# and a write that the read-only rootfs refuses is still observed here because seccheck reports the
# open at entry; "tried to install an autorun hook" remains a signal even when the write failed.
_PACKAGE_DIR = "/workspace/site"  # pip install --target, i.e. npm's /app
# "/workspace/__pycache__" is CPython caching *our own* instrumentation bootstrap:
# instrumentation.write_bootstrap drops sitecustomize.py at the workspace root, and importing it
# writes sitecustomize.cpython-3xx.pyc next to it. Every analysis reported that one write as the
# package writing outside its own directory. The package's own bytecode lands under
# _PACKAGE_DIR and stays reportable.
_OWN_WRITE_PREFIXES = (
    "/workspace/built",          # pip wheel -w output
    "/workspace/__pycache__",    # bytecode for our own sitecustomize bootstrap
    "/tmp/pip-",                 # pip's build-env / req-build / unpacked-wheel / ephemeral-cache dirs
    # The call sweep hands path-shaped parameters this marked prefix (PROBE_PATH_PREFIX in the sweep
    # source runner_source generates); a package writing where the probe told it to is the probe's
    # doing, not a drop. test_smoke pins the two spellings together.
    "/tmp/.dast-probe",
    # Pseudo-filesystems are not filesystem activity: every subprocess opens /dev/null for write, and
    # reads of /proc + /sys that matter are already typed as evasion.probe above.
    "/dev/", "/proc/", "/sys/",
)
# The import and call sweeps log to the workspace root. They were never added here, so every
# swept analysis reported its own progress log as the package writing outside its directory.
_OWN_WRITE_FILES = (
    "/workspace/_env-access.log",
    "/workspace/_code-exec.log",
    f"/workspace/{STAGE_LAUNCHER_NAME}",
    *(
        f"/workspace/{name}"
        for name in (
            runner_source.IMPORT_SWEEP_LOG_NAME,
            runner_source.CALL_SWEEP_CANDIDATES_NAME,
            runner_source.CALL_SWEEP_PROGRESS_NAME,
            runner_source.CALL_SWEEP_RESULTS_NAME,
            runner_source.FILE_SWEEP_SCRIPT_NAME,
            runner_source.FILE_SWEEP_TARGETS_NAME,
            runner_source.FILE_SWEEP_LOG_NAME,
        )
    ),
)
# pip talks to the build backend through a fresh TemporaryDirectory holding exactly these two
# files (pyproject_hooks). Matched whole: the tempfile name shape and the two names only. Other
# /tmp temp files stay reportable, since nobody knows who wrote them and they can hide a dropper.
_BUILD_HOOK_EXCHANGE = re.compile(r"/tmp/tmp[a-z0-9_]{8}/(?:input|output)\.json")


TraceSlot = tuple[str, Path, Path]


def read_trace_slots(table: Path) -> list[TraceSlot]:
    """The traced runtimes this machine registered, as (runtime, socket, lock).

    Empty when the table is missing or unreadable: the caller then uses the one fixed
    socket, which is the serial layout every machine had before slots existed.
    """

    try:
        lines = table.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    slots: list[TraceSlot] = []
    for line in lines:
        parts = line.split()
        if len(parts) < 3 or not parts[0].startswith("runsc-trace"):
            continue
        slots.append((parts[0], Path(parts[1]), Path(parts[2])))
    return slots
def _outside_package_dir(path: str) -> bool:
    """npm's test, for PyPI's package directory: not the package dir and not anything under it."""
    if path == _PACKAGE_DIR or path.startswith(_PACKAGE_DIR + "/"):
        return False
    return (
        not path.startswith(_OWN_WRITE_PREFIXES)
        and path not in _OWN_WRITE_FILES
        and not _BUILD_HOOK_EXCHANGE.fullmatch(path)
    )


class GvisorRemoteCollector(Collector):
    """Receives gVisor seccheck events through the shared Go decoder on PyPI's own socket.

    The Go collector writes the wire stream to ``raw_path`` as JSONL while the sandbox is
    running.  Parsing deliberately remains a final, post-container step: stage labels are derived
    from each event's own timestamp and the completed stage timeline, rather than from whichever
    stage happened to be current when a queued socket message arrived.

    PyPI's pod-init configuration uses one fixed Unix socket. A PyPI-specific filesystem lock
    serializes concurrent PyPI analyses; npm uses a different socket and lock.
    Collector failure is recorded but never raises into package execution; resource-limit
    verification remains the separate hard safety gate in sandbox.check_runtime().
    """

    name = "gvisor"

    def __init__(
        self,
        raw_path: Path,
        binary: Path,
        endpoint: Path,
        lock_path: Path,
        slots: list[TraceSlot] | None = None,
    ):
        self.raw_path = raw_path
        # With more than one slot the collector takes the first free one and records the
        # runtime whose socket it owns; the sandbox container must start on that runtime.
        self.slots = slots if slots and len(slots) > 1 else None
        self.runtime: str | None = None
        self.stderr_path = raw_path.with_suffix(".stderr.log")
        self.binary = binary
        self.endpoint = endpoint
        self.lock_path = lock_path
        self.process: subprocess.Popen | None = None
        self._stdout = None
        self._stderr = None
        self._lock_file = None
        self.started = False
        self.start_error = ""
        self.stop_error = ""
        self.parse_failures = 0
        self.transport_dropped = 0
        self.raw_event_count = 0
        self.truncated = False
        self.syscall_counts: Counter = Counter()

    def available(self) -> bool:
        return self.binary.is_file() and os.access(self.binary, os.X_OK)

    def totals(self) -> dict[str, int]:
        return dict(self.syscall_counts)

    def _release_lock(self) -> None:
        if self._lock_file is None:
            return
        try:
            try:
                import fcntl
                fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
            except (ImportError, OSError):
                pass
            self._lock_file.close()
        finally:
            self._lock_file = None

    def _acquire_lock(self, timeout: float) -> bool:
        try:
            import fcntl
        except ImportError:
            # The analyzer itself runs on Linux. Keeping parsing testable on other platforms is
            # useful, and there is no Unix socket there to contend over in the first place.
            return True
        if self.slots is not None:
            return self._acquire_slot(fcntl, timeout)
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        # Read-only when it already exists (flock works on any fd): under fs.protected_regular an
        # O_CREAT open of another user's file in sticky /tmp is refused, and npm may own this one.
        try:
            self._lock_file = self.lock_path.open("rb")
        except FileNotFoundError:
            self._lock_file = self.lock_path.open("a+b")
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            try:
                fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return True
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    self.start_error = f"timed out waiting for remote trace socket lock {self.lock_path}"
                    self._release_lock()
                    return False
                time.sleep(0.1)

    def _acquire_slot(self, fcntl, timeout: float) -> bool:
        """First free slot; poll all of them until the deadline when every one is busy."""

        assert self.slots is not None
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            for runtime, endpoint, lock_path in self.slots:
                try:
                    handle = lock_path.open("rb")
                except FileNotFoundError:
                    try:
                        lock_path.parent.mkdir(parents=True, exist_ok=True)
                        handle = lock_path.open("a+b")
                    except OSError:
                        continue
                except OSError:
                    continue
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    handle.close()
                    continue
                self._lock_file = handle
                self.runtime, self.endpoint, self.lock_path = runtime, endpoint, lock_path
                return True
            if time.monotonic() >= deadline:
                self.start_error = f"timed out waiting for a free remote trace slot ({len(self.slots)} slots)"
                return False
            time.sleep(0.1)

    def start(self, lock_timeout: float = 300.0) -> bool:
        if not self.available():
            self.start_error = f"remote trace collector binary missing or not executable: {self.binary}"
            return False
        try:
            if not self._acquire_lock(lock_timeout):
                return False
            self.endpoint.parent.mkdir(parents=True, exist_ok=True)
            try:
                self.endpoint.unlink(missing_ok=True)
            except OSError as exc:
                self.start_error = f"could not remove stale remote trace socket {self.endpoint}: {exc}"
                self._release_lock()
                return False
            self.raw_path.parent.mkdir(parents=True, exist_ok=True)
            self._stdout = self.raw_path.open("wb")
            self._stderr = self.stderr_path.open("wb")
            self.process = subprocess.Popen(
                [str(self.binary), "--endpoint", str(self.endpoint)],
                stdout=self._stdout,
                stderr=self._stderr,
            )
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if self.process.poll() is not None:
                    self.start_error = f"remote trace collector exited during startup with code {self.process.returncode}"
                    self.stop()
                    return False
                try:
                    if stat.S_ISSOCK(self.endpoint.stat().st_mode):
                        self.started = True
                        return True
                except OSError:
                    pass
                time.sleep(0.05)
            self.start_error = f"remote trace collector did not bind {self.endpoint}"
            self.stop()
            return False
        except OSError as exc:
            self.start_error = f"could not start remote trace collector: {exc}"
            self.stop()
            return False

    def stop(self, flush_delay: float = 0.2) -> None:
        process = self.process
        try:
            if process is not None and process.poll() is None:
                # docker rm has already stopped the sentry. Give its final socket packets a brief chance
                # to reach the collector before asking the collector to flush and exit.
                if flush_delay > 0:
                    time.sleep(flush_delay)
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        self.stop_error = "remote trace collector did not exit after SIGKILL"
            elif process is not None and self.started:
                self.stop_error = f"remote trace collector exited before shutdown with code {process.returncode}"
        except OSError as exc:
            self.stop_error = f"could not stop remote trace collector cleanly: {exc}"
        finally:
            for stream in (self._stdout, self._stderr):
                if stream is None:
                    continue
                try:
                    stream.close()
                except OSError:
                    pass
            self._stdout = self._stderr = None
            self.process = None
            self._release_lock()

    def status(self) -> str:
        if not self.started:
            return self.start_error or "remote trace collector was not started"
        if not self.raw_event_count:
            return "remote collector unavailable: socket bound but no gVisor events were received (check pod-init-config)"
        notes = ["remote collector active"]
        if self.stop_error:
            notes.append(self.stop_error)
        if self.parse_failures:
            notes.append(f"{self.parse_failures} malformed remote events ignored")
        if self.transport_dropped:
            notes.append(f"gVisor reported {self.transport_dropped} dropped remote events")
        if self.truncated:
            notes.append("event cap reached -- some typed events were dropped (subscribed syscall totals remain complete)")
        return "; ".join(notes)

    def collect_all(
        self,
        stages: list[Any],
        limit: int,
        default_stage: str = "post_stages",
        container_id: str | list[str] | None = None,
        not_before: str | None = None,
        harness_processes: list[dict] | None = None,
    ) -> list[NormalizedEvent]:
        resolver = build_stage_resolver(stages, default_stage)
        floor = _parse_iso(not_before) if not_before else None
        harness_index = _harness_process_index(harness_processes)
        events: list[NormalizedEvent] = []
        try:
            source = self.raw_path.open(encoding="utf-8", errors="replace")
        except OSError:
            return events
        with source:
            for line in source:
                try:
                    raw = json.loads(line)
                except (TypeError, json.JSONDecodeError):
                    self.parse_failures += 1
                    continue
                if not isinstance(raw, dict):
                    self.parse_failures += 1
                    continue
                self.transport_dropped += max(0, _int(raw.get("dropped")))
                if raw.get("error"):
                    self.raw_event_count += 1
                    self.parse_failures += 1
                    continue
                data = raw.get("data") or {}
                if not isinstance(data, dict):
                    self.parse_failures += 1
                    continue
                context = data.get("contextData") or {}
                if not isinstance(context, dict):
                    context = {}
                event_container = str(context.get("containerId") or "")
                if container_id and event_container:
                    allowed_ids = [container_id] if isinstance(container_id, str) else container_id
                    if not any(
                        event_container == allowed
                        or event_container.startswith(allowed)
                        or allowed.startswith(event_container)
                        for allowed in allowed_ids
                    ):
                        continue
                self.raw_event_count += 1
                timestamp = str(raw.get("time") or "")
                occurred = _parse_iso(timestamp) if floor is not None else None
                if occurred is not None and occurred < floor:
                    # The container coming up (keep-alive main process, exec-readiness probes) --
                    # harness activity, so neither a package event nor part of its syscall totals.
                    continue
                raw_type = str(raw.get("type") or "")
                if raw_type.startswith("syscall/"):
                    # npm/sandbox/session.json subscribes execve at both enter and exit and every other syscall
                    # at enter only. Count the same half that _map_event keeps, so one syscall is
                    # one count either way instead of execve counting double.
                    paired_at_exit = raw_type == "syscall/execve"
                    if ("exit" in data) == paired_at_exit:
                        self.syscall_counts[raw_type.removeprefix("syscall/")] += 1
                stage = resolver(timestamp) if timestamp else None
                if not stage:
                    continue
                mapped = self._map_event(
                    raw_type, timestamp, stage, data, context, harness_index
                )
                for event in mapped:
                    if len(events) >= limit:
                        self.truncated = True
                        continue
                    events.append(event)
        return _collapse_path_search(events)

    def _map_event(
        self,
        raw_type: str,
        timestamp: str,
        stage: str,
        data: dict[str, Any],
        context: dict[str, Any],
        harness_processes: dict[tuple[int, str], list[str]] | None = None,
    ) -> list[NormalizedEvent]:
        pid = _int(context.get("threadGroupId")) or None
        ppid = _int(context.get("parentThreadGroupId")) or None
        comm = str(context.get("processName") or "")

        def event(category: str, event_type: str, detail: dict[str, Any]) -> NormalizedEvent:
            return NormalizedEvent(
                timestamp=timestamp, source=self.name, category=category, type=event_type,
                stage=stage, pid=pid, ppid=ppid, data=detail,
            )

        if raw_type == "syscall/execve":
            # npm/sandbox/session.json subscribes to both enter and exit, and one execve is one *exit* event --
            # the rule npm's extractor already follows (signals_process.go execveCommands).
            # Counting enters recorded every failed attempt as an execution: pip probing PATH for
            # lsb_release produced five process.exec events for one command, four of them ENOENT.
            # The errno is kept when the exit record carries one, but gVisor leaves
            # every execve exit empty, misses included; _collapse_path_search folds
            # the misses of one PATH search into the execution they end in.
            exit_info = data.get("exit")
            if exit_info is None:
                return []
            errno = _int(exit_info.get("errorno")) if isinstance(exit_info, dict) else 0
            exe = _remote_path(data, context) or comm
            argv = data.get("argv") if isinstance(data.get("argv"), list) else []
            detail = {
                "comm": comm, "exe": exe, "argv": argv, "cwd": context.get("cwd"),
                "args": argv, "errno": errno, "failed": bool(errno),
            }
            if _is_harness_exec(pid, stage, exe, argv, harness_processes or {}):
                detail.update(harness=True, origin="dast_harness")
            return [event("process", "process.exec", detail)]

        if raw_type == "syscall/connect":
            dst_ip, dst_port = _decode_sockaddr(data.get("address"))
            detail = {"comm": comm, "dst_ip": dst_ip, "dst_port": dst_port, "fd_path": data.get("fdPath")}
            result = [event("network", "network.connect", detail)]
            if dst_port == 53:
                result.append(event("dns", "dns.query", detail))
            return result

        if raw_type == "syscall/open":
            path = _remote_path(data, context)
            flags = _int(data.get("flags"))
            is_write = (flags & 0b11) in (1, 2) or bool(flags & 0o100)
            detail = {"comm": comm, "path": path, "flags": flags, "mode": oct(_int(data.get("mode"))),
                      "cwd": context.get("cwd")}
            if any(part in path for part in _SENSITIVE):
                return [event("file", "file.write" if is_write else "file.read", detail)]
            if any(part in path for part in _EVASION_PATHS):
                return [event("evasion", "evasion.probe", detail)]
            if is_write and path.startswith("/") and _outside_package_dir(path):
                detail["kind"] = "autorun" if any(p in path for p in _AUTORUN_PATTERNS) else "outside_site"
                return [event("file", "file.write_outside_site", detail)]
            return []

        if raw_type in ("syscall/setid", "syscall/setresid"):
            return [event("privilege", "privilege.change", {"comm": comm, "syscall": raw_type.removeprefix("syscall/"), **{k: v for k, v in data.items() if k not in ("contextData", "exit")}})]

        if raw_type in ("syscall/ptrace", "syscall/chroot"):
            return [event("privilege", "sandbox.escape_syscall", {"comm": comm, "syscall": raw_type.removeprefix("syscall/"), **{k: v for k, v in data.items() if k not in ("contextData", "exit")}})]

        if raw_type == "sentry/clone":
            child_pid = _int(data.get("createdThreadGroupId")) or _int(data.get("createdThreadId"))
            detail = {"comm": comm, "child_pid": child_pid or None}
            if (pid or 0, stage) in (harness_processes or {}):
                detail.update(harness=True, origin="dast_harness")
            return [event("process", "process.fork", detail)]

        return []


# runsc --strace chmod records, which the remote seccheck stream cannot carry (see
# GvisorStraceCollector). The same three formats npm parses in analysis/extractor/strace.go, whose
# tests carry them as fixtures:
#     chmod(0x123 /tmp/payload with space, 0o755)
#     fchmod(0x3 /tmp/payload, 0x1ed)
#     fchmodat(AT_FDCWD /app, 0x123 relative path, 0x1ed)
#     chmod(0x1 /tmp/payload, 0o755) = -1 errno=1 (operation not permitted) (3.4µs)
_STRACE_CHMOD = re.compile(r"strace\.go:\d+\]\s+\[\s*(\d+):\s*(\d+)\]\s+(.+?)\s+([EX])\s+(chmod|fchmod|fchmodat)\((.*)")
_STRACE_MODE = re.compile(r",\s*((?:(?:S_ISUID|S_ISGID|S_ISVTX)\|)*(?:0x[0-9a-fA-F]+|0o[0-7]+))\)\s*$")
_STRACE_EXIT = re.compile(r"^\s*=\s*(-?\d+)")
_STRACE_ERRNO = re.compile(r"\berrno=(\d+)")
_SETID_BITS = {"S_ISUID": 0o4000, "S_ISGID": 0o2000, "S_ISVTX": 0o1000}


def _collapse_path_search(events: list[NormalizedEvent]) -> list[NormalizedEvent]:
    """Fold a PATH search into the one execution it is.

    execvp tries each PATH directory in turn and every miss is an execve of the same argv
    from the same pid; only the last one runs. gVisor's execve exit record carries no errno
    here, so the misses cannot be told apart by result: one
    `sh -c "uname -a"` from setup.py can be recorded as seven executions (pip's build-env overlay and
    normal bin, then /usr/local/bin, /usr/local/sbin, /usr/local/bin, /usr/sbin, /usr/bin),
    all errno 0, inflating the shell spawn count. Once an execve succeeds the
    process is another program, so the same pid execing the same argv again is the search
    continuing. The earlier paths stay in ``tried_paths``.
    """
    out: list[NormalizedEvent] = []
    last: dict[int, int] = {}  # pid -> index in out of its latest process.exec
    for event in events:
        if event.type != "process.exec" or event.pid is None:
            out.append(event)
            continue
        index = last.get(event.pid)
        argv = event.data.get("argv")
        if index is not None and argv and out[index].data.get("argv") == argv:
            previous = out[index]
            tried = [*previous.data.get("tried_paths", []), previous.data.get("exe")]
            out[index] = event.model_copy(
                update={"timestamp": previous.timestamp, "data": {**event.data, "tried_paths": tried}}
            )
            continue
        last[event.pid] = len(out)
        out.append(event)
    return out


def _parse_chmod_line(line: str) -> dict[str, Any] | None:
    """Maps one runsc --strace chmod record to its pid/tid, path, mode and (on exit records) outcome.

    A path may contain spaces, so it is read as everything after the first space of its own argument
    rather than by splitting the argument list on whitespace; and the mode is the *last* comma-separated
    field, so a path containing a comma stays intact. Returns None for anything that is not a
    recognizable chmod record -- the archive also holds the sleep records npm reads from it.
    """
    match = _STRACE_CHMOD.search(line)
    if not match:
        return None
    pid, tid, comm, phase, syscall, args = match.groups()
    record: dict[str, Any] = {
        "pid": _int(pid), "tid": _int(tid), "comm": comm, "syscall": syscall,
        "phase": "result" if phase == "X" else "attempt",
    }
    if phase == "X":
        # Split the argument list from runsc's " = 0 (0x0) (5.381µs)" result suffix so one argument
        # parser serves both record kinds. The outcome is what separates a chmod that took effect
        # from one the read-only rootfs refused.
        at = args.rfind(") = ")
        if at < 0:
            return None
        tail, args = args[at + 1:], args[:at + 1]
        result = _STRACE_EXIT.match(tail)
        if result is None:
            return None
        record["succeeded"] = not result.group(1).startswith("-")
        errno = _STRACE_ERRNO.search(tail)
        record["errno"] = _int(errno.group(1)) if errno else 0
    mode = _STRACE_MODE.search(args)
    if mode is None:
        return None
    bits = int(mode.group(1).split("|")[-1], 0)
    for flag in mode.group(1).split("|")[:-1]:
        bits |= _SETID_BITS.get(flag, 0)
    record["mode"] = oct(bits)
    fields = args.rstrip()
    fields = fields[:-1] if fields.endswith(")") else fields
    at = fields.rfind(",")
    if at < 0:
        return None
    fields = fields[:at]
    if syscall == "fchmodat":
        # The pathname is argument two; argument one is the dirfd and its own resolved path.
        dirfd = fields.find(",")
        if dirfd < 0:
            return None
        fields = fields[dirfd + 1:]
    fields = fields.strip()
    space = fields.find(" ")
    record["path"] = fields[space + 1:].strip() if space >= 0 else None
    return record


class GvisorStraceCollector(Collector):
    """file.chmod events, which gVisor's remote seccheck stream cannot produce.

    gVisor has no seccheck trace point for chmod/fchmod/fchmodat -- npm records that same gap in its
    own reports -- so "dropped a file, then made it executable" has no syscall-level channel other
    than runsc's --strace debug log. The PyPI trace runtime writes that log for every sandboxed
    stage under /var/log/runsc;
    between PyPI's move to remote streaming and this collector it was written and read by nobody,
    so the cost was paid and none of the evidence was used.

    The archiving half is npm/collectors/gvisor-strace.py, run as a subprocess rather than
    reimplemented here: rejecting stale logs from other PyPI analyses in its ecosystem directory, and
    recovering the year runsc's glog prefix omits, is exactly the logic that must not exist twice.
    This class owns only the mapping into PyPI's normalized events, the same division as
    GvisorRemoteCollector reusing npm's wire decoder.

    Unlike npm, which fails its run closed when this collection fails, a failure here is recorded
    and never raised: PyPI keeps its remaining channels and reports the degradation (status()).
    """

    name = "gvisor_strace"

    def __init__(self, log_dir: Path, script: Path, source: Path):
        self.log_dir = log_dir
        self.script = script
        self.source = source
        self.archive = log_dir / "gvisor-strace.jsonl"
        self.status_path = log_dir / "gvisor-strace-status.json"
        self.started = False
        self.start_error = ""
        self.collect_error = ""
        self.records = 0
        self.parse_failures = 0
        self.truncated = False
        self.syscall_counts: Counter = Counter()
        self._source_files: set[str] = set()

    def available(self) -> bool:
        return self.script.is_file() and self.source.is_dir()

    def totals(self) -> dict[str, int]:
        """Merged into behavior.syscall_totals next to the subscribed seccheck points. A report that
        carried file.chmod events while its syscall totals said chmod never happened would be telling
        the same lie this channel exists to remove."""
        return dict(self.syscall_counts)

    def _run(self, action: str, *extra: str) -> str:
        """Returns "" on success, else the collector's own reason for failing."""
        proc = subprocess.run(
            [sys.executable, str(self.script), action, str(self.log_dir), "--source", str(self.source), *extra],
            capture_output=True, text=True, timeout=120,
        )
        if proc.returncode == 0:
            return ""
        output = (proc.stderr or proc.stdout or "").strip().splitlines()
        return output[-1] if output else f"{self.script.name} {action} exited with code {proc.returncode}"

    def start(self) -> None:
        """Inventories PyPI's runsc log directory before the container exists, so collection afterwards can
        tell this run's logs from ones that were already there."""
        if not self.available():
            self.start_error = (
                f"npm strace collector missing: {self.script}" if not self.script.is_file()
                else f"runsc debug log directory missing: {self.source} (run scripts/setup_ubuntu.sh)"
            )
            return
        self.log_dir.mkdir(parents=True, exist_ok=True)
        try:
            self.start_error = self._run("mark")
        except (OSError, subprocess.SubprocessError) as exc:
            self.start_error = f"could not inventory {self.source}: {exc}"
        self.started = not self.start_error

    def collect_all(
        self, stages: list[Any], limit: int, container_id: str | list[str] | None = None, not_before: str | None = None,
    ) -> list[NormalizedEvent]:
        """Archives this container's strace records, then maps the chmod ones into file.chmod events.

        Stage labels and the container-ready floor follow GvisorRemoteCollector.collect_all exactly,
        so a chmod and an execve recorded microseconds apart land in the same stage.
        """
        if not self.started:
            return []
        if not container_id:
            self.collect_error = "container id unavailable: cannot tell this run's strace log from another run's"
            return []
        try:
            # npm runs a nanosleep harness and therefore treats an empty supplemental archive as a
            # broken channel. PyPI has no such synthetic syscall: zero chmod calls is a valid result
            # as long as an owned runsc log was found.
            container_ids = [container_id] if isinstance(container_id, str) else container_id
            id_args = [part for value in container_ids for part in ("--container-id", value)]
            self.collect_error = self._run("collect", *id_args, "--allow-empty")
        except (OSError, subprocess.SubprocessError) as exc:
            self.collect_error = f"could not archive strace records: {exc}"
        if self.collect_error or not self.archive.is_file():
            return []
        try:
            status = json.loads(self.status_path.read_text(encoding="utf-8"))
            if status.get("ok"):
                self._source_files.update(str(name) for name in status.get("source_files", []))
        except (OSError, json.JSONDecodeError, AttributeError):
            # The archive remains authoritative for events. Older helper versions do not publish
            # source_files, so rows below still provide the cleanup candidates when records exist.
            pass
        resolver = build_stage_resolver(stages)
        floor = _parse_iso(not_before) if not_before else None
        events: list[NormalizedEvent] = []
        pending: dict[tuple[int, int], NormalizedEvent] = {}
        with self.archive.open(encoding="utf-8", errors="replace") as stream:
            for line in stream:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    self.parse_failures += 1
                    continue
                if not isinstance(row, dict):
                    self.parse_failures += 1
                    continue
                # Every archived record names the log it came from, chmod and sleep alike, so the
                # cleanup below covers every file this run actually drew from.
                self._source_files.add(str(row.get("source_file") or ""))
                record = _parse_chmod_line(str(row.get("line") or ""))
                if record is None:
                    continue
                self.records += 1
                if record["phase"] == "attempt":
                    # Count enters only: one chmod is one call, not one enter plus one exit. Same
                    # half the events below keep, for the same reason GvisorRemoteCollector counts
                    # one half of its execve pair.
                    self.syscall_counts[record["syscall"]] += 1
                timestamp = str(row.get("time") or "")
                occurred = _parse_iso(timestamp)
                if floor is not None and occurred is not None and occurred < floor:
                    continue
                stage = resolver(timestamp) if timestamp else None
                if not stage:
                    continue
                key = (record["pid"], record["tid"])
                if record["phase"] == "result":
                    # An exit record is the same syscall as its enter record, not a second chmod.
                    # Fold the outcome into the event already emitted for it; a result whose enter
                    # record was dropped still becomes its own event below rather than being lost.
                    prior = pending.pop(key, None)
                    if prior is not None:
                        prior.data["succeeded"] = record["succeeded"]
                        prior.data["errno"] = record["errno"]
                        continue
                if len(events) >= limit:
                    self.truncated = True
                    continue
                detail = {k: v for k, v in record.items() if k not in ("pid", "tid", "phase")}
                event = NormalizedEvent(
                    timestamp=timestamp, source=self.name, category="file", type="file.chmod",
                    stage=stage, pid=record["pid"], data=detail,
                )
                events.append(event)
                pending[key] = event
        self._drop_collected_logs()
        return events

    def _drop_collected_logs(self) -> None:
        """Removes raw runsc files positively matched to this analysis after archival.

        Files belonging to other analyses in the PyPI directory are not cleanup candidates.
        """
        for name in self._source_files:
            if not name or "/" in name or "\\" in name or name in (".", ".."):
                continue
            try:
                (self.source / name).unlink(missing_ok=True)
            except OSError:
                continue

    def status(self) -> str:
        if not self.started:
            return f"chmod unobserved: {self.start_error or 'strace channel was not started'}"
        if self.collect_error:
            return f"chmod unobserved: {self.collect_error}"
        notes = [f"strace chmod channel active ({self.records} chmod records)"]
        if self.parse_failures:
            notes.append(f"{self.parse_failures} malformed archive rows ignored")
        if self.truncated:
            notes.append("event cap reached")
        return "; ".join(notes)


class HostSamplerCollector(Collector):
    """Background thread sampling /proc (runsc processes) and docker cgroups while sandboxed stages run."""
    name = "host"

    def __init__(self, interval: float = 0.5):
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.proc_samples = 0
        self.proc_max = {"processes": 0, "rss_kb": 0}
        self.proc_series: list[dict[str, Any]] = []
        self.cgroup_samples = 0
        self.cgroup_max = {"memory_bytes": 0, "pids": 0, "cpu_usec": 0}
        self.cgroup_series: list[dict[str, Any]] = []

    def proc_available(self) -> bool: return Path("/proc").is_dir()
    def cgroup_available(self) -> bool: return Path("/sys/fs/cgroup").is_dir()

    def start(self) -> None:
        if not (self.proc_available() or self.cgroup_available()):
            return
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            if self.proc_available():
                self._sample_proc()
            if self.cgroup_available():
                self._sample_cgroup()

    def _sample_proc(self) -> None:
        count = rss = 0
        for p in Path("/proc").iterdir():
            if not p.name.isdigit():
                continue
            try:
                if b"runsc" not in (p / "cmdline").read_bytes():
                    continue
                count += 1
                for line in (p / "status").read_text().splitlines():
                    if line.startswith("VmRSS:"):
                        rss += int(line.split()[1]); break
            except OSError:
                continue
        if count:
            self.proc_samples += 1
            self.proc_max = {"processes": max(self.proc_max["processes"], count), "rss_kb": max(self.proc_max["rss_kb"], rss)}
            self.proc_series.append({"t": datetime.now(timezone.utc).isoformat(), "processes": count, "rss_kb": rss})

    def _sample_cgroup(self) -> None:
        # ponytail: reads every docker container cgroup — assumes the analysis VM only runs our sandbox; use --cidfile for exact matching
        scopes = list(Path("/sys/fs/cgroup/system.slice").glob("docker-*.scope")) + list(Path("/sys/fs/cgroup/docker").glob("*/"))
        mem = pids = cpu = 0
        for scope in scopes:
            try:
                mem += int((scope / "memory.current").read_text())
                pids += int((scope / "pids.current").read_text())
                for line in (scope / "cpu.stat").read_text().splitlines():
                    if line.startswith("usage_usec"):
                        cpu += int(line.split()[1]); break
            except (OSError, ValueError):
                continue
        if scopes:
            self.cgroup_samples += 1
            self.cgroup_max = {"memory_bytes": max(self.cgroup_max["memory_bytes"], mem), "pids": max(self.cgroup_max["pids"], pids), "cpu_usec": max(self.cgroup_max["cpu_usec"], cpu)}
            self.cgroup_series.append({"t": datetime.now(timezone.utc).isoformat(), "memory_bytes": mem, "pids": pids, "cpu_usec": cpu})

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)

    def usage(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        if self.proc_samples:
            result["proc"] = {"samples": self.proc_samples, **self.proc_max, "series": self.proc_series}
        if self.cgroup_samples:
            result["cgroup"] = {"samples": self.cgroup_samples, **self.cgroup_max, "series": self.cgroup_series}
        return result


class PcapCollector(Collector):
    """Captures bridge traffic with tcpdump during networked sandbox stages.

    Deliver packets immediately so a short final probe cannot end while IP
    traffic is still buffered. Keep ARP, parsed flows, unknown frames, and
    kernel drops distinct; a successful parse is not proof of no packet loss.
    """
    name = "pcap"
    # tcpdump prints "IP <src>.<port> > <dst>.<port>:" only for protocols that carry ports;
    # IGMP/ICMP print "IP <src> > <dst>: ...". The old non-greedy (\S+?)\.(\d+) ate an IPv4
    # address's own last octet as the port, turning "IP 10.87.0.1 > 224.0.0.22: igmp v3 report"
    # into 10.87.0 -> 224.0.0 port 22 -- a destination and a port that never existed (observed
    # live). Require a full dotted quad (or an IPv6 literal, which tcpdump only suffixes with a
    # port when there is one) so portless lines fall through to unparsed_frames instead.
    _ADDR = r"(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{2,}"
    _LINE = re.compile(r"\bIP6?\s+(" + _ADDR + r")\.(\d+)\s+>\s+(" + _ADDR + r")\.(\d+):")
    # tcpdump's default (non -q) decoder prints DNS queries like "... : 1234+ A? example.com. (33)".
    # ponytail: best-effort text-format parsing against tcpdump's default decoder; may need adjustment across tcpdump versions.
    _DNS_QUERY = re.compile(r"\s\d+\+?\s+\w+\?\s+(\S+?)\.\s")

    def __init__(self, network: str, pcap_path: Path, interface: str = "docker0", capture_filter: str | None = None, infra_ips: set[str] | None = None):
        self.network = network
        self.interface = interface
        self.capture_filter = capture_filter
        # Addresses belonging to this analysis's own plumbing (the sinkhole/gateway IP). The capture
        # filter is the whole per-analysis subnet, so the host's own traffic on that bridge -- avahi
        # mDNS, IGMP membership -- lands in the same pcap and was reported as destinations the
        # package contacted. Counted separately rather than silently dropped.
        self.infra_ips = infra_ips or set()
        self.infra_frames = 0
        self.pcap_path = pcap_path
        self.proc: subprocess.Popen | None = None
        self.flows: dict[tuple[str, str, int], int] = {}
        self.dns_names: set[str] = set()
        self.captured_frames = 0
        self.parsed_packets = 0
        self.arp_frames = 0
        self.unparsed_frames = 0
        self.kernel_dropped: int | None = None
        self.observation_status = "unavailable"
        self.status = "disabled (network none)" if network in ("disabled", "restricted") else "not started"

    @classmethod
    def parse_line(cls, line: str) -> tuple[str, str, int] | None:
        match = cls._LINE.search(line)
        return (match.group(1), match.group(3), int(match.group(4))) if match else None

    @classmethod
    def parse_dns_name(cls, line: str) -> str | None:
        match = cls._DNS_QUERY.search(line)
        return match.group(1) if match else None

    def start(self) -> None:
        if self.network in ("disabled", "restricted"):
            return
        if shutil.which("tcpdump") is None:
            self.status = "tcpdump not installed"
            return
        try:
            # Written to a file (not piped live) so the raw capture survives as an artifact; decoded for
            # flow/DNS parsing afterward via a second "tcpdump -r" read pass in stop().
            # Short probes may end before libpcap's buffered delivery timeout.
            # Immediate capture plus packet-buffered file writes preserve those
            # final packets without granting any extra sandbox privileges.
            # -s caps bytes kept per packet, -c stops the capture after that many
            # packets. Both bound a flooding package: without them a run could write
            # a huge pcap, which pcap_tls would then read into memory whole.
            # The first packets of a flow carry the handshake, the SNI and the
            # DNS -- everything the signals actually read -- so the cap costs
            # payload bulk rather than evidence.
            command = ["tcpdump", "--immediate-mode", "-U", "-i", self.interface, "-nn",
                       "-s", str(settings.pcap_snaplen), "-c", str(settings.pcap_max_packets),
                       "-w", str(self.pcap_path)]
            if self.capture_filter:
                command.extend(self.capture_filter.split())
            self.proc = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            self.status = "capturing"
        except OSError as exc:
            self.status = f"failed to start: {exc}"

    def stop(self) -> None:
        if not self.proc:
            return
        process = self.proc
        self.proc = None
        process.terminate()
        try:
            _, err = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            self.status = "failed (capture did not stop cleanly)"
            return
        dropped = re.search(r"(\d+) packets dropped by kernel", err)
        self.kernel_dropped = int(dropped.group(1)) if dropped else None
        if "not permitted" in err.lower() or "permission" in err.lower():
            self.status = "permission denied: setcap cap_net_raw,cap_net_admin+ep $(which tcpdump)"
            return
        if not self.pcap_path.exists() or self.pcap_path.stat().st_size == 0:
            self.status = "failed (pcap file is missing or empty)"
            return
        # -nn also keeps service ports numeric; parsing must not depend on
        # /etc/services names, and decoding must never perform DNS lookups.
        try:
            decode = subprocess.run(["tcpdump", "-r", str(self.pcap_path), "-nn"], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            self.status = "failed (pcap decoder unavailable or timed out)"
            return
        if decode.returncode != 0:
            self.status = f"failed to decode pcap: {decode.stderr.strip() or 'tcpdump returned an error'}"
            return
        lines = [line for line in decode.stdout.splitlines() if line.strip()]
        self.captured_frames = len(lines)
        self.observation_status = "partial"
        if not self.captured_frames:
            self.status = "partial (pcap header only; 0 captured frames)"
            return
        for line in lines:
            parsed = self.parse_line(line)
            if parsed and parsed[0] in self.infra_ips:
                # Host-originated traffic on our own bridge: not the package's, and its mDNS query
                # names would otherwise be recorded as domains the package looked up.
                self.infra_frames += 1
                continue
            if parsed:
                self.flows[parsed] = self.flows.get(parsed, 0) + 1
            elif re.search(r"\bARP, (?:Request|Reply)\b", line):
                self.arp_frames += 1
            else:
                self.unparsed_frames += 1
            name = self.parse_dns_name(line)
            if name:
                self.dns_names.add(name.rstrip("."))
        parsed_packets = sum(self.flows.values())
        self.parsed_packets = parsed_packets
        # Every frame accounted for and nothing dropped means the capture is complete,
        # even at zero IP packets: a package that only ever ARPed for a gateway that
        # egress blocking never answers made no IP traffic, and "it made none" is an
        # observation, not a gap. Calling that partial added a failure to a run that
        # had missed nothing, which is how such packages were wrongly
        # downgraded.
        if not parsed_packets and not self.unparsed_frames and self.kernel_dropped == 0:
            self.observation_status = "complete"
            self.status = (
                f"success ({self.captured_frames} frames, 0 parsed IP packets, "
                f"{self.arp_frames} ARP frames, no IP traffic, kernel drops=0)"
            )
        elif self.unparsed_frames or self.kernel_dropped != 0:
            self.status = (
                f"partial ({self.captured_frames} frames, {parsed_packets} parsed IP packets, "
                f"{self.arp_frames} ARP frames, {self.unparsed_frames} unparsed frames, "
                f"kernel drops={self.kernel_dropped})"
            )
        else:
            self.observation_status = "complete"
            self.status = (
                f"success ({self.captured_frames} frames, {parsed_packets} parsed IP packets, "
                f"{self.arp_frames} ARP frames, {len(self.flows)} flows, kernel drops=0)"
            )

    def observation(self) -> dict[str, Any]:
        """Coverage of this interface/filter, not unique packets or all traffic."""
        return {
            "status": self.observation_status,
            "capture_mode": "immediate-packet-buffered",
            "interface": self.interface,
            "captured_frames": self.captured_frames,
            "parsed_ip_packets": self.parsed_packets,
            "arp_frames": self.arp_frames,
            "infra_frames": self.infra_frames,
            "unparsed_frames": self.unparsed_frames,
            "kernel_dropped": self.kernel_dropped,
            "flow_count": len(self.flows),
            "counts_may_include_interface_duplicates": self.interface == "any",
        }

    def summary(self, limit: int = 100) -> list[dict[str, Any]]:
        ranked = sorted(self.flows.items(), key=lambda kv: -kv[1])[:limit]
        return [{"src": src, "dst": dst, "dst_port": port, "packets": count} for (src, dst, port), count in ranked]

    def domains(self) -> list[str]:
        return sorted(self.dns_names)


class EbpfCollector(Collector):
    """Host-boundary observer via bpftrace (needs sudo NOPASSWD). Cross-checks gVisor telemetry; never feeds the analyzer."""
    name = "ebpf"
    _SCRIPT = 'tracepoint:sched:sched_process_exec { printf("EXEC pid=%d comm=%s file=%s\\n", pid, comm, str(args->filename)); } kprobe:tcp_connect { printf("CONN pid=%d comm=%s\\n", pid, comm); }'
    _PARSE = re.compile(r"^(EXEC|CONN) pid=(\d+) comm=(\S+)(?: file=(.*))?$")
    _IGNORE = ("docker", "dockerd", "containerd", "runsc", "systemd", "sudo", "bpftrace", "tcpdump", "pkill", "sh")

    def __init__(self):
        self.proc: subprocess.Popen | None = None
        self.observations: list[dict[str, Any]] = []
        self.status = "not started"

    @classmethod
    def parse_line(cls, line: str) -> dict[str, Any] | None:
        match = cls._PARSE.match(line.strip())
        if not match or match.group(3) in cls._IGNORE:
            return None
        kind, pid, comm, file = match.groups()
        event = {"type": "process.exec" if kind == "EXEC" else "network.connect", "pid": int(pid), "comm": comm}
        if file:
            event["file"] = file
        return event

    def start(self) -> None:
        if shutil.which("bpftrace") is None:
            self.status = "bpftrace not installed"
            return
        try:
            self.proc = subprocess.Popen(["sudo", "-n", "bpftrace", "-e", self._SCRIPT], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.status = "tracing"
        except OSError as exc:
            self.status = f"failed to start: {exc}"

    def stop(self, limit: int = 200) -> None:
        if not self.proc:
            return
        subprocess.run(["sudo", "-n", "pkill", "-x", "bpftrace"], capture_output=True)
        try:
            out, err = self.proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            out, err = self.proc.communicate()
        for line in out.splitlines():
            parsed = self.parse_line(line)
            if parsed:
                self.observations.append(parsed)
            if len(self.observations) >= limit:
                break
        if "password is required" in err:
            self.status = "sudo NOPASSWD for bpftrace not configured (see scripts/setup_ubuntu.sh)"
        elif self.proc.returncode not in (0, None) and not self.observations:
            self.status = f"failed: {err.strip().splitlines()[0] if err.strip() else 'unknown'}"
        else:
            self.status = f"success ({len(self.observations)} host-boundary observations)"
