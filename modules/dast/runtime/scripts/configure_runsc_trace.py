"""Merge the shared runtime configuration without replacing other Docker settings.

**Trace slots.** A traced runtime streams every container's events to the one socket its
pod-init session names, so two analyses on one runtime would share a collector. That is
why DAST ran one package at a time. ``--slots N`` registers N traced runtimes, each with
its own session file, socket and lock:

    slot 0   runsc-trace         /tmp/gvisor_events.sock        /tmp/dast-gvisor-events.lock
    slot k   runsc-trace-slot<k> /tmp/gvisor_events-slot<k>.sock /tmp/dast-gvisor-events-slot<k>.lock

Slot 0 keeps the names every existing run uses, so one slot is exactly the configuration
this script wrote before. The slot table is written to ``--slot-table`` for the npm and
PyPI runtimes to read: the machine says how many slots it has, rather than the analysis
plane asserting a number the machine may not match.
"""

import argparse
import copy
import json
from pathlib import Path

SUPPLEMENTAL_SYSCALLS = "nanosleep,clock_nanosleep,chmod,fchmod,fchmodat"
BASE_RUNTIME = "runsc-trace"
BASE_SOCKET = "/tmp/gvisor_events.sock"
BASE_LOCK = "/tmp/dast-gvisor-events.lock"
SLOT_RUNTIME_PREFIX = "runsc-trace-slot"
MAX_SLOTS = 8
DEFAULT_SLOT_DIR = "/etc/hyena-dast"
DEFAULT_SLOT_TABLE = "/etc/hyena-dast/trace-slots"


def slot_names(index):
    """(runtime, socket, lock) for one slot."""

    if index == 0:
        return BASE_RUNTIME, BASE_SOCKET, BASE_LOCK
    return (
        f"{SLOT_RUNTIME_PREFIX}{index}",
        f"/tmp/gvisor_events-slot{index}.sock",
        f"/tmp/dast-gvisor-events-slot{index}.lock",
    )


def slot_session(session_config, socket):
    """The session with every remote sink pointed at this slot's socket."""

    derived = copy.deepcopy(session_config)
    sinks = derived.get("trace_session", {}).get("sinks", [])
    remote = [sink for sink in sinks if sink.get("name") == "remote"]
    if not remote:
        raise ValueError("session has no remote sink to point at a slot socket")
    for sink in remote:
        sink.setdefault("config", {})["endpoint"] = socket
    return derived


def _remove_ignore_cgroups(args):
    """Remove the unsafe nested-container compatibility flag in all accepted forms.

    gVisor's --ignore-cgroups silently drops Docker's --memory/--cpus/--pids-limit
    enforcement. It belongs to a Docker-in-Docker development layout, never to a machine
    that runs untrusted packages, so a daemon.json carrying it is cleaned on every run.
    """

    cleaned = []
    index = 0
    while index < len(args):
        arg = args[index]
        key = arg.lstrip("-").split("=", 1)[0]
        if key == "ignore-cgroups":
            if "=" not in arg and index + 1 < len(args) and args[index + 1] in {"true", "false"}:
                index += 1
        else:
            cleaned.append(arg)
        index += 1
    return cleaned


def _runtime_args(runtime, session, mode):
    keys = {"debug", "strace", "strace-syscalls", "debug-log", "debug-log-format", "pod-init-config"}
    args = []
    original = iter(_remove_ignore_cgroups(runtime.get("runtimeArgs", [])))
    value_keys = keys - {"debug", "strace"}
    for arg in original:
        key = arg.lstrip("-").split("=", 1)[0]
        if key not in keys:
            args.append(arg)
        elif key in value_keys and "=" not in arg:
            next(original, None)
    args += ["--debug", "--strace", "--debug-log=/var/log/runsc/", "--debug-log-format=text", f"--pod-init-config={session}"]
    # Supplemental keeps only what the collectors read from the strace log (npm's
    # extractor and PyPI's chmod record); the rest arrives over the session stream. It is
    # the default because a call without --mode ran full: dependency installs then wrote
    # hundreds of MB of strace per run and could fill the sandbox VM's disk. The Pod
    # refreshes the slot sessions with this script at every start, without --mode, so a
    # full default undid whatever setup had chosen. Full stays available, explicitly,
    # for debugging one run.
    if mode == "supplemental":
        args.append(f"--strace-syscalls={SUPPLEMENTAL_SYSCALLS}")
    return args


def configure(config, session, mode="supplemental", slot_sessions=()):
    """Register the base traced runtime and one runtime per extra slot session.

    ``slot_sessions`` are the session file paths for slots 1..N-1, in order. Slot
    runtimes beyond them are removed, so lowering the slot count takes effect.
    """

    runtimes = config.setdefault("runtimes", {})
    runsc = runtimes.setdefault("runsc", {"path": "/usr/bin/runsc"})
    if "runtimeArgs" in runsc:
        runsc["runtimeArgs"] = _remove_ignore_cgroups(runsc["runtimeArgs"])
    base = runtimes.setdefault(BASE_RUNTIME, {"path": "/usr/bin/runsc"})
    base["runtimeArgs"] = _runtime_args(base, session, mode)
    wanted = set()
    for index, slot_session_path in enumerate(slot_sessions, start=1):
        name = slot_names(index)[0]
        wanted.add(name)
        # Same flags as the base runtime -- the resource limits and the isolation are
        # what the attestation describes, and a slot must not differ in either.
        runtime = runtimes.setdefault(name, {"path": base.get("path", "/usr/bin/runsc")})
        runtime["path"] = base.get("path", "/usr/bin/runsc")
        runtime["runtimeArgs"] = _runtime_args(
            {"runtimeArgs": [a for a in base["runtimeArgs"]]}, slot_session_path, mode
        )
    for name in [name for name in runtimes if name.startswith(SLOT_RUNTIME_PREFIX)]:
        if name not in wanted:
            del runtimes[name]
    return config


def slot_table(slots):
    """One line per slot: runtime, socket, lock."""

    return "".join(" ".join(slot_names(index)) + "\n" for index in range(slots))


def _write_if_changed(path, text):
    if path.exists() and path.read_text() == text:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text)
    temporary.replace(path)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="/etc/docker/daemon.json")
    parser.add_argument("--session", required=True)
    parser.add_argument("--mode", choices=("full", "supplemental"), default="supplemental")
    parser.add_argument("--slots", type=int, default=1, help="traced runtimes to register (1-8)")
    parser.add_argument("--slot-dir", default=DEFAULT_SLOT_DIR)
    parser.add_argument("--slot-table", default=DEFAULT_SLOT_TABLE)
    args = parser.parse_args()
    if not 1 <= args.slots <= MAX_SLOTS:
        parser.error(f"--slots must be between 1 and {MAX_SLOTS}")
    path = Path(args.config)
    session = Path(args.session).resolve(strict=True)
    session_config = json.loads(session.read_text())

    slot_dir = Path(args.slot_dir)
    slot_sessions = []
    for index in range(1, args.slots):
        derived = slot_dir / f"session-slot{index}.json"
        text = json.dumps(slot_session(session_config, slot_names(index)[1]), indent=2) + "\n"
        _write_if_changed(derived, text)
        slot_sessions.append(str(derived))
    _write_if_changed(Path(args.slot_table), slot_table(args.slots))

    old = path.read_text() if path.exists() else "{}"
    config = configure(json.loads(old), str(session), args.mode, slot_sessions)
    if json.loads(old) == config:
        # A slot session's content can change without daemon.json changing; runsc reads
        # the session when a container starts, so no restart is needed for that.
        print("unchanged")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.with_suffix(".json.b-001.bak").write_text(old)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(config, indent=2) + "\n")
    temporary.replace(path)
    print("changed")


if __name__ == "__main__":
    main()
