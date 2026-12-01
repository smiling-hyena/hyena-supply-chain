r"""Sysmon records in, the Linux DAST's own event vocabulary out.

This is the Windows counterpart of `_map_event()` in Dast/PyPI/backend/app/collectors.py
and it is the only genuinely new analysis logic in Dast-win. Everything above it -- the
signal rules, the grading policy, the report -- consumes the vocabulary this produces
(`process.exec`, `file.write`, `network.connect`, ...) and knows nothing about where the
events came from. gVisor was already behind a translator; Windows supplies a second one.

Input is Sysmon EventData as a flat dict, the shape `Get-WinEvent | ConvertTo-Json`
yields once the EventData array is folded into keys. Taking dicts rather than EVTX keeps
this testable off-Windows and keeps the transport out of the translation.
"""

from __future__ import annotations

import shlex
from collections.abc import Callable
from datetime import datetime, timezone

# Sysmon event IDs this understands. Anything else is dropped: emitting events no rule
# consumes would inflate the timeline without changing a verdict.
EID_PROCESS_CREATE = 1
EID_NETWORK_CONNECT = 3
EID_FILE_CREATE = 11
EID_REGISTRY_ADD_DELETE = 12
EID_REGISTRY_VALUE_SET = 13
EID_DNS_QUERY = 22
# Not a Sysmon ID. Stock Sysmon has no file-read event, and reading a browser credential
# store is the single most important thing a Windows infostealer does. The guest agent's
# Python `open` audit hook synthesises records under this number so they ride the same
# pipeline. Chosen above Sysmon's allocated range so it can never collide.
EID_FILE_READ_AUDIT = 9011

SOURCE = "sysmon"

# `registry.write` has no Linux counterpart, and that is the point: Run keys are how
# persistence is installed on Windows and they are not file writes, so `autostart_writes`
# could never see them through the `file.*` vocabulary.
TYPE_REGISTRY_WRITE = "registry.write"


def _basename(image: str) -> str:
    r"""Executable name only, lowercased.

    The shared `_exec_exe` splits on "/" alone, so a raw `C:\Windows\System32\cmd.exe`
    would reach the shell-spawn rule intact and match nothing. Producing the vocabulary
    in the form the consumer already expects is the translator's job.
    """
    return str(image or "").replace("\\", "/").rsplit("/", 1)[-1].lower()


def _norm_path(path: str) -> str:
    r"""Windows path with forward slashes.

    The shared rules split paths on "/" everywhere (site-prefix test, basename, bytecode
    cache check), so `C:\Users\x` would never be cut correctly. Case is left alone --
    only the comparisons lowercase, so the report still shows the path as Windows spelled
    it.
    """
    return str(path or "").replace("\\", "/")


def _argv(command_line: str) -> list[str]:
    """Sysmon's single command-line string split into argv.

    `posix=False` keeps Windows quoting rules: a backslash is a path separator here, not
    an escape, and POSIX splitting silently eats them.
    """
    text = str(command_line or "")
    if not text:
        return []
    try:
        return shlex.split(text, posix=False)
    except ValueError:
        return text.split()


def _timestamp(raw: str) -> str:
    """Sysmon's `UtcTime` as ISO-8601 UTC.

    Every time-adjacency rule (read->network, write->exec) parses these, so the format
    has to match what the Linux collectors emit.
    """
    text = str(raw or "").strip()
    if not text:
        return ""
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            continue
    return text  # already ISO, or something we should not silently reshape


def _int(value: object) -> int | None:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def _hit(haystack: str, needles: tuple[str, ...]) -> bool:
    lowered = str(haystack or "").lower()
    return any(needle in lowered for needle in needles)


def _event(category, type_, *, timestamp, stage, pid, ppid=None, data) -> dict:
    return {"timestamp": timestamp, "source": SOURCE, "category": category, "type": type_,
            "stage": stage, "pid": pid, "ppid": ppid, "data": data}


def _on_process_create(rec, *, timestamp, stage, pid, harness, **_):
    """EID 1 -> process.exec, plus process.fork so the tree keeps its parent links.

    The Linux side gets the parent edge from a separate fork event; Sysmon carries both
    ends on one record. Without synthesising the fork, every process computes at depth 0
    and the tree is flat.
    """
    ppid = _int(rec.get("ParentProcessId"))
    data = {"exe": _basename(rec.get("Image")), "image": rec.get("Image"),
            "argv": _argv(rec.get("CommandLine")), "cwd": rec.get("CurrentDirectory"),
            "user": rec.get("User")}
    if harness:
        data["harness"] = True
    out = [_event("process", "process.exec", timestamp=timestamp, stage=stage, pid=pid,
                  ppid=ppid, data=data)]
    if ppid is not None and pid is not None:
        fork = {"child_pid": pid, "child_exe": data["exe"]}
        if harness:
            fork["harness"] = True
        out.append(_event("process", "process.fork", timestamp=timestamp, stage=stage,
                          pid=ppid, data=fork))
    return out


def _on_network_connect(rec, *, timestamp, stage, pid, harness, **_):
    """EID 3 -> network.connect.

    `dst_ip`/`dst_port` are not free-choice names: the shared network rules read exactly
    those keys to build `connect_targets`, which is what feeds `network_iocs` and
    `ip_hardcode_bypass_attempts`. Emitting `address`/`port` instead parses cleanly,
    produces a plausible event, and silently drops every C2 address from the report.
    """
    data = {"comm": _basename(rec.get("Image")), "dst_ip": rec.get("DestinationIp"),
            "dst_port": _int(rec.get("DestinationPort")),
            "hostname": rec.get("DestinationHostname"),
            "protocol": (rec.get("Protocol") or "").lower() or None,
            "exe": _basename(rec.get("Image"))}
    if harness:
        data["harness"] = True
    return [_event("network", "network.connect", timestamp=timestamp, stage=stage,
                   pid=pid, data=data)]


def _on_dns_query(rec, *, timestamp, stage, pid, harness, **_):
    data = {"query": rec.get("QueryName"), "result": rec.get("QueryResults"),
            "exe": _basename(rec.get("Image"))}
    if harness:
        data["harness"] = True
    return [_event("dns", "dns.query", timestamp=timestamp, stage=stage, pid=pid, data=data)]


def _on_file_create(rec, *, timestamp, stage, pid, harness, site, autorun, sensitive,
                    vm_markers, **_):
    """EID 11, routed exactly the way the Linux collector routes `syscall/open`.

    The order is copied deliberately:

        sensitive path  -> file.write              HIGH  sensitive_path_hits
        VM fingerprint  -> evasion.probe           LOW   vm_fingerprint_file_access
        outside site    -> file.write_outside_site MED   outside_package_dir / autorun
        inside site     -> nothing at all

    The last line matters most. An ordinary write into the package's own install
    directory produces no event on Linux and must produce none here: emitting
    `file.write` for every create would put every routine install write into
    `sensitive_path_access`, and a package would grade HIGH for unpacking itself.
    """
    path = _norm_path(rec.get("TargetFilename"))
    lowered = path.lower()
    data = {"path": path, "exe": _basename(rec.get("Image"))}
    if harness:
        data["harness"] = True
    if _hit(lowered, sensitive):
        return [_event("file", "file.write", timestamp=timestamp, stage=stage, pid=pid, data=data)]
    if _hit(lowered, vm_markers):
        return [_event("evasion", "evasion.probe", timestamp=timestamp, stage=stage, pid=pid, data=data)]
    if lowered and not lowered.startswith(site):
        data["kind"] = "autorun" if _hit(lowered, autorun) else "outside_site"
        return [_event("file", "file.write_outside_site", timestamp=timestamp, stage=stage,
                       pid=pid, data=data)]
    return []


def _on_file_read(rec, *, timestamp, stage, pid, harness, sensitive, **_):
    """A sensitive-path read, which Sysmon cannot see at all.

    Supplied by the guest agent's `open` audit hook, already filtered. Scope honesty:
    this sees what the package's *Python* code opens. A child process reading the same
    file is invisible, and `observed_channels` reports that as a gap.
    """
    path = _norm_path(rec.get("TargetFilename"))
    if not _hit(path, sensitive):
        return []
    data = {"path": path, "exe": _basename(rec.get("Image")), "source": "audit-hook"}
    if harness:
        data["harness"] = True
    return [_event("file", "file.read", timestamp=timestamp, stage=stage, pid=pid, data=data)]


def _on_registry(rec, *, timestamp, stage, pid, harness, autorun_keys, vm_markers, **_):
    """EID 12/13 -> registry.write, tagged `kind: autorun` on the persistence keys.

    The tag is what lets the existing HIGH `autostart_writes` behaviour fire on registry
    evidence, so the grade does not depend on which persistence mechanism was chosen.
    """
    key = str(rec.get("TargetObject") or "")
    data = {"key": key, "value": rec.get("Details"), "operation": rec.get("EventType"),
            "exe": _basename(rec.get("Image"))}
    if harness:
        data["harness"] = True
    # VM detection on Windows is a registry read where on Linux it is a file read under
    # /sys. Same behaviour, different mechanism, so it is typed as the probe.
    if _hit(key, vm_markers):
        return [_event("evasion", "evasion.probe", timestamp=timestamp, stage=stage,
                       pid=pid, data={**data, "path": key})]
    if _hit(key, autorun_keys):
        data["kind"] = "autorun"
    return [_event("registry", TYPE_REGISTRY_WRITE, timestamp=timestamp, stage=stage,
                   pid=pid, data=data)]


_HANDLERS = {
    EID_PROCESS_CREATE: _on_process_create,
    EID_NETWORK_CONNECT: _on_network_connect,
    EID_FILE_CREATE: _on_file_create,
    EID_FILE_READ_AUDIT: _on_file_read,
    EID_REGISTRY_ADD_DELETE: _on_registry,
    EID_REGISTRY_VALUE_SET: _on_registry,
    EID_DNS_QUERY: _on_dns_query,
}


def translate(
    records: list[dict],
    *,
    site_prefix: str,
    autorun_paths: tuple[str, ...],
    autorun_registry_keys: tuple[str, ...],
    sensitive_paths: tuple[str, ...] = (),
    vm_markers: tuple[str, ...] = (),
    stage_resolver: Callable[[str], str | None] | None = None,
    harness_pids: frozenset[int] = frozenset(),
    default_stage: str = "post_stages",
) -> list[dict]:
    """Sysmon records -> normalized events, in the order Sysmon reported them.

    `harness_pids` marks the analyzer's own processes with `data.harness`, the same flag
    the Linux side sets. Without it the agent's own `pip install` reads as the package
    spawning a downloader on every single run.
    """
    site = site_prefix.lower().rstrip("\\/")
    lower = lambda seq: tuple(s.lower() for s in seq)  # noqa: E731
    kw = {"site": site, "autorun": lower(autorun_paths),
          "autorun_keys": lower(autorun_registry_keys),
          "sensitive": lower(sensitive_paths), "vm_markers": lower(vm_markers)}

    events: list[dict] = []
    for rec in records:
        eid = _int(rec.get("EventID") or rec.get("EventId"))
        handler = _HANDLERS.get(eid)
        if handler is None:
            continue
        timestamp = _timestamp(rec.get("UtcTime") or rec.get("TimeCreated") or "")
        pid = _int(rec.get("ProcessId"))
        events += handler(
            rec,
            timestamp=timestamp,
            stage=(stage_resolver(timestamp) if stage_resolver else None) or default_stage,
            pid=pid,
            harness=pid is not None and pid in harness_pids,
            **kw,
        )
    return events


def observed_channels(records: list[dict]) -> dict:
    """What this run could actually see, per channel.

    On Linux a successful `runsc` start implies the whole syscall stream. On Windows
    isolation and observation are separate mechanisms, so "no registry events" has two
    very different causes -- the package touched no keys, or Sysmon was not watching
    keys. An empty channel here is a gap, not a clean bill.
    """
    seen = {_int(r.get("EventID") or r.get("EventId")) for r in records}
    return {
        "process": EID_PROCESS_CREATE in seen,
        "network": EID_NETWORK_CONNECT in seen,
        "dns": EID_DNS_QUERY in seen,
        "filesystem": EID_FILE_CREATE in seen,
        "registry": bool(seen & {EID_REGISTRY_ADD_DELETE, EID_REGISTRY_VALUE_SET}),
    }
