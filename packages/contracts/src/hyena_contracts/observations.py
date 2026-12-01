"""What an analysis actually observed about the package, apart from the analyzers' own noise.

Two readers need the same answer and must not drift apart: the verdict policy, which may
only confirm a package benign when nothing was observed, and the dashboard, which shows
an `insufficient_evidence` verdict as either "nothing observed" or "weak signals, held".

The npm sandbox records its own harness on every run (entrypoint.sh preparing the
package, the require probe, the keepalive sleep). Counted as the package's behaviour,
every npm package that ran in the sandbox looked like it did something (every run carried
the same harness signal kinds).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import PurePosixPath
from typing import Any, Literal

from hyena_contracts.models import (
    AnalysisReport,
    SignalBundle,
    SignalEnvelope,
    StageOutcome,
    VerdictLabel,
)

# SAST records that describe the scan or the registry, not the package's code.
SAST_BOOKKEEPING_SIGNAL_TYPES = frozenset({"sast-summary", "registry-history"})
DAST_SUMMARY_SIGNAL_TYPE = "dast-summary"

# Mirrors the npm extractor's sensitiveRequireTargets (analysis/extractor/signals_code.go).
SENSITIVE_NODE_MODULES = frozenset(
    {
        "child_process",
        "vm",
        "http",
        "https",
        "net",
        "dgram",
        "tls",
        "dns",
        "cluster",
        "worker_threads",
    }
)

# Commands sandbox/entrypoint.sh runs itself, as direct children of the container's
# init (pid 1). `env` and `sh` are left out on purpose: the harness uses them to run
# the package's lifecycle scripts, and what those do is the package's behaviour.
# `tee` copies the registry install's output to /tmp/.dast-npm-install.log.
_HARNESS_COMMANDS = frozenset({"touch", "mkdir", "chmod", "tar", "cp", "dirname", "tee"})
_HARNESS_MARKERS = frozenset({"/tmp/.dast-start", "/tmp/.dast-done"})
# entrypoint.sh also runs these three first of all, to learn the sandbox's own values (what
# a request carries is matched against them). They are `id`, `uname`, `cat` -- what a recon
# payload runs too -- so the command line is not enough: the extractor files them under the
# harness only for the entrypoint's leading execs (analysis/extractor/attribution.go,
# entrypointReconPids), and this reads that verdict. The same `id` run by the package carries
# another owner and stays its behaviour.
_ENTRYPOINT_RECON = frozenset({("id",), ("uname", "-a"), ("cat", "/etc/hosts")})
_PROBE_FILE_PREFIX = "/instrument/"
# The harness's own `node -e` one-liners appear as this parent module.
_HARNESS_EVAL_MODULE = "/app/[eval]"
# With a registry front, entrypoint.sh installs the sample with `npm install ... <archive>`
# from a pipeline subshell, so that npm is not a child of pid 1. The archive it installs
# is the sample the run mounted at /samples/.
_HARNESS_SAMPLE_ARCHIVE = re.compile(r"^/samples/[^/]+\.tgz$")
# The function-call probe's worker, as require-probe.js forks it. The launch is the
# harness; what the package's functions do inside that process is still the package's.
_CALL_WORKER_SCRIPT = "/instrument/call-worker.cjs"
# batch-runner.cjs names a batch by its index, or `solo-<candidate id>` for a retried call.
_CALL_WORKER_BATCH = re.compile(r"^/tmp/dast-batch-(?:solo-)?\d+\.json$")

# The PyPI sandbox has a harness of its own: pip's install, the import and call sweep
# runners, the CLI probe and the container keepalive are in every PyPI run. Counted as
# the package's behaviour, that noise ("build temporaries, writes outside the package")
# would produce false positives.
#
# The commands are fixed: they come from the runtime's own stage table
# (modules/dast/runtime/PyPI/backend/app/package.py).
#
#     python -m pip wheel|install ...               build, build_retry, install
#     python /workspace/_dast_import_sweep.py ...    import_sweep
#     python /workspace/_dast_call_sweep.py ...      call_sweep
#     python -c "import sys; sys.path.insert(0, '/workspace/site'); import <module>"
#     python -c "<probe runner>" /workspace/site/bin/<script>
#     python -c "<fallback runner>" <setup.py>       install_fallback
#     python3 -c "import time; time.sleep(2**31)"    the container keepalive
#
# pip re-executes itself, so `python -m pip` is what the runtime asks for and
# `python .../pip/__pip-runner__.py install ...` is what the trace records. Both spellings
# are pip. `pyproject_hooks/.../_in_process.py` is pip's build-hook wrapper: pip starts it,
# and it runs the package's own setup.py, so it belongs with the runners below.
#
# Two different answers, because two of those processes are only *started* by the
# harness. The sweep, import, probe and fallback runners go on to run the package's own
# code in the same process, so their exec record is the harness's while everything else
# that process does stays the package's -- the same split npm makes for the `env` that
# launches a lifecycle script. pip and the keepalive never become the package, so what
# they touch is the harness's too, and that is where the build temporaries come from.
PYPI_PROCESS_SIGNAL_TYPE = "dast.pypi.process.process.exec"
_PYPI_INTERPRETER = re.compile(r"^python[0-9.]*$")
_PYPI_HARNESS_SCRIPT_PREFIX = "/workspace/_dast_"
# pip's own re-exec entry point, and the build-hook wrapper it starts for PEP 517.
_PYPI_PIP_RUNNER = "__pip-runner__.py"
_PYPI_BUILD_HOOK = "_in_process.py"
# A trace records argv either as a list or as the one string the syscall carried:
# `"/usr/local/bin/python", "-m", "pip"`. A reader that takes only the list shape
# recognizes nothing in the string form.
_PYPI_ARGV_TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"')
# Code the harness passes to `python -c`. Matched on a distinctive fragment of each
# runner rather than the whole source: the runners interpolate budgets and module names.
_PYPI_RUNNER_CODE_MARKERS = (
    "sys.path.insert(0, '/workspace/site')",  # import stage and CLI probe
    "site.addsitedir('/workspace/_bootstrap')",  # install_fallback
)
_PYPI_KEEPALIVE_CODE = "import time; time.sleep(2**31)"
# Environment variable names worth noticing when a package reads them.
_SENSITIVE_ENV_KEY = re.compile(
    r"TOKEN|SECRET|PASSW|PRIVATE|CREDENTIAL|API_?KEY|ACCESS_?KEY|AUTH|SESSION|COOKIE|"
    r"^AWS_|^NPM_|^GITHUB_|^GH_|^GCP_|^GOOGLE_APPLICATION|^AZURE_|^SSH_|WALLET|MNEMONIC",
    re.IGNORECASE,
)

EvidenceBasis = Literal["no_observation", "weak_signals"]


def _detail(signal: SignalEnvelope) -> Mapping[str, Any]:
    detail = signal.payload.get("detail") if isinstance(signal.payload, Mapping) else None
    return detail if isinstance(detail, Mapping) else {}


def _truthy(value: object) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def _pid(value: object) -> int | None:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def _argv(detail: Mapping[str, Any]) -> list[str]:
    argv = detail.get("argv")
    if isinstance(argv, list):
        return [str(item) for item in argv]
    if isinstance(argv, str) and argv:
        quoted = _PYPI_ARGV_TOKEN.findall(argv)
        return quoted if quoted else argv.split()
    return []


def _is_entrypoint_recon(signal: SignalEnvelope) -> bool:
    """The entrypoint's own `id` / `uname -a` / `cat /etc/hosts`, by the extractor's owner."""

    if signal.signal_type != "dast.npm.process.execve" or not isinstance(signal.payload, Mapping):
        return False
    return (
        signal.payload.get("owner") == "harness"
        and tuple(_argv(_detail(signal))) in _ENTRYPOINT_RECON
    )


def _pypi_event(detail: Mapping[str, Any]) -> Mapping[str, Any]:
    """Where a PyPI event keeps `comm`/`exe`/`argv`.

    The envelope's `detail` is the whole normalized event, and the syscall's own fields
    sit one level down under `data`; `pid`, `ppid` and `stage` stay at the top. Both
    levels are searched so a shape change on either side cannot silently stop the reader.
    """

    data = detail.get("data")
    return data if isinstance(data, Mapping) and "argv" in data else detail


def _pypi_command(detail: Mapping[str, Any]) -> tuple[str, list[str]]:
    """The executable's name and argv of a PyPI process event.

    The name comes from argv, not from `comm`: gVisor records the *calling* process's
    name in `comm`, so a `lsb_release` exec from pip is recorded with `comm=python`.
    """

    event = _pypi_event(detail)
    argv = _argv(event)
    exe = str(event.get("exe") or "")
    name = PurePosixPath(argv[0]).name if argv else PurePosixPath(exe).name
    return name, argv


def _pypi_runs_the_package(argv: list[str]) -> bool:
    """A harness runner that goes on to execute the package's code in its own process."""

    if len(argv) >= 2 and argv[1].startswith(_PYPI_HARNESS_SCRIPT_PREFIX):
        return True  # the import and call sweeps
    if len(argv) >= 2 and PurePosixPath(argv[1]).name == _PYPI_BUILD_HOOK:
        return True  # pip's PEP 517 hook wrapper, which runs the package's setup.py
    code = argv[2] if len(argv) >= 3 and argv[1] == "-c" else ""
    return any(marker in code for marker in _PYPI_RUNNER_CODE_MARKERS)


def _pypi_is_pip(argv: list[str]) -> bool:
    """pip itself, in either spelling: `-m pip` or the runner it re-execs through."""

    if argv[1:3] == ["-m", "pip"]:
        return True
    return len(argv) >= 2 and PurePosixPath(argv[1]).name == _PYPI_PIP_RUNNER


def _pypi_harness_process(detail: Mapping[str, Any]) -> bool:
    """Whether this process record is one the harness started, package code or not."""

    name, argv = _pypi_command(detail)
    if not _PYPI_INTERPRETER.match(name):
        return False
    if _pypi_is_pip(argv):
        return True
    if argv[1:2] == ["-c"] and _PYPI_KEEPALIVE_CODE in (argv[2] if len(argv) >= 3 else ""):
        return True
    return _pypi_runs_the_package(argv)


def _pypi_harness_pids(signals: Iterable[SignalEnvelope]) -> set[int]:
    """Pids of the PyPI harness processes that never become the package.

    pip and the keepalive only: everything those two do is the harness's own work, so
    their file and network records are dropped with them. The sweep, import, probe and
    fallback runners are left out on purpose -- they run the package's code themselves.
    """

    pids: set[int] = set()
    for signal in signals:
        if signal.signal_type != PYPI_PROCESS_SIGNAL_TYPE:
            continue
        detail = _detail(signal)
        name, argv = _pypi_command(detail)
        if not _PYPI_INTERPRETER.match(name):
            continue
        keepalive = argv[1:2] == ["-c"] and _PYPI_KEEPALIVE_CODE in (
            argv[2] if len(argv) >= 3 else ""
        )
        if _pypi_is_pip(argv) or keepalive:
            pid = _pid(detail.get("pid"))
            if pid is not None:
                pids.add(pid)
    return pids


def harness_pids(signals: Iterable[SignalEnvelope]) -> set[int]:
    """Process ids whose work is the sandbox's, not the package's.

    The commands the harness itself started (its `node -e`, `tar`, ...), the registry
    install's npm, and the dependency install scripts that npm runs. Before the registry
    front, dependencies installed in a mirror stage of their own that nothing counted;
    inside one `npm install` they are told apart by the process npm started for them.
    """

    signals = list(signals)
    execs = [s for s in signals if s.signal_type == "dast.npm.process.execve"]
    recorded = {_pid(_detail(s).get("pid")) for s in execs}
    pids: set[int] = set()
    # The extractor attributes every exec (`owner`) with the full process tree. When it
    # named an installer, that is the one the dependency roots below hang from, so the
    # two layers cannot disagree on it. Reports without one (older extractors, or a
    # trace that missed the install) fall back to the command shape.
    installers = {
        pid
        for s in execs
        if isinstance(s.payload, Mapping)
        and s.payload.get("owner") == "installer"
        and (pid := _pid(_detail(s).get("pid"))) is not None
    }
    attributed = bool(installers)
    for signal in execs:
        detail = _detail(signal)
        argv = _argv(detail)
        pid, ppid = _pid(detail.get("pid")), _pid(detail.get("ppid"))
        if pid is None:
            continue
        if ppid != 1:
            if attributed:
                continue
            # entrypoint.sh's pipeline subshell forks without exec, so the harness's
            # npm has no recorded parent. An npm the package started has one -- unless
            # it ran from a subshell of its own (`( npm ... ) &`), so only the first
            # such npm is the harness's: package code runs only once that npm does.
            first = not installers or pid in installers
            if first and _is_harness_npm_install(argv) and ppid not in recorded:
                installers.add(pid)
            continue
        name = PurePosixPath(argv[0]).name if argv else ""
        if name in _HARNESS_COMMANDS or (name == "node" and argv[1:2] == ["-e"]):
            pids.add(pid)
    for signal in execs:
        if _is_entrypoint_recon(signal) and (pid := _pid(_detail(signal).get("pid"))) is not None:
            pids.add(pid)
    return (
        pids
        | installers
        | _dependency_install_pids(execs, installers)
        | _pypi_harness_pids(signals)
    )


def _dependency_install_pids(execs: list[SignalEnvelope], installers: set[int]) -> set[int]:
    """A dependency's install script and everything under it.

    The root is the process the harness's npm started for a lifecycle script. npm sets
    its cwd to the package it builds, so the extractor's owner on that root says whose
    script it is; a descendant's own cwd does not count -- a target's postinstall can
    `cd` into a dependency's folder.
    """

    if not installers:
        return set()
    parent: dict[int, int | None] = {}
    roots: set[int] = set()
    for signal in execs:
        detail = _detail(signal)
        pid, ppid = _pid(detail.get("pid")), _pid(detail.get("ppid"))
        if pid is None or pid in installers:
            continue
        parent.setdefault(pid, ppid)
        if ppid in installers and signal.payload.get("owner") == "dependency":
            roots.add(pid)
    found = set(roots)
    grew = True
    while grew:
        grew = False
        for pid, ppid in parent.items():
            if pid not in found and ppid in found:
                found.add(pid)
                grew = True
    return found


def _is_harness_npm_install(argv: list[str]) -> bool:
    """The registry install of the sample: `npm install` or `node .../npm install`.

    Only that npm process. The lifecycle shells it starts have their own pids and stay
    the package's (or its dependencies') behaviour.
    """

    if argv and PurePosixPath(argv[0]).name == "node" and len(argv) > 1:
        argv = argv[1:]
    if not argv or PurePosixPath(argv[0]).name != "npm" or argv[1:2] != ["install"]:
        return False
    return any(_HARNESS_SAMPLE_ARCHIVE.match(arg) for arg in argv[2:])


def is_sandbox_baseline(signal: SignalEnvelope, harness_pids: set[int]) -> bool:
    """Whether a DAST signal records the sandbox's own work rather than the package."""

    kind = signal.signal_type
    detail = _detail(signal)
    if kind.startswith("dast.npm.gvisor_strace."):
        # `installer_bin_link`: npm marking a declared bin executable while it installs.
        if _truthy(detail.get("harness")) or _truthy(detail.get("installer_bin_link")):
            return True
        return _pid(detail.get("pid")) in harness_pids
    if kind == "dast.npm.process.execve":
        argv = _argv(detail)
        name = PurePosixPath(argv[0]).name if argv else ""
        pid, ppid = _pid(detail.get("pid")), _pid(detail.get("ppid"))
        if name == "sleep" and pid == 1:
            return True  # `exec sleep 300`, the keepalive
        if _is_entrypoint_recon(signal):
            return True
        if name == "touch" and set(argv[1:]) <= _HARNESS_MARKERS and argv[1:]:
            return True
        # The harness starts each lifecycle script as `env PATH=... /bin/sh -c <script>`.
        # The launcher is the harness; the shell it becomes is recorded on its own and
        # stays the package's behaviour.
        if name == "env" and ppid == 1:
            return True
        if (
            name == "node"
            and len(argv) == 3
            and argv[1] == _CALL_WORKER_SCRIPT
            and _CALL_WORKER_BATCH.match(argv[2])
        ):
            return True
        if pid in harness_pids:
            return True
        # `tar -xzf` spawns `gzip -d` under the harness's tar.
        return name == "gzip" and ppid in harness_pids
    if kind.startswith("dast.npm.network."):
        # The harness's registry install fetching the dependency tree from the front,
        # and what a dependency's install script reached.
        pid = _pid(detail.get("pid"))
        if pid is not None:
            return pid in harness_pids
        # The sinkhole records a request by the container's address, not a pid. The
        # extractor matches it to the connect() nearest in time and files it under that
        # process; npm runs every dependency's install script before the target's, so
        # one filed under a dependency's install is that dependency's download
        # (a native-module package's prebuilt binary, for example).
        payload = signal.payload if isinstance(signal.payload, Mapping) else {}
        return payload.get("owner") == "dependency" and payload.get("trigger") == "lifecycle"
    if kind.startswith(("dast.npm.code.", "dast.npm.env.")):
        caller = str(detail.get("caller_file") or "")
        parent = str(detail.get("parent_module") or "")
        if caller.startswith(_PROBE_FILE_PREFIX) or parent.startswith(_PROBE_FILE_PREFIX):
            return True
        # The probe loading itself: node records the require of `/instrument/require-probe.js`
        # with node's own loader as the caller, so neither name above catches it. It is in
        # every run, and counting that load as evidence would make every package look
        # as if it had executed.
        if str(detail.get("specifier") or "").startswith(_PROBE_FILE_PREFIX):
            return True
        if parent == _HARNESS_EVAL_MODULE:
            return True
        return _pid(detail.get("pid")) in harness_pids
    if kind.startswith("dast.pypi."):
        if kind == PYPI_PROCESS_SIGNAL_TYPE and _pypi_harness_process(detail):
            return True
        return _pid(detail.get("pid")) in harness_pids
    return False


def _is_neutral(signal: SignalEnvelope) -> bool:
    """Ordinary things any loaded package does, which say nothing either way."""

    kind = signal.signal_type
    detail = _detail(signal)
    if kind == "dast.npm.code.require":
        return str(detail.get("specifier") or "") not in SENSITIVE_NODE_MODULES
    if kind == "dast.npm.env.get":
        return not _SENSITIVE_ENV_KEY.search(str(detail.get("key") or ""))
    # Node's own internals: undici decoding base64 for fetch, child_process copying the
    # environment for a spawn. The spawn itself is recorded as a process and still counts.
    if kind in {"dast.npm.code.base64_decode", "dast.npm.env.enumerate"}:
        return str(detail.get("caller_file") or "").startswith("node:")
    # The probe calling an export records that it called it, not what the call did.
    return kind == "dast.npm.code.function_call"


def package_dast_observations(bundle: SignalBundle) -> list[SignalEnvelope]:
    """DAST signals that say something about the package: not the harness, not the neutral."""

    signals = [s for s in bundle.signals if s.signal_type != DAST_SUMMARY_SIGNAL_TYPE]
    harness = harness_pids(signals)
    return [s for s in signals if not is_sandbox_baseline(s, harness) and not _is_neutral(s)]


def package_env_keys(bundle: SignalBundle) -> set[str]:
    """Environment variable names the package itself read, apart from the harness.

    Not `package_dast_observations`: that drops an ordinary `process.env.NODE_ENV` read
    as neutral, and what these names are for is deciding whether a burst of reads was
    worth anything.
    """

    signals = [s for s in bundle.signals if s.signal_type.startswith("dast.npm.env.")]
    harness = harness_pids(bundle.signals)
    return {
        str(_detail(s).get("key") or "")
        for s in signals
        if _detail(s).get("key") and not is_sandbox_baseline(s, harness)
    }


# npm exports its own manifest and lifecycle state into the environment of every script
# it runs (`npm_package_version`, `npm_lifecycle_event`). Those match the `^NPM_` part of
# the pattern above without being anyone's secret. `npm_config_*` is left in: the auth
# tokens a registry login writes (`npm_config__authToken`) arrive that way.
_NPM_OWN_ENV_KEY = re.compile(r"^npm_(package|lifecycle|command|execpath|node)", re.IGNORECASE)
# A name that says where something is, not what the secret is. `TCB_OAUTH_ENDPOINT`
# matched the `AUTH` in the pattern above and made a cloud CLI's own configuration look
# like a credential sweep.
_ENV_KEY_NAMES_A_PLACE = re.compile(
    r"_(ENDPOINT|URL|URI|HOST|HOSTNAME|DOMAIN|REGION|PORT|DIR|PATH|FILE|TIMEOUT|TTL|MODE)S?$",
    re.IGNORECASE,
)


def sensitive_env_keys(bundle: SignalBundle) -> set[str]:
    """Those of `package_env_keys` whose name is worth noticing (tokens, keys, creds)."""

    return {
        key
        for key in package_env_keys(bundle)
        if _SENSITIVE_ENV_KEY.search(key)
        and not _NPM_OWN_ENV_KEY.match(key)
        and not _ENV_KEY_NAMES_A_PLACE.search(key)
    }


def sast_findings(bundle: SignalBundle) -> list[SignalEnvelope]:
    """SAST signals about the package's code or its scan coverage, not bookkeeping."""

    return [s for s in bundle.signals if s.signal_type not in SAST_BOOKKEEPING_SIGNAL_TYPES]


def observed_nothing(sast: SignalBundle, dast: SignalBundle) -> bool:
    """A complete static scan with no finding, and no DAST or a clean one."""

    if sast.outcome is not StageOutcome.SUCCEEDED or sast_findings(sast):
        return False
    if dast.outcome is StageOutcome.SKIPPED:
        return True
    return dast.outcome is StageOutcome.SUCCEEDED and not package_dast_observations(dast)


def evidence_basis(report: AnalysisReport) -> EvidenceBasis | None:
    """For an `insufficient_evidence` report: was nothing observed, or only weak signals?

    A display split only. The verdict stays `insufficient_evidence` either way: a new
    package that shows nothing is also what a quiet malicious first release looks like.
    """

    if report.final_verdict.label is not VerdictLabel.INSUFFICIENT_EVIDENCE:
        return None
    if observed_nothing(report.sast_signals, report.dast_signals):
        return "no_observation"
    return "weak_signals"


ReviewPriority = Literal["high", "normal", "low"]

# Where code runs without anyone calling it: install hooks, a build, an import.
_AUTOMATIC_ENTRY_POINTS = frozenset(
    {"build", "install", "preinstall", "postinstall", "prepare", "import", "gyp"}
)
# What the sandbox saw the package itself reach for or run.
_OUTWARD_OBSERVATION_MARKERS = (
    "sinkholed_request",
    "connect_bypass",
    "network.connect",
    "dns.query",
    "shell",
    "downloader",
    "sensitive_read",
    "drop_then_exec",
)


def _payload_value(signal: SignalEnvelope, key: str) -> str | None:
    value = signal.payload.get(key) if isinstance(signal.payload, Mapping) else None
    return str(value) if value else None


def _reaches_outward(signal: SignalEnvelope) -> bool:
    kind = signal.signal_type
    if not any(marker in kind for marker in _OUTWARD_OBSERVATION_MARKERS):
        return False
    if kind.endswith("connect") or kind.endswith("connect_attempt"):
        detail = _detail(signal)
        # A Unix-socket connect carries no address; it is a local service, not the network.
        destination = detail.get("dst_ip") or detail.get("ip")
        return bool(destination) and not str(destination).startswith(("127.", "10."))
    return True


def review_priority(report: AnalysisReport) -> ReviewPriority | None:
    """Which reports a reviewer should open, and in what order. The verdict is untouched.

    "high" and "normal" are the review queue; "low" is kept out of it (the dashboard still
    lists it, and a fixed 1% sample of it stays in the queue -- see the dashboard's
    `queries.queue_sampled`). Malicious is always "high".

    A suspicious report is in the queue when something beyond ordinary capability backs
    it (`review_queue_reasons`). Narrower rules (only AI-provider keys named, only low
    static findings, the model doubting its own suspicion) sort real findings last, and
    with a large daily volume the end of the queue is not reached. The label itself
    never moves.

    Inside the queue, "high" is unchanged: outward behaviour in the sandbox, an
    automatic-entry finding above the context grade, or an exfil or high-confidence grade,
    on a package without an established release history.

    An insufficient_evidence report joins the queue ("normal") only for an automatic-entry
    reason (code that installing or building runs carries a finding above the context grade)
    or a dependency-confusion version shape (`_dependency_confusion_shape`).
    That shape is rare among ordinary packages. Every other insufficient_evidence report
    has no priority.
    """

    label = report.final_verdict.label
    if label is VerdictLabel.MALICIOUS:
        return "high"
    if label is VerdictLabel.INSUFFICIENT_EVIDENCE:
        if "automatic" in review_queue_reasons(report) or _dependency_confusion_shape(report):
            return "normal"
        return None
    if label is not VerdictLabel.SUSPICIOUS:
        return None
    reasons = review_queue_reasons(report)
    if not reasons:
        return "low"
    leads = {"outward", "automatic", "graded"} & set(reasons)
    return "high" if leads and not _established_on_the_registry(report) else "normal"


# The shape a dependency-confusion upload takes: an unscoped name and a version in the
# 99..999 band (99.10.9, 200.0.3, 101.20.0), higher than any internal release but not a date or a
# build counter. A version rule with no name or band condition would queue ordinary
# packages too, which is why the band and the scope matter: scoped packages, preview
# builds and date versions are scoped or lie outside the band.
_DEPENDENCY_CONFUSION_SIGNALS = frozenset({"manifest-version-outlier", "implausible-version"})
_CONFUSION_MAJOR_BAND = range(99, 1000)


def _dependency_confusion_shape(report: AnalysisReport) -> bool:
    if not any(
        s.signal_type in _DEPENDENCY_CONFUSION_SIGNALS for s in sast_findings(report.sast_signals)
    ):
        return False
    package = report.artifact.package
    if package.name.startswith("@"):
        return False
    major = re.match(r"\d+", package.version or "")
    return major is not None and int(major.group()) in _CONFUSION_MAJOR_BAND


# Module-load probe events: the sandbox requires every module of a package and records
# what the module touches while it loads. Requiring http, reading one variable, decoding
# base64 or building a function is what libraries do when they load, so citing nothing
# else is weak evidence.
_ORDINARY_PROBE_EVENTS = frozenset(
    {
        "dast.npm.code.require",
        "dast.npm.code.require_error",
        "dast.npm.env.get",
        "dast.npm.code.base64_decode",
        "dast.npm.code.function_ctor",
        "dast.npm.code.function_call",
    }
)
_PROBE_PHASE = "require_probe"
# A literal public address contacted from code a build or an install runs. The analyzer
# grades it context (no host name to judge), and a build-time beacon to a literal
# address may have nothing graded higher.
_PUBLIC_ADDRESS_SIGNAL_TYPES = frozenset({"py-http-to-public-ip", "http-to-public-ip"})
_SANDBOX_SUMMARY_HIGH = frozenset({"high", "critical"})
_TIER_WEIGHT = {"high_confidence": 4, "exfil": 3, "evasion": 2, "credential": 2}


def _ordinary_probe_event(signal: SignalEnvelope) -> bool:
    return (
        signal.signal_type in _ORDINARY_PROBE_EVENTS
        and _payload_value(signal, "phase") == _PROBE_PHASE
    )


# Records that are not the package acting, or act on nothing: what the
# extractor attributed to the harness or a dependency, the sandbox's sleep bookkeeping, and
# connections to the loopback address. They put false positives in the queue without
# adding evidence.
_SLEEP_EVENTS = frozenset(
    {"dast.npm.gvisor_strace.sleep_request", "dast.npm.gvisor_strace.sleep_completed"}
)
_CONNECT_EVENTS = frozenset(
    {"dast.npm.network.connect_attempt", "dast.pypi.network.network.connect"}
)
# `build_tool`: PyPI's pip / PEP 517 build backend writing and compiling its own files
# (modules/dast/runtime/PyPI/backend/app/signals.py). Not `unknown`: an actor the runtime
# could not place may be the package, so it still counts toward the review queue.
_NOT_THE_PACKAGE = frozenset({"harness", "dependency", "build_tool"})


def _signal_owner(signal: SignalEnvelope) -> str | None:
    """Whom the runtime attributed the record to.

    npm puts it at the top of the payload. PyPI keeps it in the event it wraps
    (`detail.data.owner`), which is not copied up so the model's input stays as it was.
    """

    owner = _payload_value(signal, "owner")
    if owner:
        return owner
    detail = _detail(signal)
    data = detail.get("data")
    for source in (detail, data if isinstance(data, Mapping) else {}):
        value = source.get("owner")
        if value:
            return str(value)
    return None


def _ordinary_observation(signal: SignalEnvelope) -> bool:
    if _ordinary_probe_event(signal) or signal.signal_type in _SLEEP_EVENTS:
        return True
    if _signal_owner(signal) in _NOT_THE_PACKAGE:
        return True
    if signal.signal_type in _CONNECT_EVENTS:
        detail = _detail(signal)
        address = str(detail.get("ip") or detail.get("dst_ip") or "")
        return address.startswith("127.") or address == "::1"
    return False


def review_queue_reasons(report: AnalysisReport) -> list[str]:
    """What, beyond ordinary capability, backs a report; empty keeps it out of the queue.

    Not the model's citations: the dashboard reads reports with its DAST signals compacted
    and cannot see which observation a verdict cited. Counting any observation is
    safer than relying on cited ones alone, which can miss a report.
    """

    every = sast_findings(report.sast_signals)
    findings = [s for s in every if s.signal_type not in _GRADE_NOT_A_CHAIN]
    observed = [
        s
        for s in package_dast_observations(report.dast_signals)
        if s.signal_type != DAST_SUMMARY_SIGNAL_TYPE
    ]
    reasons = []
    if any(_reaches_outward(s) for s in observed):
        reasons.append("outward")
    if any(
        _payload_value(s, "entry_point") in _AUTOMATIC_ENTRY_POINTS
        and (
            _payload_value(s, "tier") not in (None, "context")
            or s.signal_type in _PUBLIC_ADDRESS_SIGNAL_TYPES
        )
        for s in findings
    ):
        reasons.append("automatic")
    if any(_payload_value(s, "tier") in {"exfil", "high_confidence"} for s in findings):
        reasons.append("graded")
    elif any(_payload_value(s, "tier") in {"exfil", "high_confidence"} for s in every):
        # A grade the policy does not count as a chain stays in the queue, not first.
        reasons.append("grade-not-a-chain")
    cited = set(getattr(report.final_verdict, "evidence_signal_ids", None) or ())
    cited_grades = {
        _payload_value(s, "tier")
        for s in every
        if s.signal_id in cited and _payload_value(s, "tier") not in (None, "context")
    }
    if cited_grades:
        reasons.append("cited-grade")
    # Obfuscation the model did not cite still counts: the gate would otherwise leave
    # out suspicious reports that carry it.
    if any(_payload_value(s, "tier") == "evasion" for s in every):
        reasons.append("evasion")
    if any(not _ordinary_observation(s) for s in observed):
        reasons.append("observation")
    if dast_summary_severity(report.dast_signals) in _SANDBOX_SUMMARY_HIGH:
        reasons.append("sandbox-summary")
    # A cited credential read with nothing else: no sink, no install-time code, no sandbox
    # behaviour. That alone is not enough evidence to queue the report.
    if reasons == ["cited-grade"] and cited_grades == {"credential"}:
        return []
    return reasons


def review_score(report: AnalysisReport) -> int | None:
    """Order within the queue, higher first: how much beyond ordinary capability backs it.

    Most suspicious verdicts carry the same risk score, so the score does not order them;
    more independent reasons rank higher.
    """

    if report.final_verdict.label not in (VerdictLabel.MALICIOUS, VerdictLabel.SUSPICIOUS):
        return None
    reasons = set(review_queue_reasons(report))
    findings = sast_findings(report.sast_signals)
    score = 3 * ("outward" in reasons) + 2 * ("automatic" in reasons)
    weights = (_TIER_WEIGHT.get(_payload_value(s, "tier") or "", 0) for s in findings)
    score += max(weights, default=0)
    score += sum(1 for r in ("cited-grade", "observation", "sandbox-summary") if r in reasons)
    return score


def dast_summary_severity(bundle: SignalBundle) -> str | None:
    """The sandbox summary's own severity grade, when the run produced one."""

    for signal in bundle.signals:
        if signal.signal_type != DAST_SUMMARY_SIGNAL_TYPE:
            continue
        policy = (
            signal.payload.get("severity_policy") if isinstance(signal.payload, Mapping) else None
        )
        severity = policy.get("severity") if isinstance(policy, Mapping) else None
        return str(severity) if severity else None
    return None


# Ordering only -- labels are untouched.
#
# **A malicious verdict always stays "high".** Demoting rules that confirm malice would
# take away detection of real malware, and a worm must not wait behind a long queue of
# "normal" reports.
#
# The adjudication policy already refuses to treat this grade as a chain
# (`_HIGH_CONFIDENCE_NOT_A_CHAIN`): it is `subprocess.run` near a network call, which every
# installer and CLI harness has, so it must not lift a report to the top of the queue.
_GRADE_NOT_A_CHAIN = frozenset({"py-network-command-execution"})


# A suspicious package with an established release history is rarely malicious. It moves
# down, not out: account takeover arrives
# exactly through established packages, so a malicious verdict is never demoted for it.
_REGISTRY_HISTORY = "registry-history"  # hyena_sast.registry_history, by value


def _established_on_the_registry(report: AnalysisReport) -> bool:
    for signal in report.sast_signals.signals:
        if signal.signal_type != _REGISTRY_HISTORY:
            continue
        payload = signal.payload if isinstance(signal.payload, Mapping) else {}
        return payload.get("established") is True
    return False


def compact_summary_dast(signals: Iterable[SignalEnvelope]) -> list[SignalEnvelope]:
    """Retain witnesses for the two dashboard summary decisions, not a detailed trace.

    `evidence_basis` needs to know whether any package observation exists;
    `review_priority` additionally needs any outward observation and any that is not an
    ordinary module-load probe event. Harness membership
    depends on a signal's process and (for gzip children) parent. Keep witnesses for
    those decisions and for every discovered harness pid, including late exec records.
    Counts and citations must be handled separately by the streaming reader.
    """
    witnesses: dict[tuple[Any, ...], SignalEnvelope] = {}
    harness: dict[int, SignalEnvelope] = {}
    for signal in signals:
        if signal.signal_type == "dast.npm.process.execve":
            # Harness classification can depend on the complete installer/child
            # ancestry. Retain exec records even when one looks neutral in isolation.
            witnesses[("exec", signal.signal_id)] = signal
        for pid in harness_pids((signal,)):
            harness.setdefault(pid, signal)
        if signal.signal_type == DAST_SUMMARY_SIGNAL_TYPE:
            # `review_priority` reads only the summary's severity grade.
            severity = dast_summary_severity(SignalBundle.model_construct(signals=[signal]))
            witnesses[("summary",)] = signal.model_copy(
                update={"payload": {"severity_policy": {"severity": severity}}}
            )
            continue
        if is_sandbox_baseline(signal, set()) or _is_neutral(signal):
            continue
        detail = _detail(signal)
        pid, parent = _pid(detail.get("pid")), _pid(detail.get("ppid"))
        key = (
            signal.signal_type,
            pid,
            parent,
            is_sandbox_baseline(signal, {pid}) if pid is not None else False,
            is_sandbox_baseline(signal, {parent}) if parent is not None else False,
            _reaches_outward(signal),
            _ordinary_observation(signal),
        )
        witnesses.setdefault(key, signal)
    return list(
        {signal.signal_id: signal for signal in (*harness.values(), *witnesses.values())}.values()
    )
