"""npm bundle signals: tie signals that go out one capability at a time to behavior at install or import time.

npm rules emit one capability per signal, such as `reads-*`, `env-dump`, `outbound-http-request` and
`child-process-spawn`, so normal CLI tools and malware carry the same signals. PyPI separates most malware with signals that bundle
behavior, such as `py-host-reconnaissance-exfiltration` and `py-import-time-network-execution`. Here we add three bundle signals
of the same kind **while leaving the ingredient signals as they are**.

* `install-time-collect-and-send`: host or credential collection plus external sending, in **one file** reachable by an install hook.
* `import-time-network-execution`: one file reachable from main or exports does network contact and
  dynamic execution together **when it is loaded**.
* `install-time-fetch-and-exec`: an install hook runs what it fetched (hook command string, or one file reachable by the hook).

Boundaries (same spirit as the PyPI version, precision first):

* Only `FindingContext.INSTALL` counts as install context. `prepare`, `bin`-only, runtime-only and package-wide stay as ingredients only.
* Bundler output (`build_output`) mixes in dependency code, so it is excluded from the ingredients counted.
* Communication that goes only to the registry, loopback or official distribution hosts does not count as sending or fetching.
* **Data flow between ingredients is not checked** (coexistence in the same file). Only the flow-confirmed
  `credential-flows-to-network` fills collection and sending at once.

Package code is not executed. The only input is signals that were already produced.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from hyena_sast.analyzer import NpmFinding

# Rule set version. Raise it when a condition changes. It is mixed into the analyzer
# `config_hash`.
BUNDLE_RULES_VERSION = "npm-bundles-v1"

INSTALL_COLLECT_AND_SEND = "install-time-collect-and-send"
IMPORT_NETWORK_EXECUTION = "import-time-network-execution"
INSTALL_FETCH_AND_EXEC = "install-time-fetch-and-exec"
BUNDLE_FLAG_IDS = (INSTALL_COLLECT_AND_SEND, IMPORT_NETWORK_EXECUTION, INSTALL_FETCH_AND_EXEC)

_OUTBOUND = "outbound-http-request"
_CRED_FLOW = "credential-flows-to-network"
_FILE_FLOW = "sensitive-file-flows-to-network"
_DECODED_EXEC = "decoded-payload-flows-to-exec"
_DYNAMIC_DESTINATION = "network-call-dynamic-destination"

# Collection: of the `reads-*` signals, the two below are left out because they are too common or
# are browser context. A dump of the whole environment variables is counted.
_NOT_COLLECTION = frozenset({"reads-env-vars", "reads-document-cookie"})
# System information and home path are weak collection. They only lower the confidence.
_WEAK_COLLECTION = frozenset({"reads-system-info", "reads-homedir"})
_ENV_DUMP = "env-dump"
# A flow signal fills collection and sending at once (the source is a credential and the
# destination is a network call).
_FLOW_FLAGS = frozenset({_CRED_FLOW, _FILE_FLOW, "request-credential-fields-to-network"})
# Sending signals that need no destination judgment.
_SEND_ALWAYS = frozenset({"dns-tunneling", "shell-dns-exfil"})
# Exfiltration rules without a URL literal: not counted if every `outbound-http-request` in the
# same file goes to the registry or loopback.
_HTTP_MODULE_EXFIL = "http-module-exfil"

# Dynamic execution. Counted only when the call argument is a computed value (a literal command is
# not executing something that was fetched).
_EXEC_DYNAMIC_ARGUMENT = frozenset({"function-constructor", "child-process-spawn"})
_EXEC_ALWAYS = frozenset({"eval-dynamic", _DECODED_EXEC})

_REGISTRY_HOSTS = frozenset(
    {
        "registry.npmjs.org",
        "registry.npmjs.com",
        "registry.yarnpkg.com",
        "registry.npmmirror.com",
        "registry.npm.taobao.org",
        "www.npmjs.com",
        "npmjs.com",
        "npmjs.org",
    }
)
_LOOPBACK_HOST = re.compile(
    r"(?i)^(?:localhost|0\.0\.0\.0|\[?::1\]?|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+"
    r"|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)$"
)
# Normal distribution hosts on the fetching side. Same list as
# `npm_patterns._TRUSTED_FETCH_HOSTS`.
_TRUSTED_FETCH_HOSTS = re.compile(
    r"registry\.npmjs\.org|nodejs\.org|github\.com/[^\s]*/releases|githubusercontent\.com|"
    r"npmmirror\.com|registry\.yarnpkg\.com|storage\.googleapis\.com"
)
_URL = re.compile(r"""(?i)https?://[^\s'"`)<>\\]+""")
_URL_HOST = re.compile(r"""(?i)^https?://(?:[^/@\s]*@)?(\[[^\]]+\]|[^/:?#\s]+)""")
_HOST_FIELD = re.compile(r"""\b(?:hostname|host)\s*:\s*['"]([^'"]+)['"]""")


def _benign_url(url: str) -> bool:
    """Whether the address goes only to the registry, loopback or official distribution hosts."""

    match = _URL_HOST.match(url)
    if match is None:
        return False
    host = match.group(1).lower()
    return (
        host in _REGISTRY_HOSTS
        or bool(_LOOPBACK_HOST.match(host))
        or bool(_TRUSTED_FETCH_HOSTS.search(url))
    )


def _destination_text(finding: NpmFinding) -> str:
    ioc = finding.ioc or {}
    value = ioc.get("value") if finding.destination == "absolute" else None
    return (
        value if isinstance(value, str) and value else f"{ioc.get('value', '')}\n{finding.snippet}"
    )


def _external_url_destination(finding: NpmFinding) -> bool:
    """Whether `outbound-http-request` goes somewhere other than the registry or loopback. False if the address cannot be read."""

    text = _destination_text(finding)
    urls = _URL.findall(text)
    hosts = [f"https://{host}/" for host in _HOST_FIELD.findall(text)]
    candidates = [*urls, *hosts]
    return any(not _benign_url(url) for url in candidates)


def _send_external(finding: NpmFinding) -> bool:
    flag = finding.flag_id
    if flag in _FLOW_FLAGS:
        host = (finding.flow or {}).get("destination_host")
        if isinstance(host, str) and host:
            return not _benign_url(f"https://{host}/")
        return True
    if flag in _SEND_ALWAYS:
        return True
    if flag == _OUTBOUND:
        return _external_url_destination(finding)
    return False


def _is_send(finding: NpmFinding) -> bool:
    return finding.flag_id in _FLOW_FLAGS | _SEND_ALWAYS | {_OUTBOUND} and _send_external(finding)


def _is_collection(finding: NpmFinding) -> bool:
    flag = finding.flag_id
    if flag in _FLOW_FLAGS or flag == _ENV_DUMP:
        return True
    return flag.startswith("reads-") and flag not in _NOT_COLLECTION


def _weak_only(collectors: Iterable[NpmFinding]) -> bool:
    return all(finding.flag_id in _WEAK_COLLECTION for finding in collectors)


def _is_dynamic_exec(finding: NpmFinding) -> bool:
    flag = finding.flag_id
    if flag in _EXEC_ALWAYS:
        return True
    return flag in _EXEC_DYNAMIC_ARGUMENT and finding.arguments == "dynamic"


def _components(*groups: Iterable[NpmFinding]) -> tuple[tuple[str, str, int], ...]:
    seen: dict[tuple[str, str, int], None] = {}
    for group in groups:
        for finding in group:
            seen[(finding.flag_id, finding.location, finding.line)] = None
    return tuple(seen)


def _make(
    flag_id: str,
    anchor: NpmFinding,
    components: tuple[tuple[str, str, int], ...],
    *,
    confidence: float,
    description: str,
    mitre: tuple[str, ...],
    linked_sink: str,
) -> NpmFinding:
    from hyena_contracts import SignalSeverity

    from hyena_sast.analyzer import PATTERN_PAYLOAD_SCHEMA, NpmFinding
    from hyena_sast.npm_patterns import SignalTier

    return NpmFinding(
        flag_id=flag_id,
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.HIGH,
        confidence=confidence,
        description=description,
        location=anchor.location,
        line=anchor.line,
        column=anchor.column,
        # Ingredient excerpts are not copied: that would grow the model input. Ingredients
        # are referenced only by id and location.
        snippet=" + ".join(f"{flag}@{location}:{line}" for flag, location, line in components)[
            :160
        ],
        entry_point=anchor.entry_point,
        via=anchor.via,
        mitre=mitre,
        # Observation only: the ingredients already decide the SAST verdict. The same
        # evidence is not counted twice.
        scored=False,
        payload_schema=PATTERN_PAYLOAD_SCHEMA,
        linked_sink=linked_sink,
        linked_to=tuple(dict.fromkeys((location, line) for _, location, line in components)),
        bundle_of=components,
        exec_at=anchor.exec_at,
    )


def _usable(finding: NpmFinding) -> bool:
    return not finding.build_output


def _install_findings(findings: list[NpmFinding]) -> dict[tuple[str, str | None], list[NpmFinding]]:
    from hyena_sast.analyzer import FindingContext

    groups: dict[tuple[str, str | None], list[NpmFinding]] = {}
    for finding in findings:
        if finding.context is FindingContext.INSTALL and _usable(finding):
            groups.setdefault((finding.location, finding.entry_point), []).append(finding)
    return groups


def _names(findings: Iterable[NpmFinding]) -> str:
    return ", ".join(dict.fromkeys(f"`{finding.flag_id}`" for finding in findings))


def _collect_and_send(
    groups: dict[tuple[str, str | None], list[NpmFinding]],
) -> list[NpmFinding]:
    result = []
    for (location, hook), group in groups.items():
        outbound = [finding for finding in group if finding.flag_id == _OUTBOUND]
        only_benign = bool(outbound) and not any(_external_url_destination(o) for o in outbound)
        sends = [
            finding
            for finding in group
            if _is_send(finding) or (finding.flag_id == _HTTP_MODULE_EXFIL and not only_benign)
        ]
        collectors = [finding for finding in group if _is_collection(finding)]
        if not sends or not collectors:
            continue
        anchor = min(sends, key=lambda finding: finding.line)
        flow_only = all(finding.flag_id in _FLOW_FLAGS for finding in collectors)
        confidence = 0.75 if _weak_only(collectors) else 0.9
        result.append(
            _make(
                INSTALL_COLLECT_AND_SEND,
                anchor,
                _components(collectors, sends),
                confidence=confidence,
                description=(
                    f"In `{location}`, reached by the `{hook}` hook, it collects host and "
                    f"credential data ({_names(collectors)}) and sends it outside ("
                    f"{_names(sends)}). Bundle signal; the component signals are kept"
                    + (" · collection and sending confirmed as one flow" if flow_only else "")
                ),
                mitre=("T1041", "T1082", "T1552"),
                linked_sink="network",
            )
        )
    return result


def _fetch_and_exec(
    groups: dict[tuple[str, str | None], list[NpmFinding]],
) -> list[NpmFinding]:
    result = []
    for (location, hook), group in groups.items():
        pipes = [finding for finding in group if finding.flag_id == "curl-pipe-bash"]
        if pipes:
            anchor = min(pipes, key=lambda finding: finding.line)
            result.append(
                _make(
                    INSTALL_FETCH_AND_EXEC,
                    anchor,
                    _components(pipes),
                    confidence=0.9,
                    description=(
                        f"In `{location}`, reached by the `{hook}` hook, it runs a script "
                        f"received from outside directly in a shell. Bundle signal; the "
                        f"component signals are kept"
                    ),
                    mitre=("T1105", "T1059.004"),
                    linked_sink="exec",
                )
            )
            continue
        fetches = [
            finding
            for finding in group
            if finding.flag_id in {"install-script-remote-fetch", "remote-fetch-to-hidden-file"}
            or (finding.flag_id == _OUTBOUND and _external_url_destination(finding))
        ]
        runs = [finding for finding in group if _is_dynamic_exec(finding)]
        if not fetches or not runs:
            continue
        anchor = min(runs, key=lambda finding: finding.line)
        result.append(
            _make(
                INSTALL_FETCH_AND_EXEC,
                anchor,
                _components(fetches, runs),
                confidence=0.7,
                description=(
                    f"In `{location}`, reached by the `{hook}` hook, it receives from outside ("
                    f"{_names(fetches)}) and runs a computed value ({_names(runs)}). They "
                    f"coexist in the same file; the flow is not confirmed"
                ),
                mitre=("T1105", "T1059"),
                linked_sink="exec",
            )
        )
    return result


def _import_network_execution(findings: list[NpmFinding]) -> list[NpmFinding]:
    from hyena_sast.analyzer import FindingContext

    by_file: dict[str, list[NpmFinding]] = {}
    for finding in findings:
        if (
            finding.context is FindingContext.RUNTIME
            and finding.entry_kind in {"main", "exports"}
            and _usable(finding)
            and finding.exec_at == "load"
        ):
            by_file.setdefault(finding.location, []).append(finding)
    result = []
    for location, group in by_file.items():
        networks = [
            finding
            for finding in group
            if (
                (finding.flag_id == _OUTBOUND and finding.destination == "absolute")
                and _external_url_destination(finding)
            )
            or finding.flag_id == _DYNAMIC_DESTINATION
        ]
        runs = [finding for finding in group if _is_dynamic_exec(finding)]
        if not networks or not runs:
            continue
        anchor = min(runs, key=lambda finding: finding.line)
        result.append(
            _make(
                IMPORT_NETWORK_EXECUTION,
                anchor,
                _components(networks, runs),
                confidence=0.8,
                description=(
                    f"`{location}`, reached from `{anchor.entry_kind}`, contacts the network as"
                    f" soon as it loads ({_names(networks)}) and runs a computed value ("
                    f"{_names(runs)}). Bundle signal; the two coexist in the same file, so it "
                    f"is not confirmed that what is received is executed"
                ),
                mitre=("T1059", "T1105"),
                linked_sink="exec",
            )
        )
    return result


# -- Hook command strings ---------------------------------------------------

_FETCH_TOOL = re.compile(r"""(?i)\b(?:curl|wget)\b[^\n|;&]{0,200}?(https?://[^\s"'`|;&)]+)""")
_OFFICIAL_INSTALLER_HOSTS = re.compile(
    r"""(?i)https?://(?:[\w.-]+\.)?(?:astral\.sh|sh\.rustup\.rs|bun\.sh"""
    r"""|(?:deb|rpm)\.nodesource\.com|get\.docker\.com|get\.acme\.sh"""
    r"""|dl\.dagger\.io|install\.python-poetry\.org|sh\.brew\.sh)"""
)
_PIPE_TO_INTERPRETER = re.compile(r"(?i)\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|node)\b")
_SUBSTITUTION_TO_INTERPRETER = re.compile(
    r"""(?i)\b(?:(?:ba|z|da|k)?sh|node|eval)\b\s+(?:-[a-z]+\s+)?["']?\$\(\s*(?:curl|wget)\b"""
)
_SAVED_AS = re.compile(
    r"""(?i)(?:\s-o|\s-O|\s--output(?:-document)?|\s>)\s*=?\s*["']?([\w./~-]+)"""
)


def command_fetch_and_exec(command: str) -> str | None:
    """Does a hook command string run what it received right away? If so, return the address it receives from.

    Those going to official installers, the registry or loopback are left out (same criteria as the `curl-pipe-bash` rule).
    """

    for fetch in _FETCH_TOOL.finditer(command):
        url = fetch.group(1)
        if _benign_url(url) or _OFFICIAL_INSTALLER_HOSTS.match(url):
            continue
        tail = command[fetch.start() :]
        if _PIPE_TO_INTERPRETER.search(tail) or _SUBSTITUTION_TO_INTERPRETER.search(
            command[max(0, fetch.start() - 40) :]
        ):
            return url
        saved = _SAVED_AS.search(command[fetch.start() : fetch.end() + 80])
        if saved is not None:
            name = re.escape(saved.group(1))
            if re.search(
                rf"(?:&&|;|\|\||\n)\s*(?:sudo\s+)?(?:(?:(?:ba|z|da|k)?sh|node|python3?)\s+"
                rf"(?:\./)?{name}\b|(?:\./){name}\b|chmod\s+\+x\s+(?:\./)?{name}\b)",
                command[fetch.end() :],
            ):
                return url
    return None


def command_bundle_finding(
    command: str, *, location: str, line: int, entry_point: str, via: str
) -> NpmFinding | None:
    url = command_fetch_and_exec(command)
    if url is None:
        return None
    from hyena_contracts import SignalSeverity

    from hyena_sast.analyzer import NpmFinding
    from hyena_sast.npm_patterns import SignalTier

    return NpmFinding(
        flag_id=INSTALL_FETCH_AND_EXEC,
        tier=SignalTier.EXFIL,
        severity=SignalSeverity.HIGH,
        confidence=0.9,
        description=(
            f"The `{entry_point}` hook command runs what it receives from an external address. "
            f"Bundle signal; the component signals are kept"
        ),
        location=location,
        line=line,
        snippet=f"hook-command@{location}:{line}",
        entry_point=entry_point,
        via=via,
        mitre=("T1105", "T1059.004"),
        # Observation only: the ingredients already decide the SAST verdict. The same
        # evidence is not counted twice.
        scored=False,
        payload_schema="hyena.sast.npm-pattern-hit.v1",
        linked_sink="exec",
        linked_to=((location, line),),
        bundle_of=(("hook-command", location, line),),
        ioc={"type": "url", "value": url},
    )


def bundle_findings(findings: list[NpmFinding]) -> list[NpmFinding]:
    """Build bundle signals from ingredient signals. The input is not changed; only new signals are returned.

    Where an `install-time-fetch-and-exec` from a hook command string already exists for a (location, hook), the same signal is
    not emitted again.
    """

    groups = _install_findings(findings)
    existing = {
        (finding.location, finding.entry_point)
        for finding in findings
        if finding.flag_id == INSTALL_FETCH_AND_EXEC
    }
    produced = [
        *_collect_and_send(groups),
        *(
            finding
            for finding in _fetch_and_exec(groups)
            if (finding.location, finding.entry_point) not in existing
        ),
        *_import_network_execution(findings),
    ]
    return produced
