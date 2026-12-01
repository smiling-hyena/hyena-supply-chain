"""What the hosted-Pod entry point starts, refuses, and hands the daemons.

No container, no Postgres, no root. The pure parts -- configuration, commands, the
environment the daemons see, the ssh alias, the restart policy -- are what decide
whether the Pod is safe to start; the rest is subprocess plumbing.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from itertools import pairwise
from pathlib import Path

import pytest
from hyena_worker import pod

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]

_BASE = {"DASHBOARD_PASSWORD_VALUE": "correct horse"}
_GCP = {
    "HYENA_GCP_PROJECT": "example-project",
    "HYENA_GCP_ZONE": "asia-northeast3-a",
    "HYENA_GCP_SA_KEY_JSON": '{"type": "service_account"}',
    "HYENA_DAST_SSH_IDENTITY_PEM": "-----BEGIN OPENSSH PRIVATE KEY-----\nfixture\n",
}


def _config(**environ: str) -> pod.PodConfig:
    return pod.PodConfig.from_env({**_BASE, **environ})


# --- what starts -------------------------------------------------------------------


def test_the_default_pod_analyses_and_serves_but_does_not_collect() -> None:
    config = _config()

    assert config.roles == ("analyze", "reap", "dashboard")
    assert not pod.COLLECTING_ROLES.intersection(config.roles)


@pytest.mark.parametrize("role", ["poll", "collect"])
def test_collecting_needs_both_keys(role: str) -> None:
    with pytest.raises(pod.PodConfigError, match="HYENA_COLLECTOR_FETCH_CONFIRM"):
        _config(HYENA_POD_ROLES=role, HYENA_COLLECTOR_MODE="artifact-fetch")

    config = _config(
        HYENA_POD_ROLES=f"analyze {role}",
        HYENA_COLLECTOR_MODE="artifact-fetch",
        HYENA_COLLECTOR_FETCH_CONFIRM="FETCH_APPROVED",
    )
    assert role in config.roles


_COLLECTING = {
    "HYENA_POD_ROLES": "poll analyze",
    "HYENA_COLLECTOR_MODE": "artifact-fetch",
    "HYENA_COLLECTOR_FETCH_CONFIRM": "FETCH_APPROVED",
}


def test_the_poll_intake_is_set_from_the_environment() -> None:
    """Three analysis workers finish fewer packages a day than the default intake."""

    config = _config(
        **_COLLECTING,
        HYENA_POD_POLL_NPM="10",
        HYENA_POD_POLL_PYPI="0",
        HYENA_POD_POLL_SECONDS="600",
    )
    poll = next(daemon for daemon in pod.daemons(config) if daemon.name == "poll")

    assert poll.command == (
        "hyena-worker",
        "poll",
        "--npm",
        "10",
        "--pypi",
        "0",
        "--interval-seconds",
        "600",
        "--passed-over-dir",
        str(config.workspace / "collector-passed-over"),
    )
    # The poller sleeps between passes itself; the Pod keeps it alive.
    assert poll.every_seconds is None


@pytest.mark.parametrize(
    ("environ", "message"),
    [
        ({"HYENA_POD_POLL_NPM": "-1"}, "must not be negative"),
        ({"HYENA_POD_POLL_PYPI": "many"}, "not a number"),
        ({"HYENA_POD_POLL_SECONDS": "0"}, "must be positive"),
        ({"HYENA_POD_POLL_NPM": "0", "HYENA_POD_POLL_PYPI": "0"}, "collects nothing"),
    ],
)
def test_an_impossible_poll_intake_is_refused(environ: dict[str, str], message: str) -> None:
    with pytest.raises(pod.PodConfigError, match=message):
        _config(**_COLLECTING, **environ)


def test_zero_intake_is_only_refused_when_poll_runs() -> None:
    # Staged in hyena-env ahead of turning collection on, the settings must not stop a
    # Pod that is not polling yet.
    config = _config(HYENA_POD_POLL_NPM="0", HYENA_POD_POLL_PYPI="0")

    assert "poll" not in config.roles


def test_a_restart_returns_its_own_interrupted_jobs_before_the_workers_start() -> None:
    """A preemption can leave analyses locked until their lease expires."""

    assert pod.recovery_command(_config()) == ("hyena-worker", "recover")
    # A shared external database may have live workers holding those jobs.
    assert pod.recovery_command(_config(DATABASE_URL="postgresql://elsewhere/hyena")) is None
    source = Path(pod.__file__).read_text(encoding="utf-8")
    main = source[source.index("def main(") :]
    assert main.index('"alembic", "upgrade", "head"') < main.index("recovery_command(config)")
    assert main.index("recovery_command(config)") < main.index("supervisor.step()")


def test_an_unknown_role_is_refused() -> None:
    with pytest.raises(pod.PodConfigError, match="unknown role"):
        _config(HYENA_POD_ROLES="analyze scrape")


def test_the_dashboard_never_starts_without_a_password() -> None:
    # It is published through the host's public HTTPS proxy.
    with pytest.raises(pod.PodConfigError, match="DASHBOARD_PASSWORD_VALUE"):
        pod.PodConfig.from_env({})
    with pytest.raises(pod.PodConfigError, match="HYENA_DASHBOARD_ALLOW_ANONYMOUS"):
        _config(HYENA_DASHBOARD_ALLOW_ANONYMOUS="1")

    assert pod.PodConfig.from_env({"HYENA_POD_ROLES": "analyze"}).roles == ("analyze",)


def test_administrator_login_stands_in_for_the_dashboard_password() -> None:
    config = pod.PodConfig.from_env(
        {"HYENA_POD_ROLES": "analyze dashboard", "HYENA_DASHBOARD_LOGIN": "accounts"}
    )
    assert config.dashboard_login

    pointers = {"HYENA_OPS_WEBHOOK_FILE": "/run/hyena/discord-ops-webhook"}
    child = pod.child_environment({}, config, pointers, Path("/home/hyena"))
    assert child["HYENA_DASHBOARD_ALERT_WEBHOOK_FILE"] == "/run/hyena/discord-ops-webhook"
    assert "HYENA_DISCORD_OPS_WEBHOOK_URL" not in child


def test_the_route_to_the_analysis_vm_is_all_or_nothing() -> None:
    with pytest.raises(pod.PodConfigError, match="HYENA_GCP_SA_KEY_JSON"):
        _config(HYENA_GCP_PROJECT="p", HYENA_GCP_ZONE="z", HYENA_DAST_SSH_IDENTITY_PEM="k")

    assert _config(**_GCP).gcp_route
    assert not _config().gcp_route


def test_each_role_runs_its_daemon_on_the_volume() -> None:
    config = _config(
        HYENA_POD_ROLES="poll collect analyze reap dashboard",
        HYENA_COLLECTOR_MODE="artifact-fetch",
        HYENA_COLLECTOR_FETCH_CONFIRM="FETCH_APPROVED",
        HYENA_POD_WORKSPACE="/workspace",
    )
    by_name = {daemon.name: daemon for daemon in pod.daemons(config)}

    analyze = by_name["analyze"].command
    assert analyze[:2] == ("hyena-worker", "analyze")
    # The pause file is how an operator or the budget automation stops the queue.
    assert analyze[analyze.index("--pause-file") + 1] == str(Path("/workspace/paused"))
    assert analyze[analyze.index("--reports-root") + 1] == str(Path("/workspace/data/reports"))
    assert by_name["collect"].command[-1] == str(Path("/workspace/data/quarantine"))
    # The artifact store and the DAST work root refuse any root not below data/.
    for directory in (config.quarantine, config.prepared, config.reports):
        assert "data" in directory.parts
    # reap is one pass; it runs on a cadence rather than being kept alive.
    assert by_name["reap"].every_seconds == 600
    assert by_name["poll"].every_seconds is None
    # Without the poll settings the collector's own defaults stand.
    assert by_name["poll"].command == (
        "hyena-worker",
        "poll",
        "--npm",
        "25",
        "--pypi",
        "25",
        "--interval-seconds",
        "300",
        # Names read and not queued, on the data disk beside the logs.
        "--passed-over-dir",
        str(Path("/workspace/collector-passed-over")),
    )
    assert by_name["dashboard"].command == (
        "hyena-dashboard-api",
        "--host",
        "0.0.0.0",
        "--port",
        "8000",
        "--memory-limit-mb",
        str(pod.DASHBOARD_MEMORY_LIMIT_MB),
    )


def test_a_pod_worker_gets_the_sandbox_only_with_evidence_and_a_budget() -> None:
    """The image must be able to hand the worker an attestation and a run budget.

    Without them a Pod deployment would produce verdicts with no execution behind them.
    The flags are what close that, and they arrive
    together: evidence without an approved count, or a count about a machine nobody
    checked, are both refused at startup rather than per package.
    """

    config = _config(
        **_GCP,
        HYENA_POD_ATTESTATION="/workspace/attestations/gcp.json",
        HYENA_POD_DAST_MAX_RUNS="997",
        HYENA_POD_QUARANTINE_QUOTA_BYTES="64424509440",
    )
    assert config.dast_enabled is True

    analyze = {daemon.name: daemon for daemon in pod.daemons(config)}["analyze"].command

    # str(Path(...)) because the Pod paths are built with pathlib; the separator is the
    # host's, and the Pod itself is Linux.
    assert analyze[analyze.index("--attestation") + 1] == str(
        Path("/workspace/attestations/gcp.json")
    )
    assert analyze[analyze.index("--dast-max-runs") + 1] == "997"
    assert analyze[analyze.index("--dast-runtime-root") + 1] == str(pod.RUNTIME_ROOT)
    assert analyze[analyze.index("--dast-work-root") + 1] == str(Path("/workspace/data/dast-work"))
    assert analyze[analyze.index("--preflight-report") + 1] == str(
        Path("/workspace/data/preflight/preflight-npm.json")
    )
    # The store's small default fills before a Network Volume does.
    assert analyze[analyze.index("--artifact-store-quota-bytes") + 1] == "64424509440"


@pytest.mark.parametrize(
    "environ",
    [
        {"HYENA_POD_ATTESTATION": "/workspace/att.json"},
        {"HYENA_POD_DAST_MAX_RUNS": "10"},
    ],
)
def test_evidence_and_run_budget_are_all_or_nothing(environ: dict[str, str]) -> None:
    with pytest.raises(pod.PodConfigError, match="HYENA_POD_DAST_MAX_RUNS"):
        _config(**_GCP, **environ)


def test_an_attestation_without_a_route_to_the_vm_is_refused() -> None:
    """The attestation describes a machine this Pod would have no way to reach."""

    with pytest.raises(pod.PodConfigError, match="route"):
        _config(HYENA_POD_ATTESTATION="/workspace/att.json", HYENA_POD_DAST_MAX_RUNS="10")


def test_a_pod_without_the_dast_flags_still_starts_and_runs_no_sandbox() -> None:
    config = _config()

    assert config.dast_enabled is False
    analyze = {daemon.name: daemon for daemon in pod.daemons(config)}["analyze"].command
    assert "--attestation" not in analyze


def test_the_preflight_runs_per_ecosystem_through_the_ssh_alias() -> None:
    """Both runtimes, because the queue decides which ecosystem arrives next."""

    config = _config(
        **_GCP,
        HYENA_POD_ATTESTATION="/workspace/att.json",
        HYENA_POD_DAST_MAX_RUNS="5",
    )

    npm = pod.preflight_command(config, "npm")
    pypi = pod.preflight_command(config, "pypi")

    assert npm[npm.index("--vm") + 1] == pod.DAST_HOST_ALIAS
    assert npm[npm.index("--ecosystem") + 1] == "npm"
    assert pypi[pypi.index("--json") + 1] == str(
        Path("/workspace/data/preflight/preflight-pypi.json")
    )
    # The pre-flight opens an artifact store of its own, which refuses any other root.
    assert "data" in Path(npm[npm.index("--work-root") + 1]).parts


# --- what the daemons see ---------------------------------------------------------


def test_secret_values_become_files_only_the_app_user_reads(tmp_path: Path) -> None:
    environ = {**_BASE, **_GCP}

    pointers = pod.materialize_secrets(environ, tmp_path / "run-hyena")

    assert set(pointers) == {
        "HYENA_DAST_SSH_IDENTITY",
        "HYENA_DASHBOARD_PASSWORD_FILE",
        "GOOGLE_APPLICATION_CREDENTIALS",
    }
    password = Path(pointers["HYENA_DASHBOARD_PASSWORD_FILE"])
    assert password.read_text(encoding="utf-8") == "correct horse\n"
    identity = Path(pointers["HYENA_DAST_SSH_IDENTITY"]).read_bytes()
    # ssh refuses a key whose last line has no newline; a Windows newline breaks it too.
    assert identity.endswith(b"\n") and b"\r" not in identity
    if os.name == "posix":
        assert password.stat().st_mode & 0o777 == 0o600
        assert (tmp_path / "run-hyena").stat().st_mode & 0o777 == 0o700


def test_the_daemons_never_see_a_secret_value() -> None:
    environ = {**_BASE, **_GCP, "HYENA_LLM_API_KEY": "model-key"}
    config = pod.PodConfig.from_env(environ)
    pointers = {"HYENA_DASHBOARD_PASSWORD_FILE": "/run/hyena/dashboard-password"}

    child = pod.child_environment(environ, config, pointers, Path("/home/hyena"))

    for secret in pod.SECRETS:
        assert secret.source not in child
    assert child["HYENA_DASHBOARD_PASSWORD_FILE"] == "/run/hyena/dashboard-password"
    # The model key is read from the environment by the adapter; it stays.
    assert child["HYENA_LLM_API_KEY"] == "model-key"


def test_the_local_database_is_a_socket_with_no_password() -> None:
    config = _config()

    child = pod.child_environment(_BASE, config, {}, Path("/home/hyena"))

    assert child["DATABASE_URL"] == "postgresql+psycopg://hyena@/hyena?host=/run/postgresql"
    assert ":" not in child["DATABASE_URL"].split("//", 1)[1].split("@", 1)[0]


def test_an_external_database_is_used_as_given() -> None:
    environ = {**_BASE, "DATABASE_URL": "postgresql+psycopg://u:p@db:5432/hyena"}
    config = pod.PodConfig.from_env(environ)

    child = pod.child_environment(environ, config, {}, Path("/home/hyena"))

    assert config.external_database
    assert child["DATABASE_URL"] == environ["DATABASE_URL"]


def test_dast_is_pointed_at_the_ssh_alias_only_when_the_route_exists() -> None:
    routed = pod.child_environment(_GCP, _config(**_GCP), {}, Path("/home/hyena"))
    local = pod.child_environment(_BASE, _config(), {}, Path("/home/hyena"))

    assert routed["HYENA_DAST_TRANSPORT"] == "ssh"
    assert routed["HYENA_DAST_SSH_DESTINATION"] == "hyena@hyena-dast"
    assert routed["HYENA_DAST_VM_LAYOUT"] == "shared"
    assert routed["HYENA_DAST_VM_HOME"] == "/home/hyena"
    assert "HYENA_DAST_TRANSPORT" not in local

    explicit = {**_GCP, "HYENA_DAST_SSH_DESTINATION": "operator@hyena-dast"}
    chosen = pod.child_environment(explicit, _config(**explicit), {}, Path("/home/hyena"))
    assert chosen["HYENA_DAST_SSH_DESTINATION"] == "operator@hyena-dast"


def test_the_ssh_alias_keeps_host_key_checking_strict() -> None:
    text = pod.ssh_config("/run/hyena/dast-identity", Path("/home/hyena/.ssh/known_hosts_x"))

    assert "Host hyena-dast\n" in text
    assert "StrictHostKeyChecking yes" in text
    assert "accept-new" not in text
    assert "StrictHostKeyChecking no" not in text
    assert f"ProxyCommand {pod.IAP_PROXY}" in text
    assert "IdentitiesOnly yes" in text
    assert "ControlMaster auto" in text


# --- Postgres ----------------------------------------------------------------------


def test_postgres_listens_on_no_network_and_trusts_only_the_os_user() -> None:
    init = pod.initdb_command(Path("/workspace/postgres/data"))
    run = pod.postgres_command(Path("/workspace/postgres/data"))

    assert init[init.index("--auth-local") + 1] == "peer"
    assert init[init.index("--auth-host") + 1] == "reject"
    assert "listen_addresses=" in run
    assert "unix_socket_directories=/run/postgresql" in run


# --- the restart policy ----------------------------------------------------------


@dataclass
class _Process:
    pid: int
    code: int | None = None
    terminated: bool = False

    def poll(self) -> int | None:
        return self.code

    def terminate(self) -> None:
        self.terminated = True
        self.code = -15

    def kill(self) -> None:
        self.code = -9

    def wait(self, timeout: float | None = None) -> int:
        if self.code is None:
            raise subprocess.TimeoutExpired("fixture", timeout or 0)
        return self.code


@dataclass
class _Clock:
    now: float = 0.0

    def __call__(self) -> float:
        return self.now


@dataclass
class _Spawner:
    started: list[tuple[str, _Process]] = field(default_factory=list)

    def __call__(self, daemon: pod.Daemon) -> _Process:
        process = _Process(pid=len(self.started) + 1)
        self.started.append((daemon.name, process))
        return process

    def names(self) -> list[str]:
        return [name for name, _ in self.started]


def test_a_daemon_that_keeps_crashing_backs_off() -> None:
    clock, spawner = _Clock(), _Spawner()
    supervisor = pod.Supervisor(spawn=spawner, clock=clock, first_delay=5, max_delay=20)
    supervisor.add(pod.Daemon("analyze", ("hyena-worker", "analyze")))

    supervisor.step()
    starts = [clock.now]
    for _ in range(4):
        spawner.started[-1][1].code = 1
        supervisor.step()  # notices the exit and schedules the restart
        while len(spawner.started) == len(starts):
            clock.now += 1
            supervisor.step()
        starts.append(clock.now)

    gaps = [later - earlier for earlier, later in pairwise(starts)]
    assert gaps == [5, 10, 20, 20]


def test_a_daemon_that_stayed_up_restarts_promptly() -> None:
    clock, spawner = _Clock(), _Spawner()
    supervisor = pod.Supervisor(spawn=spawner, clock=clock, first_delay=5, settle=600)
    supervisor.add(pod.Daemon("dashboard", ("hyena-dashboard-api",)))
    supervisor.step()

    clock.now = 10_000
    spawner.started[-1][1].code = 1
    supervisor.step()
    clock.now += 5
    supervisor.step()

    assert spawner.names() == ["dashboard", "dashboard"]


def test_reap_runs_on_its_cadence_not_back_to_back() -> None:
    clock, spawner = _Clock(), _Spawner()
    supervisor = pod.Supervisor(spawn=spawner, clock=clock)
    supervisor.add(pod.Daemon("reap", ("hyena-worker", "reap"), every_seconds=600))
    supervisor.step()

    spawner.started[-1][1].code = 0
    clock.now = 30
    supervisor.step()
    clock.now = 599
    supervisor.step()
    assert spawner.names() == ["reap"]

    clock.now = 600
    supervisor.step()
    assert spawner.names() == ["reap", "reap"]


def _run_periodic(
    supervisor: pod.Supervisor, spawner: _Spawner, clock: _Clock, code: int, times: int
) -> None:
    """Let a periodic daemon finish with ``code`` that many times."""

    for _ in range(times):
        spawner.started[-1][1].code = code
        clock.now += 900
        supervisor.step()


def test_a_periodic_pass_that_keeps_failing_is_reported() -> None:
    """An export that stops for a day must not be known only to the log."""

    clock, spawner = _Clock(), _Spawner()
    told: list[tuple[str, int, int, bool]] = []
    supervisor = pod.Supervisor(
        spawn=spawner,
        clock=clock,
        on_repeated_failure=lambda *reported: told.append(reported),
        failures_before_alert=3,
    )
    supervisor.add(pod.Daemon("export", ("hyena-worker", "export"), every_seconds=300))
    supervisor.step()

    _run_periodic(supervisor, spawner, clock, 2, 2)
    assert told == []  # two in a row can be a transient bucket error

    _run_periodic(supervisor, spawner, clock, 2, 2)
    # From the third on, every failure is offered; the caller throttles the channel.
    assert told == [("export", 2, 3, True), ("export", 2, 4, True)]


def test_a_pass_that_works_clears_the_count() -> None:
    clock, spawner = _Clock(), _Spawner()
    told: list[tuple[str, int, int, bool]] = []
    supervisor = pod.Supervisor(
        spawn=spawner,
        clock=clock,
        on_repeated_failure=lambda *reported: told.append(reported),
        failures_before_alert=3,
    )
    supervisor.add(pod.Daemon("export", ("hyena-worker", "export"), every_seconds=300))
    supervisor.step()

    _run_periodic(supervisor, spawner, clock, 2, 2)
    _run_periodic(supervisor, spawner, clock, 0, 1)
    _run_periodic(supervisor, spawner, clock, 2, 2)

    assert told == []


def test_a_periodic_pass_that_works_is_never_reported() -> None:
    clock, spawner = _Clock(), _Spawner()
    told: list[tuple[str, int, int, bool]] = []
    supervisor = pod.Supervisor(
        spawn=spawner,
        clock=clock,
        on_repeated_failure=lambda *reported: told.append(reported),
    )
    supervisor.add(pod.Daemon("notify", ("hyena-worker", "notify"), every_seconds=60))
    supervisor.step()

    _run_periodic(supervisor, spawner, clock, 0, 5)

    assert told == []


def _crash(supervisor: pod.Supervisor, spawner: _Spawner, clock: _Clock, after: float) -> None:
    """Let the running daemon exit `after` seconds, then let it be restarted."""

    started = len(spawner.started)
    spawner.started[-1][1].code = 1
    clock.now += after
    supervisor.step()
    while len(spawner.started) == started:
        clock.now += 1
        supervisor.step()


def test_a_role_that_keeps_dying_before_it_settles_is_reported() -> None:
    """An always-on role has no good reason to exit, so every quick exit counts."""

    clock, spawner = _Clock(), _Spawner()
    told: list[tuple[str, int, int, bool]] = []
    supervisor = pod.Supervisor(
        spawn=spawner,
        clock=clock,
        on_repeated_failure=lambda *reported: told.append(reported),
        failures_before_alert=3,
        settle=600,
    )
    supervisor.add(pod.Daemon("analyze-2", ("hyena-worker", "analyze")))
    supervisor.step()

    _crash(supervisor, spawner, clock, after=3)
    _crash(supervisor, spawner, clock, after=3)
    assert told == []

    _crash(supervisor, spawner, clock, after=3)

    assert told == [("analyze-2", 1, 3, False)]


def test_a_role_that_stayed_up_starts_over() -> None:
    clock, spawner = _Clock(), _Spawner()
    told: list[tuple[str, int, int, bool]] = []
    supervisor = pod.Supervisor(
        spawn=spawner,
        clock=clock,
        on_repeated_failure=lambda *reported: told.append(reported),
        failures_before_alert=3,
        settle=600,
    )
    supervisor.add(pod.Daemon("dashboard", ("hyena-dashboard-api",)))
    supervisor.step()

    _crash(supervisor, spawner, clock, after=3)
    _crash(supervisor, spawner, clock, after=3)
    # A restart that held for the settle window says the trouble is over.
    _crash(supervisor, spawner, clock, after=900)
    _crash(supervisor, spawner, clock, after=3)
    _crash(supervisor, spawner, clock, after=3)

    assert told == []


def test_the_message_says_what_stops_while_this_role_is_down() -> None:
    """A role name and an exit code do not say whether to get up now."""

    periodic = pod.daemon_alert_text("export", 2, 3, periodic=True, logs=Path("/workspace/logs"))
    assert "export" in periodic and "3 times in a row" in periodic and "code 2" in periodic
    assert "bucket" in periodic  # what is lost while the export is down
    assert "/workspace/logs/export.log" in periodic.replace("\\", "/")

    crashing = pod.daemon_alert_text("analyze-2", 1, 4, periodic=False, logs=Path("/l"))
    # A numbered worker looks up the same trouble as its unnumbered kind.
    assert "the queue is building up" in crashing
    assert "keeps crashing" in crashing and "repeated failure" not in crashing


def test_an_unknown_role_still_says_something_useful() -> None:
    text = pod.daemon_alert_text("selftest", 1, 3, periodic=True, logs=Path("/l"))

    assert "selftest" in text and "is stuck" in text


def test_stopping_terminates_every_running_daemon() -> None:
    clock, spawner = _Clock(), _Spawner()
    supervisor = pod.Supervisor(spawn=spawner, clock=clock)
    for name in ("analyze", "dashboard"):
        supervisor.add(pod.Daemon(name, (name,)))
    supervisor.step()

    supervisor.stop(grace=0)

    assert all(process.terminated for _, process in spawner.started)


def test_an_analysis_worker_that_lost_its_sandbox_restarts_the_pod() -> None:
    """Restarting only the worker would keep a dead machine's attestation and pre-flight."""

    clock, spawner = _Clock(), _Spawner()
    supervisor = pod.Supervisor(spawn=spawner, clock=clock)
    for name in ("analyze", "analyze-2", "export"):
        supervisor.add(pod.Daemon(name, (name,)))
    supervisor.step()
    assert supervisor.halted is None

    dict(spawner.started)["export"].code = pod.HALTED_EXIT_CODE  # not a worker: ignored
    dict(spawner.started)["analyze-2"].code = pod.HALTED_EXIT_CODE
    supervisor.step()

    assert supervisor.halted == "analyze-2"


def test_automatic_attestation_writes_its_own_file_before_the_preflight() -> None:
    config = _config(**_GCP, HYENA_POD_ATTESTATION_MODE="auto", HYENA_POD_DAST_MAX_RUNS="1400")

    assert config.attestation_auto is True
    assert config.dast_enabled is True
    assert config.attestation == pod.SECRETS_DIR / pod.ATTESTATION_FILE
    command = pod.attest_command(config)
    assert command[1] == str(pod.ATTEST_SCRIPT)
    assert command[command.index("--json") + 1] == str(config.attestation)
    assert command[command.index("--vm") + 1] == pod.DAST_HOST_ALIAS


def test_the_pod_sweeps_sandbox_orphans_on_the_shared_layout() -> None:
    """A replaced Pod's half-started run left DNS INPUT rules that refused the attestation."""

    command = pod.reap_command(
        {
            "HYENA_DAST_VM_HOME": "/home/hyena/",
            "HYENA_DAST_VM_LAYOUT": "shared",
            "HYENA_DAST_SSH_DESTINATION": "hyena@hyena-dast",
        }
    )

    assert command == [
        "ssh",
        "-o",
        "BatchMode=yes",
        "hyena@hyena-dast",
        "bash /home/hyena/dast/npm/sandbox/reap-orphans.sh",
    ]
    flat = pod.reap_command({"HYENA_DAST_VM_HOME": "/home/ubuntu", "HYENA_DAST_VM_LAYOUT": "flat"})
    assert flat[-1] == "bash /home/ubuntu/dast-npm-fresh/sandbox/reap-orphans.sh"


def test_a_failed_sweep_does_not_stop_the_attestation(monkeypatch: pytest.MonkeyPatch) -> None:
    config = _config(**_GCP, HYENA_POD_ATTESTATION_MODE="auto", HYENA_POD_DAST_MAX_RUNS="1400")
    calls: list[list[str]] = []

    def fake_run(command, *, user, **kwargs):
        calls.append(list(command))
        if command[0] == "ssh":
            raise subprocess.CalledProcessError(255, command)

    monkeypatch.setattr(pod, "_run", fake_run)
    monkeypatch.setattr(pod, "_record_sandbox_identity", lambda *_: None)
    monkeypatch.setattr(pod, "alert_once_an_hour", lambda *_: None)
    pod._run_attestation(config, {"HYENA_DAST_VM_LAYOUT": "shared"})

    # The runtime is pushed first, so the sessions and sweeps that follow are this image's.
    assert calls[0] == pod.runtime_sync_command({"HYENA_DAST_VM_LAYOUT": "shared"})
    assert calls[1] == pod.trace_sessions_command({"HYENA_DAST_VM_LAYOUT": "shared"})
    # Both runtimes are swept, and one failing does not stop the other or the attestation.
    assert [call[0] for call in calls[2:4]] == ["ssh", "ssh"]
    assert calls[2][-1].endswith("npm/sandbox/reap-orphans.sh")
    assert calls[3][-1].endswith("PyPI/scripts/reap-orphans.sh")
    assert calls[4] == pod.attest_command(config)


def test_the_trace_slot_sessions_follow_the_pushed_session() -> None:
    """Slots 1..N-1 read copies under /etc/hyena-dast that only provisioning wrote, so
    a session change could reach only some workers."""

    command = pod.trace_sessions_command(
        {
            "HYENA_DAST_VM_HOME": "/home/hyena",
            "HYENA_DAST_VM_LAYOUT": "shared",
            "HYENA_DAST_SSH_DESTINATION": "hyena@hyena-dast",
        }
    )

    assert command[:4] == ["ssh", "-o", "BatchMode=yes", "hyena@hyena-dast"]
    remote = command[4]
    assert "/home/hyena/dast/npm/../scripts/configure_runsc_trace.py" in remote
    # The base runtime's own session path, so daemon.json is left as it was.
    assert "--session /home/hyena/dast/npm/sandbox/session.json" in remote
    # The machine's slot table decides the count.
    assert "/etc/hyena-dast/trace-slots" in remote
    assert remote.endswith('[ "$out" = unchanged ] || sudo -n systemctl reload docker')


def test_a_failed_session_rewrite_warns_but_attests(monkeypatch: pytest.MonkeyPatch) -> None:
    config = _config(**_GCP, HYENA_POD_ATTESTATION_MODE="auto", HYENA_POD_DAST_MAX_RUNS="1400")
    calls: list[list[str]] = []
    alerts: list[str] = []

    def fake_run(command, *, user, **kwargs):
        calls.append(list(command))
        if "configure_runsc_trace.py" in command[-1]:
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(pod, "_run", fake_run)
    monkeypatch.setattr(pod, "_record_sandbox_identity", lambda *_: None)
    monkeypatch.setattr(pod, "alert_once_an_hour", lambda _config, key, _text: alerts.append(key))
    pod._run_attestation(config, {})

    assert alerts == ["trace-sessions"]
    assert calls[-1] == pod.attest_command(config)


def test_the_runtime_is_pushed_from_the_image_before_the_sandbox_is_attested(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A preemption recreates the VM from an image with an older runtime and
    the Pod would analyse on it without a word. The image is the version of
    record, and a sync that fails stops the start rather than attesting blind."""

    config = _config(**_GCP, HYENA_POD_ATTESTATION_MODE="auto", HYENA_POD_DAST_MAX_RUNS="1400")
    command = pod.runtime_sync_command({"HYENA_DAST_SSH_DESTINATION": "hyena@hyena-dast"})
    assert command[1].endswith("scripts/sync_runtime_to_vm.py")
    assert command[2:] == ["--ssh", "hyena@hyena-dast", "--apply"]

    calls: list[list[str]] = []
    alerts: list[str] = []

    def failing_sync(command, *, user, **kwargs):
        calls.append(list(command))
        if command[1].endswith("sync_runtime_to_vm.py"):
            raise subprocess.CalledProcessError(2, command)

    monkeypatch.setattr(pod, "_run", failing_sync)
    monkeypatch.setattr(pod, "alert_once_an_hour", lambda _config, key, _text: alerts.append(key))
    with pytest.raises(subprocess.CalledProcessError):
        pod._run_attestation(config, {})

    assert len(calls) == 1, "nothing was swept or attested after the sync failed"
    assert alerts == ["runtime-sync"]


def test_the_sandbox_guard_runs_only_where_a_restart_attests_again() -> None:
    auto = _config(**_GCP, HYENA_POD_ATTESTATION_MODE="auto", HYENA_POD_DAST_MAX_RUNS="1400")
    names = [daemon.name for daemon in pod.daemons(auto)]
    assert pod.SANDBOX_GUARD in names
    guard = next(d for d in pod.daemons(auto) if d.name == pod.SANDBOX_GUARD)
    assert guard.every_seconds == pod.SANDBOX_GUARD_SECONDS
    assert "hyena_worker.sandbox_guard" in guard.command

    # Without an analysis worker, or without the Pod writing its own attestation, a
    # restart would not attest the new machine, so there is nothing for the guard to do.
    no_dast = _config(**_GCP)
    assert pod.SANDBOX_GUARD not in [daemon.name for daemon in pod.daemons(no_dast)]


def test_a_replaced_sandbox_restarts_the_pod_like_a_halted_worker() -> None:
    clock = [0.0]

    class Exited:
        pid = 1

        def __init__(self, code: int) -> None:
            self.code = code

        def poll(self) -> int:
            return self.code

        def terminate(self) -> None: ...

        def kill(self) -> None: ...

        def wait(self, timeout: float | None = None) -> int:
            return self.code

    supervisor = pod.Supervisor(
        spawn=lambda _daemon: Exited(pod.HALTED_EXIT_CODE), clock=lambda: clock[0]
    )
    supervisor.add(pod.Daemon(pod.SANDBOX_GUARD, ("x",), every_seconds=60.0))
    supervisor.step()
    supervisor.step()

    assert supervisor.halted == pod.SANDBOX_GUARD


def test_automatic_attestation_refuses_a_second_source() -> None:
    with pytest.raises(pod.PodConfigError, match="writes the attestation itself"):
        _config(
            **_GCP,
            HYENA_POD_ATTESTATION_MODE="auto",
            HYENA_POD_ATTESTATION_JSON='{"schema_version": 1}',
            HYENA_POD_DAST_MAX_RUNS="3",
        )
    with pytest.raises(pod.PodConfigError, match="ATTESTATION_MODE"):
        _config(**_GCP, HYENA_POD_ATTESTATION_MODE="manual")


# --- the image and the proxy -----------------------------------------------------


def test_the_pod_image_carries_what_the_entry_point_runs() -> None:
    dockerfile = (REPOSITORY_ROOT / "Dockerfile").read_text(encoding="utf-8")
    pod_stage = dockerfile.split("FROM app AS pod", 1)[1]
    compose = (REPOSITORY_ROOT / "infra/compose.yaml").read_text(encoding="utf-8")
    worker = (REPOSITORY_ROOT / "apps/worker/pyproject.toml").read_text(encoding="utf-8")

    # openssl encrypts the export archive: reports quote attack code and the bucket is
    # read by Google's own abuse detection.
    for package in ("postgresql-16", "google-cloud-cli", "openssh-client", "openssl"):
        assert package in pod_stage
    assert "create_main_cluster = false" in pod_stage
    assert "/usr/local/bin/hyena-iap-proxy" in pod_stage
    assert 'ENTRYPOINT ["hyena-pod"]' in pod_stage
    assert str(pod.POSTGRES_BIN).startswith("/usr/lib/postgresql/16/")
    assert 'hyena-pod = "hyena_worker.pod:main"' in worker
    # The compose roles keep the plain role image, not the Pod entry point.
    assert compose.count("target: app") == compose.count("context: ..")


def test_the_uploading_roles_need_a_destination_and_a_passphrase() -> None:
    """A Pod that uploads nowhere, or uploads in the clear, must not start."""

    with pytest.raises(pod.PodConfigError, match="HYENA_POD_EXPORT_DESTINATION"):
        _config(**_GCP, HYENA_POD_ROLES="analyze export")
    with pytest.raises(pod.PodConfigError, match="HYENA_EXPORT_PASSPHRASE"):
        _config(
            **_GCP,
            HYENA_POD_ROLES="analyze backup",
            HYENA_POD_EXPORT_DESTINATION="gs://example-bucket/run1",
        )


def test_the_queue_dump_runs_on_its_own_cadence_and_hides_the_dsn() -> None:
    """Hourly, and over the socket: the Pod's DATABASE_URL is not pg_dump's to parse.

    An external database's DSN stays in the daemon's environment. On the command line it
    would be readable by every other process on the machine.
    """

    config = _config(
        **_GCP,
        HYENA_POD_ROLES="analyze export backup",
        HYENA_POD_EXPORT_DESTINATION="gs://example-bucket/run1",
        HYENA_EXPORT_PASSPHRASE="a long random value",
    )
    by_name = {daemon.name: daemon for daemon in pod.daemons(config)}

    backup = by_name["backup"]
    assert backup.every_seconds == 3600
    assert backup.command[:2] == ("hyena-worker", "backup")
    assert backup.command[backup.command.index("--backup-socket-dir") + 1] == str(
        pod.POSTGRES_SOCKET_DIR
    )
    assert "--database-url" not in backup.command
    # Both uploading roles read the same secret file and write to the same prefix.
    assert by_name["export"].command[
        by_name["export"].command.index("--export-passphrase-file") + 1
    ] == str(pod.SECRETS_DIR / "export-passphrase")


def test_the_volume_root_is_owned_by_the_app_user(tmp_path: Path, monkeypatch) -> None:
    """The daemons write their state files in the volume root, so they must own it.

    Root-owned, every one of those writes would be a PermissionError -- and quiet: the
    export would keep re-uploading the same report because it could never record that
    it had sent it.
    """

    owned: list[Path] = []
    monkeypatch.setattr(pod, "chown", lambda path, owner: owned.append(Path(path)))
    config = _config(
        **_GCP,
        HYENA_POD_ROLES="analyze",
        HYENA_POD_WORKSPACE=str(tmp_path / "ws"),
        # An external database, so this test stays inside tmp_path: the local-Postgres
        # branch creates and chowns /run/postgresql, which is the machine's, not ours.
        DATABASE_URL="postgresql+psycopg://hyena@db.invalid/hyena",
    )
    account = pod.Account(uid=10001, gid=10001, home=tmp_path / "home")

    pod._prepare_volume(config, account, account)

    assert config.workspace in owned
    assert config.reports in owned


def test_the_host_injected_credential_never_reaches_the_daemons() -> None:
    """The host puts its own API key in the Pod's environment; it is not ours.

    It stays in PID 1's environment, which the `hyena` user cannot read, so this closes
    the easier half: a daemon that parses a collected archive never has the key handed to
    it.
    """

    config = _config(**_GCP, HYENA_POD_ROLES="analyze")
    child = pod.child_environment(
        {
            "RUNPOD_API_KEY": "rpa_do_not_pass_this_on",
            "RUNPOD_POD_ID": "abc123",
            "HYENA_LLM_BASE_URL": "https://model.invalid",
        },
        config,
        {},
        Path("/home/hyena"),
    )

    assert "RUNPOD_API_KEY" not in child
    assert "RUNPOD_POD_ID" not in child
    assert child["HYENA_LLM_BASE_URL"] == "https://model.invalid"


def test_the_viewer_restores_reports_on_its_own_cadence() -> None:
    """A Pod has no way in, so the dashboard's reports arrive from the bucket.

    Slower than the export cadence on purpose: a finished report is in the bucket within
    a quarter hour, and nobody reads a dashboard faster than that.
    """

    config = _config(
        **_GCP,
        HYENA_POD_ROLES="dashboard restore",
        DASHBOARD_PASSWORD_VALUE="a long random value",
        HYENA_POD_EXPORT_DESTINATION="gs://example-bucket/run1",
        HYENA_EXPORT_PASSPHRASE="a long random value",
    )
    by_name = {daemon.name: daemon for daemon in pod.daemons(config)}

    restore = by_name["restore"]
    assert restore.every_seconds == 1800
    assert restore.command[:2] == ("hyena-worker", "restore")
    # The same report tree the analysis worker writes and the exporter reads: a restored
    # report and a locally produced one are the same kind of file.
    assert restore.command[restore.command.index("--reports-root") + 1] == str(config.reports)
    assert restore.command[restore.command.index("--export-passphrase-file") + 1] == str(
        pod.SECRETS_DIR / "export-passphrase"
    )


def test_the_viewer_can_read_a_different_prefix_than_the_pod_writes() -> None:
    """The reports worth showing are usually the cycles that ran somewhere else.

    A Pod exports its own results under one prefix; the dashboard reads the prefix the
    operator uploads finished cycles to.
    """

    config = _config(
        **_GCP,
        HYENA_POD_ROLES="dashboard restore",
        DASHBOARD_PASSWORD_VALUE="a long random value",
        HYENA_POD_EXPORT_DESTINATION="gs://example-bucket/run1",
        HYENA_POD_RESTORE_SOURCE="gs://example-bucket/dashboard",
        HYENA_EXPORT_PASSPHRASE="a long random value",
    )
    restore = {daemon.name: daemon for daemon in pod.daemons(config)}["restore"]

    assert (
        restore.command[restore.command.index("--export-destination") + 1]
        == "gs://example-bucket/dashboard"
    )


def test_restoring_needs_the_same_two_settings_the_uploaders_need() -> None:
    with pytest.raises(pod.PodConfigError, match="HYENA_POD_EXPORT_DESTINATION"):
        _config(
            **_GCP,
            HYENA_POD_ROLES="dashboard restore",
            DASHBOARD_PASSWORD_VALUE="a long random value",
        )


def test_the_passphrase_never_reaches_the_daemons_as_a_value() -> None:
    config = _config(
        **_GCP,
        HYENA_POD_ROLES="analyze export",
        HYENA_POD_EXPORT_DESTINATION="gs://example-bucket/run1",
        HYENA_EXPORT_PASSPHRASE="a long random value",
    )

    child = pod.child_environment(
        {**_BASE, **_GCP, "HYENA_EXPORT_PASSPHRASE": "a long random value"},
        config,
        {"HYENA_EXPORT_PASSPHRASE_FILE": str(pod.SECRETS_DIR / "export-passphrase")},
        Path("/home/hyena"),
    )

    assert "HYENA_EXPORT_PASSPHRASE" not in child
    assert child["HYENA_EXPORT_PASSPHRASE_FILE"].endswith("export-passphrase")


def test_an_attestation_can_arrive_as_an_environment_value() -> None:
    """A Pod has no volume a person can put a file on before it starts.

    Without this there is no way to turn DAST on in a Pod at all: the entry point would
    be asked for a path nothing could have created. The value is materialized into the
    secrets directory like the keys are, and the worker is pointed at that path.
    """

    config = _config(
        **_GCP,
        HYENA_POD_ATTESTATION_JSON='{"schema_version": 1}',
        HYENA_POD_DAST_MAX_RUNS="3",
    )

    assert config.dast_enabled is True
    assert config.attestation == pod.SECRETS_DIR / pod.ATTESTATION_FILE
    analyze = {daemon.name: daemon for daemon in pod.daemons(config)}["analyze"].command
    assert analyze[analyze.index("--attestation") + 1] == str(
        pod.SECRETS_DIR / pod.ATTESTATION_FILE
    )


def test_an_explicit_attestation_path_still_wins() -> None:
    config = _config(
        **_GCP,
        HYENA_POD_ATTESTATION="/workspace/attestations/approved.json",
        HYENA_POD_ATTESTATION_JSON='{"schema_version": 1}',
        HYENA_POD_DAST_MAX_RUNS="3",
    )

    assert config.attestation == Path("/workspace/attestations/approved.json")


def test_the_attestation_is_written_where_the_worker_will_read_it(tmp_path: Path) -> None:
    pointers = pod.materialize_secrets(
        {"HYENA_POD_ATTESTATION_JSON": '{"schema_version": 1}'}, tmp_path
    )

    written = tmp_path / pod.ATTESTATION_FILE
    assert pointers["HYENA_POD_ATTESTATION"] == str(written)
    assert json.loads(written.read_text(encoding="utf-8")) == {"schema_version": 1}


def test_the_startup_selftest_is_off_unless_asked_for() -> None:
    """It writes a report, and a Pod taking real work should not add synthetic ones."""

    assert _config().selftest is False
    assert _config(HYENA_POD_SELFTEST="1").selftest is True
    assert (
        _config(HYENA_POD_SELFTEST="1", HYENA_POD_SELFTEST_TIMEOUT="120").selftest_timeout_seconds
        == 120
    )


def test_the_selftest_uses_the_same_stores_the_worker_was_given() -> None:
    """A check against a copy of the deployment would not be a check."""

    config = _config(HYENA_POD_SELFTEST="1", HYENA_POD_WORKSPACE="/workspace")

    command = pod.selftest_command(config)

    assert command[:2] == ("hyena-worker", "selftest")
    assert command[command.index("--artifact-store") + 1] == str(config.quarantine)
    assert command[command.index("--reports-root") + 1] == str(config.reports)
    assert command[command.index("--selftest-timeout-seconds") + 1] == "600.0"


# --- the route from inside the VPC -----------------------------------------------------


def test_an_analysis_plane_inside_the_vpc_needs_no_key_file() -> None:
    """On a GCE machine the attached service account answers from the metadata server.

    A copied key would be one more secret that outlives the machine, so the internal
    route does not ask for one. The ssh identity is still required: the analysis VM
    authenticates as `hyena` like any other client.
    """

    environ = {key: value for key, value in _GCP.items() if key != "HYENA_GCP_SA_KEY_JSON"}
    config = _config(**environ, HYENA_DAST_ROUTE="internal", HYENA_POD_ROLES="analyze")

    assert config.gcp_route is True
    with pytest.raises(pod.PodConfigError, match="HYENA_GCP_SA_KEY_JSON"):
        _config(**environ, HYENA_POD_ROLES="analyze")


def test_an_unknown_route_is_refused() -> None:
    with pytest.raises(pod.PodConfigError, match="HYENA_DAST_ROUTE"):
        _config(**_GCP, HYENA_DAST_ROUTE="public", HYENA_POD_ROLES="analyze")


# --- several analysis workers ------------------------------------------------------------

_DAST = {
    **_GCP,
    "HYENA_POD_ATTESTATION": "/run/hyena/attestation.json",
    "HYENA_POD_DAST_MAX_RUNS": "1400",
}


def test_one_analysis_worker_is_the_default() -> None:
    config = _config(**_DAST)

    assert [daemon.name for daemon in pod.daemons(config)].count("analyze") == 1
    command = next(daemon for daemon in pod.daemons(config) if daemon.name == "analyze").command
    assert command[command.index("--dast-max-runs") + 1] == "1400"


def test_workers_share_the_queue_and_split_the_approved_runs() -> None:
    config = _config(**_DAST, HYENA_POD_ANALYZE_WORKERS="3", HYENA_POD_ROLES="analyze reap")

    workers = [daemon for daemon in pod.daemons(config) if daemon.name.startswith("analyze")]

    assert [worker.name for worker in workers] == ["analyze", "analyze-2", "analyze-3"]
    shares = {worker.command[worker.command.index("--dast-max-runs") + 1] for worker in workers}
    # Together they never exceed the approval: 3 x 466 = 1398 <= 1400.
    assert shares == {"466"}
    assert all(worker.every_seconds is None for worker in workers)


@pytest.mark.parametrize("count", ["0", "9", "two"])
def test_an_impossible_worker_count_is_refused(count: str) -> None:
    with pytest.raises(pod.PodConfigError):
        _config(HYENA_POD_ANALYZE_WORKERS=count)


def test_a_run_budget_smaller_than_the_worker_count_is_refused() -> None:
    with pytest.raises(pod.PodConfigError, match="at least"):
        _config(**{**_DAST, "HYENA_POD_DAST_MAX_RUNS": "2"}, HYENA_POD_ANALYZE_WORKERS="3")


# --- notifications -----------------------------------------------------------------------

_WEBHOOK = {"HYENA_DISCORD_WEBHOOK_URL": "https://discord.com/api/webhooks/1/fixture"}


def test_notify_needs_the_webhook() -> None:
    with pytest.raises(pod.PodConfigError, match="HYENA_DISCORD_WEBHOOK_URL"):
        pod.PodConfig.from_env({**_BASE, "HYENA_POD_ROLES": "analyze notify"})


def test_notify_reads_reports_on_its_own_cadence_and_the_url_from_a_file() -> None:
    config = pod.PodConfig.from_env(
        {
            **_BASE,
            **_WEBHOOK,
            "HYENA_POD_ROLES": "analyze notify",
            "HYENA_POD_WORKSPACE": "/workspace",
            "HYENA_POD_DASHBOARD_URL": "https://hyena-dashboard.example.run.app",
        }
    )

    [notify] = [daemon for daemon in pod.daemons(config) if daemon.name == "notify"]

    assert notify.every_seconds == 60.0
    command = notify.command
    assert command[:2] == ("hyena-worker", "notify")
    assert command[command.index("--reports-root") + 1] == str(config.reports)
    assert command[command.index("--notify-webhook-file") + 1] == str(
        pod.SECRETS_DIR / "discord-webhook"
    )
    assert (
        command[command.index("--dashboard-url") + 1] == "https://hyena-dashboard.example.run.app"
    )
    assert not any("discord.com" in part for part in command)
    # Asking the registry how many installs a week is on unless a deployment says no.
    assert "--no-download-counts" not in command


def test_a_deployment_can_keep_notify_from_asking_the_registries() -> None:
    config = pod.PodConfig.from_env(
        {
            **_BASE,
            **_WEBHOOK,
            "HYENA_POD_ROLES": "analyze notify",
            "HYENA_POD_WORKSPACE": "/workspace",
            "HYENA_POD_NOTIFY_DOWNLOADS": "0",
        }
    )

    [notify] = [daemon for daemon in pod.daemons(config) if daemon.name == "notify"]

    assert config.notify_downloads is False
    assert "--no-download-counts" in notify.command


def test_the_webhook_is_a_secret_the_daemons_get_only_as_a_file(tmp_path: Path) -> None:
    environ = {**_BASE, **_WEBHOOK, "HYENA_POD_ROLES": "analyze notify"}
    config = pod.PodConfig.from_env(environ)

    pointers = pod.materialize_secrets(environ, tmp_path / "run-hyena")
    child = pod.child_environment(environ, config, pointers, Path("/home/hyena"))

    assert "HYENA_DISCORD_WEBHOOK_URL" not in child
    assert (
        Path(child["HYENA_NOTIFY_WEBHOOK_FILE"])
        .read_text(encoding="utf-8")
        .startswith("https://discord.com/api/webhooks/")
    )


def test_the_dashboard_link_must_be_https() -> None:
    with pytest.raises(pod.PodConfigError, match="https"):
        pod.PodConfig.from_env({**_BASE, "HYENA_POD_DASHBOARD_URL": "http://10.20.30.6:8000"})


def test_prune_runs_on_its_own_cadence_over_this_volume() -> None:
    config = pod.PodConfig.from_env(
        {
            **_BASE,
            **_WEBHOOK,
            "HYENA_POD_ROLES": "analyze prune notify",
            "HYENA_POD_PRUNE_SECONDS": "300",
        }
    )

    [prune] = [daemon for daemon in pod.daemons(config) if daemon.name == "prune"]

    assert prune.every_seconds == 300
    command = list(prune.command)
    assert command[:2] == ["hyena-worker", "prune"]
    assert command[command.index("--artifact-store") + 1] == str(config.quarantine)
    assert command[command.index("--pause-file") + 1] == str(config.pause_file)
    # The boot disk, where the images live, is watched from inside the container.
    assert command[command.index("--system-disk-path") + 1] == "/"
    assert command[command.index("--pypi-relay-cache") + 1] == str(
        config.data / "pypi-relay" / "cache"
    )
    # The notifier is waited on only when this deployment runs one.
    assert "--notify-state" in command
    without = pod.PodConfig.from_env({**_BASE, "HYENA_POD_ROLES": "analyze prune"})
    [bare] = [daemon for daemon in pod.daemons(without) if daemon.name == "prune"]
    assert "--notify-state" not in bare.command


def test_the_dashboard_keeps_its_summary_cache_outside_the_report_tree() -> None:
    environ = {**_BASE, "HYENA_POD_ROLES": "analyze dashboard"}
    config = pod.PodConfig.from_env(environ)

    child = pod.child_environment(environ, config, {}, Path("/home/hyena"))

    cache = Path(child["HYENA_DASHBOARD_SUMMARY_CACHE"])
    assert cache.parent == config.workspace
    assert config.reports not in cache.parents


def test_a_deployment_in_trouble_says_so_once_an_hour(tmp_path: Path) -> None:
    """A failed pre-flight restarts the container over and over; the channel hears once."""

    config = pod.PodConfig.from_env({**_BASE, "HYENA_POD_WORKSPACE": str(tmp_path)})
    webhook = tmp_path / "hook"
    webhook.write_text("https://discord.com/api/webhooks/1/fixture", encoding="utf-8")
    sent: list[str] = []
    clock = [1_000_000.0]

    def send() -> bool:
        return pod.alert_once_an_hour(
            config,
            "preflight",
            "preflight check failed",
            poster=lambda url, text: sent.append(text),
            now=lambda: clock[0],
            webhook_file=webhook,
        )

    assert send() is True
    clock[0] += 600
    assert send() is False
    clock[0] += pod.ALERT_INTERVAL_SECONDS
    assert send() is True
    assert sent == ["preflight check failed", "preflight check failed"]


def test_an_alert_without_a_webhook_is_logged_not_raised(tmp_path: Path) -> None:
    config = pod.PodConfig.from_env({**_BASE, "HYENA_POD_WORKSPACE": str(tmp_path)})

    assert pod.alert_once_an_hour(config, "x", "text", webhook_file=tmp_path / "absent") is False


# --- two Discord channels ----------------------------------------------------------------


def test_operational_alerts_have_their_own_channel_when_one_is_configured() -> None:
    """Disk and stall alerts go apart from verdicts, so neither buries the other."""

    ops = {"HYENA_DISCORD_OPS_WEBHOOK_URL": "https://discord.com/api/webhooks/2/ops"}
    with_ops = pod.PodConfig.from_env(
        {**_BASE, **_WEBHOOK, **ops, "HYENA_POD_ROLES": "analyze notify prune"}
    )
    without = pod.PodConfig.from_env(
        {**_BASE, **_WEBHOOK, "HYENA_POD_ROLES": "analyze notify prune"}
    )

    def daemon(config: pod.PodConfig, name: str) -> tuple[str, ...]:
        return next(d for d in pod.daemons(config) if d.name == name).command

    prune = daemon(with_ops, "prune")
    assert prune[prune.index("--alert-webhook-file") + 1] == str(
        pod.SECRETS_DIR / "discord-ops-webhook"
    )
    notify = daemon(with_ops, "notify")
    assert notify[notify.index("--notify-webhook-file") + 1] == str(
        pod.SECRETS_DIR / "discord-webhook"
    )
    fallback = daemon(without, "prune")
    assert fallback[fallback.index("--alert-webhook-file") + 1] == str(
        pod.SECRETS_DIR / "discord-webhook"
    )


def test_the_ops_webhook_is_a_secret_file_like_the_verdict_one(tmp_path: Path) -> None:
    environ = {
        **_BASE,
        **_WEBHOOK,
        "HYENA_DISCORD_OPS_WEBHOOK_URL": "https://discord.com/api/webhooks/2/ops",
        "HYENA_POD_ROLES": "analyze notify prune",
    }
    config = pod.PodConfig.from_env(environ)

    pointers = pod.materialize_secrets(environ, tmp_path / "run-hyena")
    child = pod.child_environment(environ, config, pointers, Path("/home/hyena"))

    assert (
        (tmp_path / "run-hyena" / "discord-ops-webhook")
        .read_text(encoding="utf-8")
        .startswith("https://discord.com/api/webhooks/2/")
    )
    assert "HYENA_DISCORD_OPS_WEBHOOK_URL" not in child
    assert (
        pod.ops_webhook_file(tmp_path / "run-hyena")
        == tmp_path / "run-hyena" / "discord-ops-webhook"
    )


def test_pod_alerts_fall_back_to_the_verdict_channel(tmp_path: Path) -> None:
    (tmp_path / "discord-webhook").write_text(
        "https://discord.com/api/webhooks/1/x", encoding="utf-8"
    )

    assert pod.ops_webhook_file(tmp_path) == tmp_path / "discord-webhook"


def test_the_collector_shares_the_analysis_workers_store_ceiling() -> None:
    """The collector must not keep the store's default while analysis has the deployment's."""

    config = _config(
        HYENA_POD_ROLES="collect analyze",
        HYENA_COLLECTOR_MODE="artifact-fetch",
        HYENA_COLLECTOR_FETCH_CONFIRM="FETCH_APPROVED",
        HYENA_POD_QUARANTINE_QUOTA_BYTES="26843545600",
    )
    by_name = {daemon.name: daemon for daemon in pod.daemons(config)}

    for role in ("collect", "analyze"):
        command = by_name[role].command
        assert command[command.index("--artifact-store-quota-bytes") + 1] == "26843545600"
    without = _config(
        HYENA_POD_ROLES="collect",
        HYENA_COLLECTOR_MODE="artifact-fetch",
        HYENA_COLLECTOR_FETCH_CONFIRM="FETCH_APPROVED",
    )
    [collect] = pod.daemons(without)
    assert "--artifact-store-quota-bytes" not in collect.command


def test_retention_overrides_reach_prune_and_must_be_positive() -> None:
    config = _config(
        HYENA_POD_ROLES="analyze prune",
        HYENA_POD_RETAIN_FLAGGED_EVIDENCE_HOURS="24",
        HYENA_POD_RETAIN_FLAGGED_ARTIFACT_HOURS="120",
        HYENA_POD_RETAIN_OTHER_ARTIFACT_HOURS="6",
        HYENA_POD_COMPRESS_REPORTS_AFTER_HOURS="3",
    )
    [prune] = [daemon for daemon in pod.daemons(config) if daemon.name == "prune"]
    command = list(prune.command)

    assert command[command.index("--retain-flagged-evidence-hours") + 1] == "24.0"
    assert command[command.index("--retain-flagged-artifact-hours") + 1] == "120.0"
    assert command[command.index("--retain-other-artifact-hours") + 1] == "6.0"
    assert command[command.index("--compress-reports-after-hours") + 1] == "3.0"
    [bare] = [
        daemon
        for daemon in pod.daemons(_config(HYENA_POD_ROLES="analyze prune"))
        if daemon.name == "prune"
    ]
    assert not any(part.startswith(("--retain-", "--compress-")) for part in bare.command)
    with pytest.raises(pod.PodConfigError, match="positive"):
        _config(HYENA_POD_RETAIN_OTHER_ARTIFACT_HOURS="0")
    with pytest.raises(pod.PodConfigError, match="positive"):
        _config(HYENA_POD_COMPRESS_REPORTS_AFTER_HOURS="0")


def test_disk_thresholds_reach_prune_and_must_be_percentages() -> None:
    config = _config(
        HYENA_POD_ROLES="analyze prune",
        HYENA_POD_DISK_WARN_PERCENT="80",
        HYENA_POD_DISK_PAUSE_PERCENT="90",
        HYENA_POD_DISK_RESUME_PERCENT="85",
    )
    [prune] = [daemon for daemon in pod.daemons(config) if daemon.name == "prune"]
    command = list(prune.command)

    assert command[command.index("--disk-warn-percent") + 1] == "80.0"
    assert command[command.index("--disk-pause-percent") + 1] == "90.0"
    assert command[command.index("--disk-resume-percent") + 1] == "85.0"
    [bare] = [
        daemon
        for daemon in pod.daemons(_config(HYENA_POD_ROLES="analyze prune"))
        if daemon.name == "prune"
    ]
    assert not any(part.startswith("--disk-") for part in bare.command)
    for bad in ("0", "100", "nan"):
        with pytest.raises(pod.PodConfigError, match="percent"):
            _config(HYENA_POD_DISK_PAUSE_PERCENT=bad)


def test_the_pod_sweeps_the_pypi_runtime_too() -> None:
    """Its sinkhole's INPUT rules refuse the attestation exactly as the npm sidecar's do."""

    shared = pod.pypi_reap_command(
        {
            "HYENA_DAST_VM_HOME": "/home/hyena/",
            "HYENA_DAST_VM_LAYOUT": "shared",
            "HYENA_DAST_SSH_DESTINATION": "hyena@hyena-dast",
        }
    )

    assert shared == [
        "ssh",
        "-o",
        "BatchMode=yes",
        "hyena@hyena-dast",
        "bash /home/hyena/dast/PyPI/scripts/reap-orphans.sh",
    ]
    flat = pod.pypi_reap_command(
        {"HYENA_DAST_VM_HOME": "/home/ubuntu", "HYENA_DAST_VM_LAYOUT": "flat"}
    )
    assert flat[-1] == "bash /home/ubuntu/dast-pypi-fresh/PyPI/scripts/reap-orphans.sh"


def test_npm_triage_can_be_switched_off_from_the_template() -> None:
    """Going back to the feed-order pick must not need an image rebuild."""

    config = _config(**_COLLECTING, HYENA_POD_NPM_TRIAGE="0")
    poll = next(daemon for daemon in pod.daemons(config) if daemon.name == "poll")
    assert poll.command[-1] == "--npm-feed-order"

    config = _config(**_COLLECTING, HYENA_POD_NPM_ESTABLISHED_RESERVE="8")
    poll = next(daemon for daemon in pod.daemons(config) if daemon.name == "poll")
    assert poll.command[-2:] == ("--npm-established-reserve", "8")

    with pytest.raises(pod.PodConfigError, match="must not be negative"):
        _config(**_COLLECTING, HYENA_POD_NPM_ESTABLISHED_RESERVE="-1")
