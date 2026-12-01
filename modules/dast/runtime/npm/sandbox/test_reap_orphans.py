"""A run that dies without cleaning up must not leave anything behind.

The npm runtime tears its own run down in ``run.sh``'s ``cleanup()``, which only
happens when the shell exits normally. That
can turn out not to be enough: runs killed outright leave
containers and a metrics poller running indefinitely, with
the poller still appending to an ever larger ``resource.json``.

These are the tests of the sweep in sandbox/reap-orphans.sh. What is checked: the sweep
only ever touches this project's own names, only once they are abandoned (too old, or
their run.sh is gone), and never a concurrent run's resources or the PyPI runtime's chains.

docker, sudo and ps are replaced by exported shell functions rather than by
stub files on PATH: nothing here may reach the real docker, because these tests
must not touch whatever containers the machine happens to have. A function
needs no executable bit and no PATH entry, so what is under test is the script
rather than the fixture around it.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

REAPER = Path(__file__).resolve().parent / "reap-orphans.sh"

# The npm runtime is Linux shell and its home is the analysis VM. On this
# Windows host `bash` resolves to WSL, which cannot see the Windows paths the
# test would hand it, so running these here would test the path translation
# rather than the runtime. They run on Linux -- inside the analysis VM, the
# same place the PyPI runtime tests run -- and are skipped, never silently
# passed, anywhere else.
pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("bash") is None,
    reason="npm runtime shell tests run on Linux (analysis VM), not on the Windows host",
)


def _run(script: Path, *args: str, stubs: str, env: dict[str, str] | None = None):
    """Run one runtime script with the given stub functions in place."""

    assignments = "".join(f"export {name}={value!r}\n" for name, value in (env or {}).items())
    argv = " ".join(f"'{argument}'" for argument in args)
    program = f"{stubs}\n{assignments}cd '{script.parent.as_posix()}'\nbash '{script.name}' {argv}"
    return subprocess.run(
        ["bash", "-c", program],
        capture_output=True,
        text=True,
        timeout=120,
    )


def _recent() -> str:
    moment = datetime.now(UTC) - timedelta(minutes=1)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _reaper_stubs(
    containers: str,
    networks: str,
    log: Path,
    *,
    alive: str = "2",
    processes: str = "",
    stdout: str = "",
    prerouting: str = "",
    input_rules: str = "",
) -> str:
    """A docker that answers from a fixture and records every mutating call.

    ``containers`` lines are ``name|created[|started]``: ``docker inspect`` answers a
    StartedAt format from the third field when there is one, as Docker does for a
    container that was created and not yet started. ``alive`` is the run.sh pids that
    are still running; ``processes`` is what ``ps`` lists (``pid args`` lines);
    ``stdout`` maps a pid to where its output goes; ``prerouting`` is what
    ``iptables -t nat -S PREROUTING`` prints; ``input_rules`` is what ``iptables -S
    INPUT`` prints, and every ``iptables -D INPUT`` is recorded.
    """

    return f"""
run_pid_alive() {{ case " {alive} " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }}
export -f run_pid_alive
process_stdout() {{ printf '%s' '{stdout}' | awk -F'|' -v p="$1" '$1 == p {{print $2}}'; }}
export -f process_stdout
kill() {{ echo "kill $*" >> '{log.as_posix()}'; }}
export -f kill
docker() {{
  case "$1 $2" in
    "ps -a")   printf '%s' '{containers}' | cut -d'|' -f1 ;;
    "ps -q")   printf '' ;;
    "inspect -f")
      printf '%s' '{containers}' | awk -F'|' -v n="$4" -v f="$3" \\
        '$1 == n {{ if (f ~ /StartedAt/ && $3 != "") print $3; else print $2 }}' ;;
    "network ls") printf '%s' '{networks}' | cut -d'|' -f1 ;;
    "network inspect")
      # `docker network inspect -f FORMAT NAME` -- one word longer than the
      # container form, so the name is $5 here and $4 above.
      printf '%s' '{networks}' | awk -F'|' -v n="$5" '$1 == n {{print $2}}' ;;
    "network rm") echo "network rm $3" >> '{log.as_posix()}' ;;
    "rm -f")      echo "rm -f $3" >> '{log.as_posix()}' ;;
  esac
  return 0
}}
export -f docker
sudo() {{
  case "$*" in
    *"-S PREROUTING"*) printf '%s' '{prerouting}' ;;
    *"-S INPUT"*)      printf '%s' '{input_rules}' ;;
    *"-D INPUT"*)      echo "sudo $*" >> '{log.as_posix()}' ;;
    *) return 1 ;;
  esac
}}
export -f sudo
ps() {{ printf '%s' '{processes}'; }}
export -f ps
"""


@pytest.fixture
def reaper_environment(tmp_path: Path):
    log = tmp_path / "docker-calls.log"
    containers = (
        # Abandoned by a run that died long ago: every one of these is a
        # name this runtime owns.
        "dast-run-20260827-010101-1|2026-08-27T01:01:01Z\n"
        "dast-dns-20260827-010101-1|2026-08-27T01:01:02Z\n"
        "dast-netsim-20260827-010101-1|2026-08-27T01:01:03Z\n"
        # A concurrent run that started a moment ago.
        f"dast-run-20260830-235959-2|{_recent()}\n"
        # Someone else's container, as old as the abandoned ones.
        "unrelated-service|2026-08-27T01:01:01Z\n"
    )
    networks = "dast-npm-270101011|2026-08-27T01:01:00Z\nbridge|2026-08-27T01:01:00Z\n"
    return _reaper_stubs(containers, networks, log), log


def test_sweep_removes_only_this_runtimes_abandoned_resources(reaper_environment) -> None:
    stubs, log = reaper_environment

    result = _run(REAPER, stubs=stubs)

    assert result.returncode == 0, result.stderr
    removed = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    assert "rm -f dast-run-20260827-010101-1" in removed
    assert "rm -f dast-dns-20260827-010101-1" in removed
    assert "rm -f dast-netsim-20260827-010101-1" in removed
    assert "network rm dast-npm-270101011" in removed
    # A run that is still going, and anything this runtime does not own, are
    # both left alone -- concurrent runs are normal, and a sweep that reached
    # outside its own names would be worse than the leak it fixes.
    assert not any("20260830-235959-2" in line for line in removed)
    assert not any("unrelated-service" in line for line in removed)
    assert not any(line.startswith("network rm bridge") for line in removed)


def test_dry_run_reports_without_removing(reaper_environment) -> None:
    stubs, log = reaper_environment

    result = _run(REAPER, "--dry-run", stubs=stubs)

    assert result.returncode == 0, result.stderr
    assert "dast-run-20260827-010101-1" in result.stdout
    assert "orphan(s) found" in result.stdout
    assert not log.exists()


def test_age_threshold_is_what_decides(reaper_environment) -> None:
    stubs, log = reaper_environment

    # Raise the threshold past the age of everything in the fixture, and keep every
    # owning run.sh alive: nothing is abandoned by either test any more.
    stubs = stubs.replace('case " 2 "', 'case " 1 2 "')
    result = _run(REAPER, stubs=stubs, env={"HYENA_DAST_ORPHAN_AGE_MINUTES": "100000"})

    assert "no orphans older than" in result.stdout
    assert not log.exists()


def test_a_young_run_whose_run_sh_is_gone_is_swept_at_once(tmp_path: Path) -> None:
    """A host restart: a minute-old run whose run.sh is gone must not keep the trace lock."""

    log = tmp_path / "calls.log"
    dead = "20260101-091649-1581766"
    live = "20260101-111320-1630531"
    containers = (
        f"dast-run-{dead}|{_recent()}\ndast-dns-{dead}|{_recent()}\ndast-run-{live}|{_recent()}\n"
    )
    collector = "/home/hyena/dast/npm/sandbox/trace-collector/trace-collector"
    processes = (
        f" 1582193 {collector} --endpoint /tmp/gvisor_events.sock\n"
        f" 1631359 {collector} --endpoint /tmp/gvisor_events.sock\n"
        f" 1582241 tcpdump -i br-a -w /home/hyena/dast/npm/logs/{dead}/network.pcap\n"
        f" 1630999 tcpdump -i br-b -w /home/hyena/dast/npm/logs/{live}/network.pcap\n"
    )
    stdout = (
        f"1582193|/home/hyena/dast/npm/logs/{dead}/gvisor-trace.json\n"
        f"1631359|/home/hyena/dast/npm/logs/{live}/gvisor-trace.json\n"
    )
    stubs = _reaper_stubs(containers, "", log, alive="1630531", processes=processes, stdout=stdout)

    result = _run(REAPER, stubs=stubs)

    assert result.returncode == 0, result.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert f"rm -f dast-run-{dead}" in calls
    assert f"rm -f dast-dns-{dead}" in calls
    assert "kill 1582193" in calls  # the collector holding the trace lock
    assert "kill 1582241" in calls  # its packet capture
    # The live run keeps everything it has.
    assert not any(live in line or "1631359" in line or "1630999" in line for line in calls)


def test_a_collector_not_writing_to_a_run_log_is_left_alone(tmp_path: Path) -> None:
    log = tmp_path / "calls.log"
    processes = " 4242 /usr/local/bin/dast-trace-collector --endpoint /tmp/gvisor_events.sock\n"
    stdout = "4242|/srv/pypi/work/analyses/x/logs/gvisor-trace.json\n"
    stubs = _reaper_stubs("", "", log, alive="", processes=processes, stdout=stdout)

    result = _run(REAPER, stubs=stubs)

    assert result.returncode == 0, result.stderr
    assert not log.exists() or "kill 4242" not in log.read_text(encoding="utf-8")


def test_a_live_runs_container_created_but_not_yet_started_is_kept(tmp_path: Path) -> None:
    """Several workers: a concurrent sweep removed live sandboxes.

    Between `docker create` and `docker start` Docker reports StartedAt as
    0001-01-01, and the age test read that as two thousand years old.
    """

    log = tmp_path / "calls.log"
    live = "20260101-000411-115625"
    containers = (
        f"dast-netsim-{live}|{_recent()}\n"
        f"dast-dns-{live}|{_recent()}\n"
        f"dast-run-{live}|{_recent()}|0001-01-01T00:00:00Z\n"
    )
    stubs = _reaper_stubs(containers, "", log, alive="115625")

    result = _run(REAPER, stubs=stubs)

    assert result.returncode == 0, result.stderr
    assert not log.exists() or f"rm -f dast-run-{live}" not in log.read_text(encoding="utf-8")
    assert "orphan container" not in result.stdout


def test_a_sinkhole_chain_is_kept_while_its_runs_network_exists(tmp_path: Path) -> None:
    """The chains go in before the sandbox exists; no running container holds the address yet.

    Tearing them down removed both the DNAT to the sinkhole and the run's egress DROP.
    """

    log = tmp_path / "calls.log"
    networks = f"dast-npm-000411115625|{_recent()}\n"
    prerouting = "-A PREROUTING -s 10.86.3.3/32 -j DAST_SH_000411115625\n"
    stubs = _reaper_stubs("", networks, log, alive="", prerouting=prerouting)

    result = _run(REAPER, stubs=stubs)

    assert result.returncode == 0, result.stderr
    assert "orphan sinkhole chain" not in result.stdout


def test_a_sinkhole_chain_without_a_network_or_a_container_is_swept(tmp_path: Path) -> None:
    log = tmp_path / "calls.log"
    prerouting = "-A PREROUTING -s 10.86.7.3/32 -j DAST_SH_130912095223\n"
    stubs = _reaper_stubs("", "bridge|2026-08-27T01:01:00Z\n", log, alive="", prerouting=prerouting)

    result = _run(REAPER, "--dry-run", stubs=stubs)

    assert result.returncode == 0, result.stderr
    assert "orphan sinkhole chain: DAST_SH_130912095223 (source 10.86.7.3" in result.stdout


def _dns_rule(run: str, subnet: str, protocol: str) -> str:
    return (
        f"-A INPUT -s {subnet}.0/24 -d {subnet}.1/32 -p {protocol} -m {protocol} --dport 53 "
        f"-m comment --comment hyena-dns-dast-dns-{run} -j ACCEPT"
    )


def test_a_dead_runs_dns_rules_are_swept_and_a_live_runs_kept(tmp_path: Path) -> None:
    """A pod replaced mid-run left these, and attestation refused the VM."""

    log = tmp_path / "calls.log"
    dead = "20260101-003713-708172"
    live = "20260101-004433-717304"
    input_rules = (
        "-P INPUT DROP\n"
        f"{_dns_rule(dead, '10.86.3', 'tcp')}\n"
        f"{_dns_rule(dead, '10.86.3', 'udp')}\n"
        f"{_dns_rule(live, '10.86.4', 'udp')}\n"
        "-A INPUT -i lo -j ACCEPT\n"
        "-A INPUT -s 35.235.240.0/20 -p tcp -m tcp --dport 22 -j ACCEPT\n"
    )
    stubs = _reaper_stubs("", "", log, alive="717304", input_rules=input_rules)

    result = _run(REAPER, stubs=stubs)

    assert result.returncode == 0, result.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls == [
        f"sudo -n iptables -w 10 {_dns_rule(dead, '10.86.3', 'tcp').replace('-A', '-D', 1)}",
        f"sudo -n iptables -w 10 {_dns_rule(dead, '10.86.3', 'udp').replace('-A', '-D', 1)}",
    ]
    assert "2 orphan(s) removed" in result.stdout


def test_dns_rules_dry_run_only_reports(tmp_path: Path) -> None:
    log = tmp_path / "calls.log"
    dead = "20260101-174101-5501"
    input_rules = f"{_dns_rule(dead, '10.86.9', 'udp')}\n"
    stubs = _reaper_stubs("", "", log, alive="", input_rules=input_rules)

    result = _run(REAPER, "--dry-run", stubs=stubs)

    assert result.returncode == 0, result.stderr
    assert f"orphan dns rule: run {dead} is gone" in result.stdout
    assert not log.exists()


def test_registry_front_rule_and_process_are_swept_only_for_dead_run(tmp_path: Path) -> None:
    log = tmp_path / "calls.log"
    dead = "20260101-010101-111"
    live = "20260101-010102-222"
    def rule(run: str, ip: str) -> str:
        return (
            f"-A INPUT -s {ip}/32 -d 10.86.1.1/32 -p tcp -m tcp --dport 8443 "
            f"-m comment --comment hyena-npm-front-{run} -j ACCEPT"
        )
    input_rules = f"{rule(dead, '10.86.1.2')}\n{rule(live, '10.86.1.3')}\n"
    processes = " 333 python3 - --hyena-npm-registry-front 10.86.1.1 8443\n 444 python3 - --hyena-npm-registry-front 10.86.1.1 8443\n"
    stdout = f"333|/tmp/dast/npm/logs/{dead}/registry-front.jsonl\n444|/tmp/dast/npm/logs/{live}/registry-front.jsonl\n"
    stubs = _reaper_stubs("", "", log, alive="222", processes=processes, stdout=stdout, input_rules=input_rules)

    result = _run(REAPER, stubs=stubs)

    assert result.returncode == 0, result.stderr
    calls = log.read_text(encoding="utf-8").splitlines()
    assert f"sudo -n iptables -w 10 {rule(dead, '10.86.1.2').replace('-A', '-D', 1)}" in calls
    assert "kill 333" in calls
    assert not any(live in call or "kill 444" in call for call in calls)


# --- the npm sweep must not touch the PyPI runtime's chains -------------------------


def test_the_npm_sweep_leaves_the_pypi_sinkhole_alone() -> None:
    """Both runtimes name their chain `DAST_SH_<suffix>`, and neither keep-test held one.

    A PyPI chain's suffix comes from its analysis id, so no `dast-npm-<suffix>` network
    exists for it, and its PREROUTING source is the sandbox subnet rather than one
    container address, so it never matched a live container IP either. Every npm run
    therefore tore down any PyPI analysis in progress -- and left the PyPI INPUT
    rules, which this sweep does not know about, for the attestation to refuse.
    """

    log = tmp = None
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        log = tmp / "calls.log"
        prerouting = (
            "-A PREROUTING -s 10.87.5.0/24 -j DAST_SH_A1B2C3D4\n"
            "-A PREROUTING -s 10.88.3.2/32 -j DAST_SH_41207\n"
        )
        stubs = _reaper_stubs("", "", log, prerouting=prerouting)
        # The npm chain's own network is gone, so it is swept; the PyPI one must not be.
        result = _run(REAPER, "--dry-run", stubs=stubs)

        assert result.returncode == 0, result.stderr
        assert "DAST_SH_41207" in result.stdout
        assert "DAST_SH_A1B2C3D4" not in result.stdout

