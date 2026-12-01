"""A run that dies without cleaning up must not leave anything behind.

The npm runtime tears its own run down in ``run.sh``'s ``cleanup()``, which only
happens when the shell exits normally. That
is not enough: runs killed outright leave
containers and a metrics poller running, with
the poller still appending to an ever larger ``resource.json``.

These tests cover the three brakes for that: the poller ends itself, the
run sweeps abandoned resources before it starts, and the sweep only ever touches
this project's own names and only once they are old enough to be abandoned.

docker, sudo and ps are replaced by exported shell functions rather than by
stub files on PATH: nothing here may reach the real docker, because these tests
must not touch whatever containers the machine happens to have. A function
needs no executable bit and no PATH entry, so what is under test is the script
rather than the fixture around it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
NPM_RUNTIME = REPOSITORY_ROOT / "modules" / "dast" / "runtime" / "npm"
REAPER = NPM_RUNTIME / "sandbox" / "reap-orphans.sh"
METRICS = NPM_RUNTIME / "collectors" / "resource-metrics.sh"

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


def _metrics_stubs(counter: Path, samples: int) -> str:
    """A docker stats that reports a live container for the first N reads."""

    return f"""
docker() {{
  local count
  count=$(cat '{counter.as_posix()}' 2>/dev/null || echo 0)
  count=$(( count + 1 ))
  echo "$count" > '{counter.as_posix()}'
  if [ "$count" -le {samples} ]; then
    echo '{{"Name":"c","CPUPerc":"0.00%","MemUsage":"1MiB / 2GiB"}}'
  fi
  return 0
}}
export -f docker
"""


def _lines(path: Path) -> list[str]:
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _wait_for(path: Path, marker: str, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and marker in path.read_text(encoding="utf-8"):
            return
        time.sleep(0.2)
    found = path.read_text(encoding="utf-8") if path.exists() else "<no file>"
    raise AssertionError(f"{marker!r} never appeared in {path}; file held:\n{found}")


def test_poller_stops_itself_when_the_container_goes_away(tmp_path: Path) -> None:
    out = tmp_path / "resource.json"

    _run(
        METRICS,
        "start",
        "c",
        out.as_posix(),
        stubs=_metrics_stubs(tmp_path / "reads", samples=2),
        env={
            "HYENA_DAST_METRICS_MAX_SECONDS": "60",
            "HYENA_DAST_METRICS_GONE_READS": "2",
        },
    )
    _wait_for(out, "container_gone")

    reasons = [json.loads(line).get("reason") for line in _lines(out)]
    assert "container_gone" in reasons
    # The samples taken before it went away are still there: ending early must
    # not cost the observation.
    assert sum(1 for line in _lines(out) if "stats" in json.loads(line)) == 2


def test_poller_stops_itself_on_the_deadline_when_nothing_ever_stops_it(tmp_path: Path) -> None:
    out = tmp_path / "resource.json"

    _run(
        METRICS,
        "start",
        "c",
        out.as_posix(),
        # A container that never appears: the "gone" brake cannot fire, because
        # nothing was ever seen. Only the deadline can end this poller -- which
        # is the case that ran for days.
        stubs=_metrics_stubs(tmp_path / "reads", samples=0),
        env={"HYENA_DAST_METRICS_MAX_SECONDS": "1"},
    )
    _wait_for(out, "deadline_reached")

    assert [json.loads(line)["reason"] for line in _lines(out)] == ["deadline_reached"]


def test_poller_caps_its_output_and_says_that_it_did(tmp_path: Path) -> None:
    out = tmp_path / "resource.json"

    _run(
        METRICS,
        "start",
        "c",
        out.as_posix(),
        stubs=_metrics_stubs(tmp_path / "reads", samples=1000),
        env={"HYENA_DAST_METRICS_MAX_SECONDS": "60", "HYENA_DAST_METRICS_MAX_BYTES": "200"},
    )
    _wait_for(out, "output_cap_reached")

    last = json.loads(_lines(out)[-1])
    assert last["reason"] == "output_cap_reached"
    # A truncated recording is marked as truncated, so it is never read as a
    # complete one.
    assert last["bytes"] >= 200


def test_run_script_cleans_up_on_signals_and_sweeps_before_it_starts() -> None:
    """The trap and the sweep are the parts that cannot be exercised here.

    ``run.sh`` starts real containers, so it cannot run in the test suite at
    all. What is checked is the two lines whose absence caused the leak: an
    EXIT-only trap, and no sweep before the run allocates anything.
    """

    text = (NPM_RUNTIME / "run.sh").read_text(encoding="utf-8")

    trap = next(line for line in text.splitlines() if line.startswith("trap cleanup"))
    assert set(trap.split()[2:]) == {"EXIT", "INT", "TERM", "HUP"}
    assert "./sandbox/reap-orphans.sh" in text
    assert text.index("./sandbox/reap-orphans.sh") < text.index("./sandbox/generate-ca.sh")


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
    """Several workers: a concurrent sweep must not remove live sandboxes.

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


# --- the npm sweep must not touch the PyPI runtime's chains -------------------------

PYPI_RUNTIME = REPOSITORY_ROOT / "modules" / "dast" / "runtime" / "PyPI"
PYPI_REAPER = PYPI_RUNTIME / "scripts" / "reap-orphans.sh"


def test_the_npm_sweep_leaves_the_pypi_sinkhole_alone() -> None:
    """Both runtimes name their chain `DAST_SH_<suffix>`, and neither keep-test held one.

    A PyPI chain's suffix comes from its analysis id, so no `dast-npm-<suffix>` network
    exists for it, and its PREROUTING source is the sandbox subnet rather than one
    container address, so it never matched a live container IP either. Every npm run
    therefore tears down whatever PyPI analysis is going on -- and leaves the PyPI INPUT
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


def _pypi_stubs(
    containers: str,
    networks: str,
    log: Path,
    *,
    running: bool = False,
    prerouting: str = "",
    input_rules: str = "",
) -> str:
    """`containers` lines are `name|image|created`; `networks` are `name|created`."""

    return f"""
analysis_running() {{ return {0 if running else 1}; }}
export -f analysis_running
docker() {{
  case "$1 $2" in
    "ps -a")   printf '%s' '{containers}' | awk -F'|' '{{print $1, $2}}' ;;
    "inspect -f") printf '%s' '{containers}' | awk -F'|' -v n="$4" '$1 == n {{print $3}}' ;;
    # `network ls` has to reflect a removal, the way docker does: the chain sweep keeps a
    # chain whose network still exists, so a fixture that never forgets one never
    # exercises the chain path at all.
    "network ls")
      printf '%s' '{networks}' | cut -d'|' -f1 | while read -r n; do
        [ -z "$n" ] && continue
        grep -qx "$n" '{log.as_posix()}.removed' 2>/dev/null || printf '%s
' "$n"
      done ;;
    "network inspect") printf '%s' '{networks}' | awk -F'|' -v n="$5" '$1 == n {{print $2}}' ;;
    "network rm")
      echo "network rm $3" >> '{log.as_posix()}'
      echo "$3" >> '{log.as_posix()}.removed' ;;
    "rm -f")      echo "rm -f $3" >> '{log.as_posix()}' ;;
  esac
  return 0
}}
export -f docker
sudo() {{
  case "$*" in
    *"-S PREROUTING"*) printf '%s' '{prerouting}' ;;
    # The listing forgets a deleted rule, as iptables does.
    *"-S INPUT"*)
      printf '%s' '{input_rules}' | while IFS= read -r line; do
        grep -qxF -- "$line" '{log.as_posix()}.deleted' 2>/dev/null || printf '%s\n' "$line"
      done ;;
    # iptables refuses to delete a rule that is not there, and so does this stub: a
    # delete rebuilt with the wrong destination (an older `-d 127.0.0.1`)
    # must fail here the way it failed on the machine, not pass as a logged call.
    *"-D INPUT "*)
      all="$*"; rule="-A ${{all#*-D }}"
      if printf '%s' '{input_rules}' | grep -qxF -- "$rule" \
        && ! grep -qxF -- "$rule" '{log.as_posix()}.deleted' 2>/dev/null; then
        echo "sudo $*" >> '{log.as_posix()}'
        echo "$rule" >> '{log.as_posix()}.deleted'
      else
        echo "no such rule: $rule" >> '{log.as_posix()}.refused'
        return 1
      fi ;;
    *"-D "*|*"-F "*|*"-X "*) echo "sudo $*" >> '{log.as_posix()}' ;;
    *) return 1 ;;
  esac
}}
export -f sudo
"""


def _sinkhole_input_rules(prefix: str, destination: str | None = None) -> str:
    """The four rules `sinkhole.py::_input_rules()` opens, as `iptables -S INPUT` lists them.

    The destination is the docker network's gateway (`bind_ip`), not 127.0.0.1.
    """

    address = destination or f"{prefix}.1/32"
    return "".join(
        f"-A INPUT -s {prefix}.0/24 -d {address} -p {proto} -m {proto} --dport {port} -j ACCEPT\n"
        for proto, port in (("tcp", 8443), ("tcp", 443), ("tcp", 80), ("udp", 53))
    )


def _deleted_input_rules(log: Path) -> list[str]:
    lines = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    prefix = "sudo -n iptables -w 10 -D INPUT "
    return [f"-A INPUT {line[len(prefix) :]}" for line in lines if line.startswith(prefix)]


def test_an_idle_machine_loses_every_leftover(tmp_path: Path) -> None:
    """An abandoned container holding four INPUT rules, long past the age threshold."""

    log = tmp_path / "calls.log"
    stubs = _pypi_stubs(
        "dast-615d96394a69|dast-pypi-sandbox:3.12|2026-09-20T14:26:21Z\n"
        "unrelated-service|nginx:1.27|2026-09-20T14:26:21Z\n",
        "dast-sh-86a1d563|2026-09-20T14:26:20Z\nbridge|2026-09-20T14:26:20Z\n",
        log,
        running=False,
        prerouting="-A PREROUTING -s 10.87.0.0/24 -j DAST_SH_86A1D563\n",
        input_rules=_sinkhole_input_rules("10.87.0") + "-A INPUT -i lo -j ACCEPT\n",
    )

    result = _run(PYPI_REAPER, stubs=stubs)

    assert result.returncode == 0, result.stderr
    removed = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    assert "rm -f dast-615d96394a69" in removed
    assert "network rm dast-sh-86a1d563" in removed
    # The chain is gone and so are the four INPUT rules the attestation refuses.
    assert _deleted_input_rules(log) == _sinkhole_input_rules("10.87.0").splitlines()
    assert not Path(f"{log}.refused").exists()
    assert any("-t nat -X DAST_SH_86A1D563" in line for line in removed)
    # Nothing outside this runtime.
    assert not any("unrelated-service" in line for line in removed)
    assert not any("network rm bridge" in line for line in removed)
    assert not any("-i lo" in line for line in removed)


def test_a_running_analysis_keeps_its_own(tmp_path: Path) -> None:
    """With an analysis in progress only what is older than the threshold is swept, and a
    chain whose network still exists is never touched -- the sinkhole installs the chain
    before the container exists.
    """

    log = tmp_path / "calls.log"
    recent = _recent()
    stubs = _pypi_stubs(
        f"dast-aaaaaaaaaaaa|dast-pypi-sandbox:3.12|{recent}\n",
        f"dast-sh-86a1d563|{recent}\n",
        log,
        running=True,
        prerouting="-A PREROUTING -s 10.87.0.0/24 -j DAST_SH_86A1D563\n",
        input_rules=_sinkhole_input_rules("10.87.0"),
    )

    result = _run(PYPI_REAPER, stubs=stubs)

    assert result.returncode == 0, result.stderr
    assert "no PyPI orphans" in result.stdout
    assert not log.exists()


def test_the_pypi_sweep_reports_without_removing(tmp_path: Path) -> None:
    log = tmp_path / "calls.log"
    stubs = _pypi_stubs(
        "dast-615d96394a69|dast-pypi-sandbox:3.12|2026-09-20T14:26:21Z\n", "", log, running=False
    )

    result = _run(PYPI_REAPER, "--dry-run", stubs=stubs)

    assert result.returncode == 0, result.stderr
    assert "dast-615d96394a69" in result.stdout
    assert "orphan(s) found" in result.stdout
    assert not log.exists()


def test_rules_whose_chain_is_already_gone_are_swept_as_listed(tmp_path: Path) -> None:
    """When the chain and the network are already gone, the four gateway rules would
    be left for the attestation to refuse.
    Nothing but the listing says which subnet they were for.
    """

    log = tmp_path / "calls.log"
    npm_rule = "-A INPUT -s 10.86.0.0/24 -d 10.86.0.1/32 -p tcp -m tcp --dport 80 -j ACCEPT\n"
    other_port = "-A INPUT -s 10.87.3.0/24 -d 10.87.3.1/32 -p tcp -m tcp --dport 22 -j ACCEPT\n"
    iap = "-A INPUT -s 35.235.240.0/20 -p tcp -m tcp --dport 22 -j ACCEPT\n"
    stubs = _pypi_stubs(
        "",
        "",
        log,
        running=False,
        input_rules=_sinkhole_input_rules("10.87.0") + npm_rule + other_port + iap,
    )

    result = _run(PYPI_REAPER, stubs=stubs)

    assert result.returncode == 0, result.stderr
    assert _deleted_input_rules(log) == _sinkhole_input_rules("10.87.0").splitlines()
    assert not Path(f"{log}.refused").exists()
    assert "4 orphan(s) removed" in result.stdout


def test_rules_from_before_the_gateway_address_are_still_swept(tmp_path: Path) -> None:
    """Rules opened to 127.0.0.1 (the sinkhole in older versions) are this runtime's too."""

    log = tmp_path / "calls.log"
    legacy = _sinkhole_input_rules("10.87.1", destination="127.0.0.1/32")
    stubs = _pypi_stubs(
        "",
        "",
        log,
        running=False,
        prerouting="-A PREROUTING -s 10.87.1.0/24 -j DAST_SH_0A0B0C0D\n",
        input_rules=legacy,
    )

    result = _run(PYPI_REAPER, stubs=stubs)

    assert result.returncode == 0, result.stderr
    assert _deleted_input_rules(log) == legacy.splitlines()
    assert not Path(f"{log}.refused").exists()


def test_a_running_analysis_keeps_rules_whose_chain_is_gone(tmp_path: Path) -> None:
    """Without the chain nothing ties a rule to a run, so while an analysis is in progress
    the rule may be that analysis's own and is left for an idle sweep.
    """

    log = tmp_path / "calls.log"
    stubs = _pypi_stubs("", "", log, running=True, input_rules=_sinkhole_input_rules("10.87.0"))

    result = _run(PYPI_REAPER, stubs=stubs)

    assert result.returncode == 0, result.stderr
    assert "no PyPI orphans" in result.stdout
    assert not log.exists()
