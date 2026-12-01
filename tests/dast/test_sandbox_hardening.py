from __future__ import annotations

import re
import shlex
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest
from hyena_dast import npm_adapter

from modules.dast.runtime.PyPI.backend.app import static_scan

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


def test_npm_adapter_wraps_the_runtime_in_a_process_tree_timeout(
    tmp_path: Path,
    monkeypatch,
) -> None:
    captured: dict[str, Any] = {}

    class FakeProcess:
        pid = 123
        returncode = 0

        def communicate(self, timeout):
            captured["timeout"] = timeout
            return "", ""

    def fake_popen(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(npm_adapter.subprocess, "Popen", fake_popen)

    npm_adapter.run_npm_analysis(tmp_path, "/samples/fixture.tgz", tmp_path, 37)

    assert captured["command"] == ["bash", "run.sh", "/samples/fixture.tgz"]
    assert captured["kwargs"]["start_new_session"] is True
    assert captured["timeout"] == 37


def test_npm_adapter_terminates_the_process_group_after_timeout(
    tmp_path: Path,
    monkeypatch,
) -> None:
    signals: list[tuple[int, int]] = []

    class FakeProcess:
        pid = 456
        returncode = 143
        calls = 0

        def communicate(self, timeout):
            self.calls += 1
            if self.calls == 1:
                raise npm_adapter.subprocess.TimeoutExpired(["bash", "run.sh"], timeout)
            return "partial", "terminated"

    monkeypatch.setattr(npm_adapter.subprocess, "Popen", lambda *args, **kwargs: FakeProcess())
    monkeypatch.setattr(
        npm_adapter.os,
        "killpg",
        lambda pid, sig: signals.append((pid, sig)),
        raising=False,
    )

    result = npm_adapter.run_npm_analysis(tmp_path, "/samples/fixture.tgz", tmp_path, 1)

    assert signals == [(456, npm_adapter.signal.SIGTERM)]
    assert result.returncode == 143
    assert "timed out after 1s" in result.stderr


def test_npm_target_and_sidecars_are_hardened_and_registry_is_sinkholed() -> None:
    run_script = (REPOSITORY_ROOT / "modules/dast/runtime/npm/run.sh").read_text()
    dns_dockerfile = (
        REPOSITORY_ROOT / "modules/dast/runtime/npm/sandbox/dnsmasq/Dockerfile"
    ).read_text()
    nat_script = (
        REPOSITORY_ROOT / "modules/dast/runtime/npm/sandbox/dast-sinkhole-nat.sh"
    ).read_text()
    entrypoint = (REPOSITORY_ROOT / "modules/dast/runtime/npm/sandbox/entrypoint.sh").read_text()

    for expected in (
        "--cap-drop=ALL",
        "no-new-privileges=true",
        "--user 1000:1000",
        "--ulimit nofile=",
        "--ulimit fsize=",
        # The size is a variable now (CONTAINER_APP_TMPFS_SIZE, default 1g) so a
        # disk-bomb payload can be bounded per run; what matters here is that /app
        # is still a sized tmpfs rather than unbounded.
        "size=${CONTAINER_APP_TMPFS_SIZE}",
    ):
        assert expected in run_script
    assert (
        "--cap-add=NET_BIND_SERVICE"
        in (REPOSITORY_ROOT / "modules/dast/runtime/npm/collectors/dns-log.sh").read_text()
    )
    assert "--server=/registry.npmjs.org" not in dns_dockerfile
    assert "--server=1.1.1.1" not in dns_dockerfile
    dns_entrypoint = (
        REPOSITORY_ROOT / "modules/dast/runtime/npm/sandbox/dnsmasq/entrypoint.sh"
    ).read_text()
    assert "--server=" not in dns_entrypoint
    assert "--ipset=" not in dns_entrypoint
    assert "allowed-registry" not in nat_script
    # -w keeps a concurrent run from failing on the xtables lock; the rule itself is
    # what this asserts.
    assert 'iptables -w 10 -A "$EGRESS_CHAIN" -j DROP' in nat_script
    assert 'iptables -w 10 -I FORWARD -s "$CONTAINER_IP" -j "$EGRESS_CHAIN"' in nat_script
    assert 'NETWORK="dast-npm-${SUFFIX}"' in run_script
    assert not (REPOSITORY_ROOT / "modules/dast/runtime/npm/sandbox/resolv.conf").exists()
    assert "registry package specs and non-tar inputs are disabled" in entrypoint
    # npm installs only a local sample, only through this run's registry front, and only
    # when run.sh handed the container one -- never from a spec, never from the internet.
    npm_installs = [
        line
        for line in entrypoint.splitlines()
        if "npm install" in line and not line.lstrip().startswith("#")
    ]
    assert len(npm_installs) == 1
    assert '--registry="$HYENA_NPM_REGISTRY" "$archive"' in npm_installs[0]
    assert 'if [ -n "${HYENA_NPM_REGISTRY:-}" ] && [ ! -d /mirror ]; then' in entrypoint
    assert 'REGISTRY_ENV=(-e "HYENA_NPM_REGISTRY=http://${GATEWAY}:8443/")' in run_script
    # The token stays on the host; the container is given the front's address only.
    assert "NPM_REGISTRY_RELAY_TOKEN" not in entrypoint
    assert "unset NPM_REGISTRY_RELAY_TOKEN" in run_script
    assert "for phase in preinstall install postinstall" in entrypoint
    assert "npm run" not in entrypoint
    assert '/bin/sh -c "$lifecycle_script"' in entrypoint


def test_npm_registry_front_stop_is_safe_to_call_twice(tmp_path: Path) -> None:
    """run.sh stops the front after the install and again in cleanup. The second call
    finds no rule; under `set -e` a failure there ended every relayed run with exit 1."""

    npm = REPOSITORY_ROOT / "modules/dast/runtime/npm"
    run_script = (npm / "run.sh").read_text()
    assert (
        '[ -n "$REGISTRY_FRONT_TRIED" ] && { ./collectors/registry-front.sh stop '
        '"$RUN_ID" "$REGISTRY_FRONT_PID" "$CONTAINER_IP" "$GATEWAY" 2>/dev/null || true; }'
    ) in run_script
    # A Windows orchestrator's stdin ends the token with CR LF.
    assert "NPM_REGISTRY_RELAY_TOKEN=\"${NPM_REGISTRY_RELAY_TOKEN%$'\\r'}\"" in run_script

    bash = shutil.which("bash")
    if bash is None or sys.platform == "win32":
        pytest.skip("needs a POSIX bash")
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "sudo").write_text("#!/bin/sh\nexit 0\n")
    (fake_bin / "sudo").chmod(0o755)
    result = subprocess.run(
        [bash, str(npm / "collectors/registry-front.sh"), "stop", "20260930-000000-1", ""],
        env={"PATH": f"{fake_bin}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def test_pypi_target_command_declares_caps_privileges_and_ulimits() -> None:
    sandbox = (REPOSITORY_ROOT / "modules/dast/runtime/PyPI/backend/app/sandbox.py").read_text()

    for expected in (
        '"--cap-drop", "ALL"',
        '"--security-opt", "no-new-privileges=true"',
        '"--ulimit", "nofile=1024:2048"',
        '"--ulimit", "fsize=1073741824:1073741824"',
    ):
        assert expected in sandbox
    assert "sinkhole-resolv.conf" in sandbox

    sinkhole = (REPOSITORY_ROOT / "modules/dast/runtime/PyPI/backend/app/sinkhole.py").read_text()
    assert 'return f"br-{network_id[:12]}"' in sinkhole

    package_runtime = (
        REPOSITORY_ROOT / "modules/dast/runtime/PyPI/backend/app/package.py"
    ).read_text()
    assert 'interface=("any" if sinkhole and sinkhole.active else "docker0")' in package_runtime
    install_command = package_runtime[package_runtime.index("def sandbox_install_command") :][:1200]
    pip_sources = package_runtime[package_runtime.index("def sandbox_pip_sources") :][:800]
    # Offline install is what these enforce: without registry egress pip reads /workspace only,
    # and an uploaded artifact is installed without its dependency closure (none is there).
    assert 'return ["--no-index", "--find-links", "/workspace"]' in pip_sources
    assert (
        "no_deps = bool(local_artifact) and not registry_reachable(effective_network, relay_active)"
        in package_runtime
    )
    assert '*(["--no-deps"] if no_deps else [])' in install_command
    # A cache write inside the read-only sandbox root fails the install outright, which
    # is how sdist packages were being recorded as install failures.
    assert '"--no-cache-dir"' in install_command
    # One long-lived container per analysis now carries every stage, so teardown happens
    # once in stop_sandbox_container rather than per stage. It still has to be a forced
    # removal: killing the client that started a stage never stops the container.
    assert "container_name" in package_runtime
    sandbox_runtime = (
        REPOSITORY_ROOT / "modules/dast/runtime/PyPI/backend/app/sandbox.py"
    ).read_text()
    assert "def stop_sandbox_container(" in sandbox_runtime
    assert '["docker", "rm", "-f", container_name]' in sandbox_runtime


def test_pypi_static_scan_rejects_zip_path_escape(tmp_path: Path) -> None:
    archive = tmp_path / "synthetic.whl"
    with zipfile.ZipFile(archive, "w") as fixture:
        fixture.writestr("../../outside.txt", "synthetic")

    with pytest.raises(ValueError, match="escapes extraction directory"):
        static_scan.extract_source_tree(archive, tmp_path / "extracted")

    assert not (tmp_path.parent / "outside.txt").exists()


def test_vm_lockdown_blocks_host_ipv6_and_forwarded_external_traffic() -> None:
    lockdown = (REPOSITORY_ROOT / "modules/dast/runtime/vm/egress-lockdown.sh").read_text()

    assert 'iptables -A "$output_chain" -j DROP' in lockdown
    assert 'iptables -A "$docker_chain" -j DROP' in lockdown
    assert "iptables -A \"$docker_chain\" -i 'br+' -o 'br+' -j RETURN" in lockdown
    assert 'iptables -A "$docker_chain" -i docker0 -o docker0 -j RETURN' in lockdown
    assert 'iptables -A "$docker_chain" -d 172.30.0.0/24 -j RETURN' not in lockdown
    assert 'iptables -A "$docker_chain" -d 172.16.0.0/12 -j RETURN' not in lockdown
    assert 'iptables -A "$output_chain" -d 172.16.0.0/12 -j RETURN' not in lockdown
    assert 'ip6tables -A "$output_chain" -j DROP' in lockdown
    assert "MANAGEMENT_CIDR is required" in lockdown


def test_npm_setup_refreshes_trace_runtime_path_on_every_run() -> None:
    setup = (REPOSITORY_ROOT / "modules/dast/runtime/npm/setup.sh").read_text()

    # The runtime is shared with PyPI and registered by merging into daemon.json
    # (upstream change). The session path is re-applied on every run, so a
    # relocated checkout cannot leave Docker pointing at an old tree.
    assert "configure_runsc_trace.py --session" in setup
    assert '"$(pwd)/sandbox/session.json"' in setup
    # runsc-trace is re-registered every run. Plain runsc (the untraced fallback)
    # may be skipped once present -- it carries no session path to go stale.
    assert "runsc-trace runtime already registered" not in setup
    assert "chmod +x run.sh analyze.sh collectors/*.sh sandbox/*.sh" in setup


def test_pypi_capabilities_are_granted_again_after_every_package_upgrade() -> None:
    # unattended-upgrades can replace python3.12, and the file capability goes with
    # the old binary, and the PyPI sinkhole could no longer bind 53/80/443.
    scripts = REPOSITORY_ROOT / "modules/dast/runtime/PyPI/scripts"
    setup = (scripts / "setup_ubuntu.sh").read_text()
    reapply = (scripts / "reapply_capabilities.sh").read_text()

    assert 'reapply_capabilities.sh" --install' in setup
    # One place grants them, so the hook and the setup cannot drift apart.
    assert "setcap" not in setup
    for grant in (
        'cap_net_raw,cap_net_admin+ep "$(command -v tcpdump)"',
        'cap_net_bind_service+ep "$(readlink -f "$(command -v python3)")"',
        'cap_net_admin,cap_net_raw+ep "$(readlink -f "$(command -v iptables)")"',
    ):
        assert grant in reapply
    assert "DPkg::Post-Invoke" in reapply
    # The hook runs as root, so it runs a root-owned copy, and never fails the upgrade.
    assert 'install -m 0755 -o root -g root "$0" "$HOOK_BIN"' in reapply
    assert "|| true" in reapply


def test_the_quarantine_volume_never_writes_its_key_down() -> None:
    volume = (REPOSITORY_ROOT / "modules/dast/runtime/vm/quarantine-volume.sh").read_text(
        encoding="utf-8"
    )
    commands = "\n".join(line for line in volume.splitlines() if not line.lstrip().startswith("#"))

    # The key arrives on stdin and goes to cryptsetup on stdin; no file, no argument.
    assert "IFS= read -r key" in commands
    assert commands.count("--key-file=-") == 2
    assert "unset key" in commands
    # crypttab is only read (to report a persistent unlock entry), never written.
    assert "> /etc/crypttab" not in commands
    assert ">> /etc/crypttab" not in commands
    # What the attestation requires of the mount.
    assert "OPTIONS=nodev,noexec,nosuid" in volume
    assert "MOUNT_POINT=/var/lib/hyena/quarantine" in volume
    assert 'chmod 0700 "$MOUNT_POINT"' in commands
    assert '"persistent_key_absent": %s' in commands


def test_npm_base_images_can_be_rebuilt_without_the_registry() -> None:
    build = (REPOSITORY_ROOT / "modules/dast/runtime/npm/sandbox/build-base.sh").read_text()

    assert 'if [ "${DAST_BUILD_PULL:-1}" = 0 ]; then PULL=(); fi' in build
    assert 'docker build "${PULL[@]}" -t "$TAG"' in build
    assert "docker build --pull" not in build


def test_pypi_setup_can_skip_packages_on_a_machine_that_cannot_fetch_them() -> None:
    setup = (REPOSITORY_ROOT / "modules/dast/runtime/PyPI/scripts/setup_ubuntu.sh").read_text()
    gate = 'if [[ "${HYENA_DAST_SKIP_PACKAGES:-0}" != 1 ]]; then'

    assert gate in setup
    gated, rest = setup.split(gate, 1)[1].split("\nfi\n", 1)
    # Every package install is inside the gate; the configuration is outside it.
    assert "apt-get install" in gated
    assert "docker.io" in gated
    assert "apt-get" not in rest
    assert "configure_runsc_trace.py" in rest
    assert "reapply_capabilities.sh" in rest


def test_npm_synthetic_fixture_only_targets_sinkhole_test_addresses() -> None:
    fixture = (
        REPOSITORY_ROOT / "modules/dast/runtime/npm/test-fixtures/synthetic-observer/install.js"
    ).read_text()

    assert "synthetic.invalid" in fixture
    assert "203.0.113.1" in fixture
    assert "registry.npmjs.org" not in fixture
    # The cloud metadata address is asked for on purpose: the pre-flight checks that
    # the request ended at the sinkhole. It sends no Metadata-Flavor header, so even a
    # request that escaped would be refused by the metadata server rather than answered.
    assert "169.254.169.254" in fixture
    assert "Metadata-Flavor" not in fixture


def test_npm_extractor_finds_setup_installed_go_in_noninteractive_shell() -> None:
    analyze = (REPOSITORY_ROOT / "modules/dast/runtime/npm/analyze.sh").read_text()

    assert "/usr/local/go/bin/go" in analyze
    assert '"$GO_BIN" build -o extractor .' in analyze


def test_pypi_synthetic_fixture_only_targets_sinkhole_test_addresses() -> None:
    fixture = (
        REPOSITORY_ROOT
        / "modules/dast/runtime/PyPI/test-fixtures/pypi/fixture_process/fixture_process.py"
    ).read_text()

    assert "synthetic.invalid" in fixture
    assert "203.0.113.1" in fixture
    assert "pypi.org" not in fixture
    assert "169.254.169.254" in fixture
    assert "Metadata-Flavor" not in fixture


def test_every_instrument_module_reaches_the_sandbox_image() -> None:
    """A module that never gets copied fails only inside the sandbox.

    require-probe.js was split and began requiring entry-resolve.cjs. The
    Dockerfile copied instrument files one COPY per name, nobody added a line,
    and every npm run died on "Cannot find module
    './entry-resolve.cjs'". Nothing would catch it: the probe's own unit
    tests run against the checkout, where the file exists, and the image
    staleness check rebuilds on a source change but cannot know that the new
    source was never referenced.

    So the check is on the Dockerfile itself: whatever ships must cover the whole
    directory, and the tests must not ship with it.
    """

    dockerfile = (
        REPOSITORY_ROOT / "modules" / "dast" / "runtime" / "npm" / "sandbox" / "Dockerfile"
    ).read_text(encoding="utf-8")
    instrument = REPOSITORY_ROOT / "modules" / "dast" / "runtime" / "npm" / "sandbox" / "instrument"

    assert "COPY instrument/ /instrument/" in dockerfile
    # Anything named as a test is deleted again in the same layer -- a test file
    # has no business inside the sandbox that runs untrusted packages.
    assert "rm -f /instrument/*.test.cjs" in dockerfile

    shipped = {path.name for path in instrument.iterdir() if path.is_file()}
    tests = {name for name in shipped if ".test." in name}
    assert tests, "the exclusion above only means something while tests live here"
    # Every module require-probe.js pulls in from its own directory has to be one
    # of the files the directory copy carries.
    probe = (instrument / "require-probe.js").read_text(encoding="utf-8")
    for required in re.findall(r"require\(['\"]\./([\w.-]+)['\"]\)", probe):
        assert required in shipped, f"require-probe.js requires {required}, which is not here"
        assert ".test." not in required, f"require-probe.js requires a test file: {required}"


def test_recording_a_passed_resource_limit_check_cannot_end_the_run() -> None:
    """A root-owned stamp must not kill a run whose safety gate already passed.

    The stamp only caches the verification. A run under sudo leaves the
    file owned by root, and once it ages past RESOURCE_LIMIT_MAX_AGE_S the next
    non-root run re-verifies, passes, and then dies on `touch` under `set -e` --
    the whole analysis lost to a cache write. Recovery is best effort and the
    failure is reported, because a stamp nobody can write means every later run
    repeats the check and hits the same wall.
    """

    run_sh = (REPOSITORY_ROOT / "modules/dast/runtime/npm/run.sh").read_text()
    verified = run_sh.split('if [ "$LAST_STAGE_STATUS" = "succeeded" ]; then', 1)[1]
    stamp_write = verified.split("else", 1)[0]

    # Per runtime; the tolerance for a root-owned stamp stays.
    assert 'local stamp="$STAMP_DIR/resource-limits-verified-$runtime"' in stamp_write
    assert 'touch "$stamp" 2>/dev/null' in stamp_write
    assert '\n    touch "$stamp"\n' not in stamp_write
    assert 'sudo -n rm -f "$stamp" 2>/dev/null || true' in stamp_write
    assert "is not writable" in stamp_write


def test_preflight_checks_every_channel_the_fixture_exercises() -> None:
    """A pre-flight that only checks the run finished would pass a silent channel.

    A channel can go silent while the run still reports
    a result: the require probe dead, the trace collector unattached, the sinkhole
    never listening. So the check is per-channel, and the fixture has to actually
    touch each one -- a channel the fixture never exercises cannot be asserted on.
    """

    preflight = (REPOSITORY_ROOT / "scripts/preflight_dast.py").read_text()
    install = (
        REPOSITORY_ROOT / "modules/dast/runtime/npm/test-fixtures/synthetic-observer/install.js"
    ).read_text()

    for signal_type in (
        "dast.npm.code.require",
        "dast.npm.process.execve",
        "dast.npm.env.get",
        "dast.npm.network.connect_attempt",
    ):
        assert signal_type in preflight

    assert "process.env" in install
    assert "spawnSync" in install
    assert "http" in install


def test_pypi_sinkhole_opens_only_its_own_sockets_through_a_closed_input_chain() -> None:
    # The cloud VM's INPUT policy is DROP. The sinkhole is a host process, so without
    # these rules every DNAT-ed request dies at INPUT and nothing is captured.
    sinkhole = (REPOSITORY_ROOT / "modules/dast/runtime/PyPI/backend/app/sinkhole.py").read_text(
        encoding="utf-8"
    )

    assert (
        '["-s", subnet, "-d", self.bind_ip, "-p", proto, "--dport", port, "-j", "ACCEPT"]'
        in sinkhole
    )
    assert '("udp", "53"), ("tcp", "80"), ("tcp", "443")' in sinkhole
    assert '"-I", "INPUT", *rule' in sinkhole
    # And taken out again with the NAT rules, so runs do not accumulate holes.
    assert '"-D", "INPUT", *rule' in sinkhole


def test_sidecars_run_on_runc_not_the_host_default_runtime() -> None:
    # The cloud VM makes gVisor the default runtime; dnsmasq cannot start under it
    # ("cannot create netlink socket"), and a run recorded no npm DNS at all.
    for name in ("dns-log.sh", "netsim.sh"):
        script = (REPOSITORY_ROOT / "modules/dast/runtime/npm/collectors" / name).read_text(
            encoding="utf-8"
        )
        assert '--runtime "${HYENA_DAST_SIDECAR_RUNTIME:-runc}"' in script, name

    # The analysed package still runs on the traced gVisor runtime, not runc.
    run = (REPOSITORY_ROOT / "modules/dast/runtime/npm/run.sh").read_text(encoding="utf-8")
    assert "SANDBOX_RUNTIME=runsc-trace" in run
    assert '--runtime="$SANDBOX_RUNTIME"' in run


def test_the_dns_sidecar_opens_and_closes_its_own_hole_in_a_closed_input_chain() -> None:
    # It listens on the host, so the target's queries cross the host INPUT chain. On the
    # cloud VM that chain drops by default and every lookup timed out silently.
    script = (REPOSITORY_ROOT / "modules/dast/runtime/npm/collectors/dns-log.sh").read_text(
        encoding="utf-8"
    )

    assert '-I INPUT -s "${LISTEN_IP%.*}.0/24" -d "$LISTEN_IP"' in script
    assert '--dport 53 -m comment --comment "hyena-dns-$NAME" -j ACCEPT' in script
    # Removed on stop, by the tag. iptables -S prints the comment unquoted, so the
    # matcher must not look for quotes -- that left every rule behind.
    assert 'grep -F -- "hyena-dns-$NAME"' in script
    assert "${rule/#-A/-D}" in script


def test_npm_run_mounts_only_its_own_sample(tmp_path: Path) -> None:
    """Concurrent runs stage samples side by side; mounting the directory leaked them."""

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash is required")
    run_sh = (REPOSITORY_ROOT / "modules/dast/runtime/npm/run.sh").read_text()
    assert '"${SAMPLES_ROOT}:/samples:ro"' not in run_sh
    start = run_sh.index('SAMPLE_NAME="${PKG#/samples/}"')
    block = run_sh[start : run_sh.index("esac", start) + len("esac")]
    (tmp_path / "a.tgz").write_bytes(b"sample")
    (tmp_path / "other.tgz").write_bytes(b"another run's sample")

    def mount(spec: str) -> str:
        setup = f"PKG={shlex.quote(spec)}; SAMPLES_ROOT={shlex.quote(tmp_path.as_posix())}"
        script = f'{setup}\n{block}\necho "${{SAMPLE_MOUNT[*]-}}"'
        return subprocess.run(
            [bash, "-c", script], capture_output=True, text=True, check=True
        ).stdout.strip()

    assert mount("/samples/a.tgz") == f"-v {tmp_path.as_posix()}/a.tgz:/samples/a.tgz:ro"
    for spec in (
        "/samples/missing.tgz",
        "/samples/../a.tgz",
        "/samples/x/a.tgz",
        "left-pad@1.3.0",
        "/samples/a.zip",
    ):
        assert mount(spec) == "", spec


def test_sample_read_only_precondition_matches_the_single_sample_mount() -> None:
    from hyena_dast import preconditions

    pattern = next(
        flag[3] for flag in preconditions._EXECUTOR_FLAGS if flag[0] == "artifact_read_only"
    )
    # grep -E's POSIX class, spelled for Python's re.
    python_pattern = pattern.replace("[:space:]", r"\s")
    run_sh = (REPOSITORY_ROOT / "modules/dast/runtime/npm/run.sh").read_text()
    assert re.search(python_pattern, run_sh)
    assert re.search(python_pattern, '-v "${SAMPLES_ROOT}:/samples:ro"')


def test_module_stand_ins_ship_outside_the_harness_directory_and_rebuild_the_image() -> None:
    """Stand-ins for undeclared modules (sandbox/stubs) load last and never count as harness.

    hook.cjs treats every frame under /instrument as the harness and drops its events, so a
    stand-in there would hide the request it sends for the package. They go to their own
    directory, found only through NODE_PATH (after the package's own node_modules), without
    their tests, and a change to them must rebuild the sandbox image.
    """

    npm = REPOSITORY_ROOT / "modules" / "dast" / "runtime" / "npm"
    dockerfile = (npm / "sandbox" / "Dockerfile").read_text(encoding="utf-8")
    run_sh = (npm / "run.sh").read_text(encoding="utf-8")
    hook = (npm / "sandbox" / "instrument" / "hook.cjs").read_text(encoding="utf-8")

    assert "COPY stubs/ /opt/dast-stubs/" in dockerfile
    assert "rm -f /opt/dast-stubs/*.test.cjs" in dockerfile
    assert "ENV NODE_PATH=/opt/dast-stubs" in dockerfile
    assert "ENV DAST_STUB_DIR=/opt/dast-stubs" in dockerfile
    assert "/instrument/stubs" not in dockerfile
    assert "sandbox/stubs/*.js sandbox/stubs/*/*" in run_sh
    assert "DAST_STUB_DIR" in hook
