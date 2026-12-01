# PyPI DAST MVP

An MVP that downloads a PyPI package on Ubuntu/Linux, checks the artifact type, and then produces per-stage runtime logs and a JSON report. The current local execution path is for development verification, and real package execution must always be isolated with the Docker + gVisor `runsc` adapter. As a rule, the production profile is still blocked so that arbitrary packages are not run directly on the host.

Inside Hyena, this directory is uploaded to the DAST VM (`scripts/sync_runtime_to_vm.py`). The PyPI
executor of `hyena_dast` (`multipass_pypi_executor.py`) moves the original to the VM, calls
`analyze_package(local_artifact=...)` through `scripts/run_offline_analysis.py`, and fetches the report JSON. This runtime does not fetch
packages by name; it uses only the originals the analysis plane has already fetched. `pypi_adapter.py` converts the result into the common
`SignalBundle`.

## Preparing an Ubuntu 24.04 VM

The real analysis runs on an Ubuntu 24.04 VM. Use Windows only as a development environment; bring the repository into the VM and run these commands.

```bash
sudo bash scripts/setup_ubuntu.sh
bash scripts/check_environment.sh
```

What gets installed is Docker, gVisor `runsc`, Python/pip, tcpdump/libpcap, iproute2, nftables, iptables, bpftool, clang/LLVM, and kernel headers. The install script makes a timestamped backup of the existing Docker configuration, registers `runsc` as a Docker runtime, and grants `cap_net_bind_service` to `python3` and `cap_net_admin` to `iptables` so that the sinkhole (see below) works without root.

Dummy credentials for analysis are created in a path separate from real user files.

```bash
bash scripts/create_fake_credentials.sh
```

## Running

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python3 dast doctor
python3 dast analyze requests==2.31.0   # the default is --network sinkhole, see below
python3 dast analyze --file samples/<artifact>.tar.gz
python3 dast report <analysis-id>
```

The container runs with the current user's UID/GID, so it does not create host temporary directories owned by root. If temporary files are left over from an earlier failed run, clean them up once.

```bash
sudo rm -rf /tmp/pypi-dast-*
```

The HTTP API and dashboard (`dashboard/`) that were in the original repository were not brought into this monorepo. View analysis results through
Hyena's reports and dashboard (`apps/dashboard`).

## Local file upload analysis

Real malicious samples are not on PyPI in the first place, so they cannot be fetched by name. If you pass a `.whl`/`.tar.gz`/`.tgz`/`.zip` artifact as is to `dast analyze --file <artifact>` (in Hyena, `run_offline_analysis.py`), only the `pip download` stage is skipped and the rest (inspect→build→install→import→probe→execute, signal extraction, sinkhole) goes through exactly the same pipeline as the PyPI path (the `local_artifact` parameter of `package.analyze_package`). The name and version are read from the artifact's own METADATA/PKG-INFO, and if those are missing, they are inferred from the file name (`package.guess_package_name`). The uploaded file is saved in `SAMPLES_DIR` (default `samples/`, not pushed to git; see `.gitignore`) with the analysis ID attached, and it is not deleted automatically even after analysis (the same intent as `samples/` in the sibling npm project: real malware remains on the local disk as real files, so, like this whole project, handle it only in an isolated environment and do not compress and move it or put it in a cloud sync folder).

The host-side "download" stage of the PyPI-by-name path fetches **only the one target artifact** needed for static inspection. The upload
path uses the file it was given as is. In both paths, the actual installation is left to a regular `pip install` inside the gVisor container.
If pip can reach PyPI (`package.registry_route`), it fully resolves direct and transitive dependencies and installs them into `/workspace/site`,
and the dependencies' PEP 517 build hooks and the process, file, and network behavior during installation are observed by the same collector.
`report.analysis.dependency_strategy` is recorded differently depending on the path.

| Path | Condition | `dependency_strategy` |
|---|---|---|
| relay | `sinkhole` + the analysis plane's PyPI relay settings (`PYPI_REGISTRY_RELAY_URL`, etc.). the Hyena pipeline | `sandbox_pip_full_resolution_via_relay` |
| direct | `full`, or `sinkhole` + `PYPI_SANDBOX_REGISTRY_EGRESS=1`. Off by default | `sandbox_pip_full_resolution` |
| offline | Anything else | `offline_target_only` (upload) / `offline_workspace` |

On the relay path, the sinkhole receives pip's TLS on a registry-only port (8443) and hands it to the analysis plane's relay,
and the relay serves only the names and files in the dependency list computed before execution (`hyena_dast.pypi_relay`). Connections
to this port are marked separately as `registry.relay_connect` so they are not mixed with the package's own communication.

Instead of the old lumped-together "offline install failure", `failure_reasons` records `dependency_unavailable`,
`invalid_package_artifact`, `python_version_incompatible`, `build_failed`, `runtime_dependency_missing`,
`package_install_failed`, `stage_timeout`, and so on, together with the stage, exit code, and stderr. Because the local artifact is installed
directly, a target package having been deleted from PyPI is not itself a cause of install failure.

## Multi-Python-version sandbox

Some real malicious samples (as if stamped straight out of an old cookiecutter template) support only a narrow range such as `Requires-Python: >=3.8.0,<3.9`.
If the sandbox used only one Python 3.12 image, build/install of such packages would always fail with "requires a different Python". `read_package_metadata` reads the artifact's
`Requires-Python`, and `sandbox.select_python_image()` checks that
constraint with `packaging.specifiers.SpecifierSet`. If the existing default (`dast-pypi-sandbox:3.12`) satisfies the constraint (most ordinary packages
declare only a lower bound, so this almost always applies), **the default is used as is**. Only when the default cannot satisfy the constraint does it
switch to the DAST image of the **newest** version, among the supported
versions (`3.8` to `3.13`), that satisfies it. If there is no constraint, parsing fails, or it is outside the supported range (for example, requiring 3.6 or lower), it does not
guess at an unverified image and degrades to the existing default as is. The image actually used can be checked in `report.sandbox.python_image`.
Each image is built from `PyPI/sandbox/Dockerfile` and commonly includes `git`, `build-essential`, `pkg-config`,
`cmake`, `ninja`, and OpenSSL/libffi headers. `setup_ubuntu.sh` builds all versions in advance, and
a tag that has disappeared is rebuilt by `sandbox.ensure_python_image_available()` before analysis. To build them manually:

```bash
make sandbox-images
```

The image repository name can be changed with `PYPI_SANDBOX_IMAGE_REPOSITORY`. The container memory limit is also not
fixed in code and is set with `PYPI_SANDBOX_MEMORY` (default `1g`). For example, to allow 2GiB in an accuracy measurement,
run with `PYPI_SANDBOX_MEMORY=2g`. The `/tmp` tmpfs, where build extraction output, object files, and the fallback source copy are stored,
is also set separately with `PYPI_SANDBOX_TMPFS_SIZE` (default `1g`). When measuring a large native build,
adjust both caps together, for example `PYPI_SANDBOX_MEMORY=2g PYPI_SANDBOX_TMPFS_SIZE=2g`. The tmpfs's
actual memory use also counts toward the container memory limit, so raising only the `/tmp` cap does not
increase the RAM available.

If the sdist's explicit build stage succeeds in producing a wheel, the install stage does not rebuild the original sdist and
instead installs the generated wheel in `/workspace/built`. Only when the build failed or did not produce exactly one proper wheel
does it pass the original to the best-effort install path as before.

For the offline fallback of sdist builds, `package.ensure_build_backends_cached()` downloads `setuptools`/`wheel`/
`poetry-core`/`flit_core`/`hatchling`/`pdm-backend`/`setuptools-scm` on the host in advance and passes them to the `build`
stage with `--find-links`, and this cache is managed **separately per Python version**
(`data/analyses/_build_backends/<version>/`). The latest build backends do sometimes drop support for older Python
(for example, `poetry-core` 2.4.1 supports only Python 3.10 and above and cannot be used for a package whose `Requires-Python` is 3.8),
so `pip download --python-version <version> --only-binary :all:` fetches a wheel that really fits the target version regardless of the host's Python.

## Structure

- `backend/app/package.py`: resolve/download/inspect/build/install/install_fallback/import/probe:*/execute stage orchestration. `install_fallback` is a stage that runs only when the regular install failed, and it tries to install directly from the sdist source. `setup.py` is searched for even when the sdist wraps it one level deeper, and on a Python without `distutils` it bootstraps setuptools from the host-side wheel cache and passes it in with `site.addsitedir`. The bootstrap is kept out of the sandbox so that our own pip activity is not recorded as package behavior
- `backend/app/sandbox.py`: Docker `--runtime runsc`, network, resource limit command builder, `select_python_image`
- `backend/app/collectors.py`: based on filesystem diff and normalized runtime events
- `backend/app/signals.py`: generates normalized events, per-area signals, correlations, and a fact-centered summary
- `data/analyses/<UUID>/report.json`: where the integrated JSON result is stored
- `data/analyses/<UUID>/logs/`: file-level artifacts identical to those of the npm-side module for the same analysis: `package.log` (per-stage stdout/stderr), `fs-diff.log`, `exit-code.txt` (install stage), `dns.log` (looked-up domains decoded from the pcap), `netsim.json` (outbound requests captured by the sinkhole, excluding the two official PyPI hosts; same JSON Lines format as npm netsim: `time`/`scheme`/`sni`/`client`/`method`/`path`/`headers`/`body`; an empty file if the sinkhole did not come up, with the reason in `collector_status.sinkhole`), `network.pcap` (raw capture including registry connections), `gvisor-trace.json` (seccheck remote-sink JSONL), `resource.json` (resource time series). The files can be checked directly on the VM or read by a separate official UI through `AnalysisReport`.
- Signal extraction pipeline (no verdict; raw logs + normalized artifacts for building later AI verdict input): the raw inputs are `package-metadata.json` (declared dependencies from the artifact's own METADATA/PKG-INFO), `registry-meta.json` (PyPI publish history/maintainers), `static-scan.json` (source string entropy, suspicious APIs, diff against the previous release), `domain-intel.json` (WHOIS and entropy per dns.log domain, up to 10 per domain), and `env-access.log`/`code-exec.log` (JSONL left by auto-loading `sitecustomize.py` into sandboxed stages through `PYTHONPATH`, using `sys.addaudithook` and an `os.environ` monkey-patch, `backend/app/instrumentation.py`). The normalized artifacts are made by `backend/app/signals.py` combining all of these with the existing behavior/resource/fs-diff: `process_signals.json` (process tree with depth), `filesystem_signals.json`, `network_signals.json` (the key set is the same as npm `signals_network.go`: `dns_queries` (lookups and responses recorded by the sinkhole DNS, with stage), `sinkholed_requests` (with stage), `domain_entropy`, `raw_connect_targets`, `ip_hardcode_bypass_attempts` (excluding infrastructure IPs such as the sinkhole itself), `connection_failures`, `sni_records`, `sni_mismatches`, `known_gaps`, with PyPI-specific keys added to these; the TLS ClientHello SNI is parsed from the pcap directly by `backend/app/pcap_tls.py` without a separate library; `http_body_credential_patterns` is filled by scanning the sinkhole capture at signal extraction time (pattern matching is not applied to netsim.json itself, keeping the raw/artifact separation principle); `ip_hardcode_bypass_attempts` marks separately IPs connected to without a DNS lookup), `env_signals.json`, `timing_signals.json`, `evasion_signals.json`, `code_signals.json`, `reputation_context.json`, `correlations.json`, `events.jsonl` (unified timeline), and `summary.json`. Stage root processes that DAST ran directly are recorded separately in `harness-processes.jsonl` and preserved in `events.jsonl` with `harness: true`, but excluded from derived process signals. In the final `SignalBundle` they are carried at the `harness_behavior` (observation) grade. The verdict side uses this record's pid to filter out file and network records of the same pid as the harness's share. Domain reputation (external intel such as VT) lookup is outside the scope of this stage. The domains a new package connects to are usually freshly registered or common services with empty external reputation, and to that question the WHOIS creation date, entropy, and sinkhole capture answer directly.

## Report 2.0 (migrating from 1.0)

The `schema_version` of `report.json` is `"2.0"`. Rule-based `findings` were removed, and the same facts are output only as normalized signals (`report.signals`). `hyena_dast.pypi_adapter` reads only `"2.0"` and rejects other versions with a FAILED bundle and an error.

The removed fields:

- `findings`, `behavior_chains`
- `summary.risk_score`, `summary.severity`, `summary.findings`
- All of `backend/app/analyzer.py`

Only four event counts remain in `summary` (`process_events`, `file_events`, `network_events`, `dns_queries`).

The rule IDs of 1.0 were moved to the counters and events in this table. Counters are in `report.signals["summary"]["counts"]`, and events are in `report.signals["events"]`.

| 1.0 `rule_id` | 2.0 counter | 2.0 event `type` |
|---|---|---|
| `process.shell` | `shell_spawns` | `process.exec` (shell executable) |
| `process.downloader` | `downloader_invocations` | `process.exec` (`curl`, `wget`) |
| `process.shell_or_downloader` | `shell_spawns` + `downloader_invocations` | `process.exec` |
| `file.sensitive_read` | `sensitive_path_access` (writes are counted too) | `file.read`, `file.write` |
| `network.metadata_or_blocked` | `restricted_network_attempts` | `network.connect` |
| `python.runtime_install` | `runtime_package_installs` | `process.exec` (`pip`) |
| `privilege.change_attempt` | `privilege_change_attempts` | `privilege.change` |
| `sandbox.escape_syscall` | `sandbox_escape_attempts` | `sandbox.escape_syscall` |

A consumer that was reading 1.0 reports has two things to do.

1. Change code that looked up `findings` by rule ID to use the counters or event types in the table above. A 2.0 report has no `findings`, so if you do not change it, the rule is turned off without any error.
2. Check `schema_version`, and raise an error if it is an unknown version.

## Windows-only PyPI packages

A local artifact identified as a `win_amd64`/`win32` wheel or as Windows-only code is
automatically passed to the Windows runtime by the Hyena adapter. It uses a KVM guest inside the same Linux host rather than
a separate Windows server, so the same setup can be used on a local Ubuntu VM and on a cloud Linux instance with
nested virtualization turned on.
A source package where both Windows behavior and a Linux-capable path are found is identified as `both` and is run
on both Linux gVisor and Windows KVM. The two results are merged into one `SignalBundle`,
and the runtimes are told apart by each event's `execution_platform` and by the `dast.pypi.runtime-routing` signal's
identification evidence, the OS attempted, the OS that actually produced the report, and observation gaps.

Each analysis proceeds in this order.

1. Create a disposable overlay on top of the read-only Windows base qcow2.
2. Without booting the stored template directly, create a transient libvirt domain that has
   only the overlay and an analysis-only sinkhole bridge.
3. Deliver files with the QEMU Guest Agent, and run the install/import/call sweep as a dedicated regular user through the
   pre-prepared `\Dast\Analyze` Scheduled Task.
   The instrumentation code and sweep runner are placed in the non-writable `C:\Dast\run`, and only the artifact and
   results in the writable `C:\workspace`.
4. After retrieving Sysmon, the Python audit hook, and the sinkhole logs, force-stop the domain and delete
   the overlay. If shutdown confirmation fails, the network and overlay are preserved and
   the whole run is failed.

The Windows base/template must have Python, the QEMU Guest Agent, and Sysmon installed.
The libvirt template must be powered off and must have only one writable boot disk, a QGA channel, and
explicit vCPU/RAM limits. Host filesystem shares and existing NICs are not inherited by the run
domain. Run the script below once in an administrator PowerShell inside Windows
to create the restricted-user task.

After uploading a VHD obtained from the Microsoft Evaluation Center to the server, the runtime's own
preparation command can do the qcow2 conversion and registration of the provisioning domain. An existing base
image or a domain with the same name is not overwritten automatically. `--network default` is attached explicitly only during provisioning, which needs
Windows Update and evaluation-edition activation, and
VNC binds only to localhost.

```bash
sudo python3 PyPI/dast-win prepare-vhd /srv/dast-upload/WindowsServer.vhd \
  --network default \
  --start

# Check the localhost VNC display number. Open remote access only through an SSH tunnel.
sudo virsh -c qemu:///system vncdisplay dast-win
```

Inside Windows, install Python x64, the QEMU Guest Agent, and Sysmon, activate the evaluation edition, and then
perform the task provisioning below. Personal, school, and cloud accounts and keys are not put in the base
image.

```powershell
cd C:\path\to\PyPI\windows
.\provision-analysis-task.ps1
# If the computer name looks like an analysis environment (contains dast, sandbox, etc., or is made only of hex digits),
# the script stops. Give it an ordinary name, run it again, reboot, and then save the base image.
.\provision-analysis-task.ps1 -ComputerName DESKTOP-4F2K9QX
```

After checking the QEMU Guest Agent, the Sysmon service, and the `\Dast\Analyze` task, shut Windows down completely
and finalize the base as read-only. `--confirm-no-credentials` is an explicit attestation by which the operator confirms that no real user or
cloud credentials were put in.

```bash
sudo python3 PyPI/dast-win finalize-image --confirm-no-credentials
python3 PyPI/dast-win doctor
```

Do not set `PYPI_WINDOWS_RUNTIME_ENABLED=true` before both `doctor` and the synthetic sample smoke test pass.
`prepare-vhd` does not download the image or install software inside Windows on your behalf; it is a host-side preparation step that is run after the VHD
has been uploaded to the server.

A package can read the analysis account and the computer name. A reconnaissance template stops acting if these names look like an analysis environment. So the analysis account defaults to `dev`. The earlier default `dast-runner` revealed an analysis environment outright. The host name and user the guest reported for each analysis are left in the report's `sandbox.hostname` and `sandbox.user`. If such a name looks like an analysis environment, it is recorded as an observation gap (`guest identity looks like an analysis environment`) and the result becomes a review target.

Do not put real cloud keys or user credentials in the base image. This fact is stated
in the host's `/etc/dast/windows-attestation.json`.

```json
{"no_credentials_in_guest": true}
```

Host settings and a run example:

```bash
export PYPI_WIN_DOMAIN=dast-win
export PYPI_WIN_BASE=/var/lib/libvirt/images/dast-win-base.qcow2
export PYPI_WIN_ATTESTATION=/etc/dast/windows-attestation.json

python3 dast-win doctor
python3 dast-win route samples/example-win_amd64.whl
python3 dast-win analyze samples/example-win_amd64.whl
```

In the reference setup, the Windows KVM host is not connected directly to the analysis plane. The existing Linux DAST host runs
`dast-win-relay` and delivers the artifact to this host through the fixed `/etc/hyena-dast/windows-remote.json` configuration. The repository code to deploy to the Windows host is only this `PyPI/` tree and the sibling
`dast_common/`; SAST, LLM, and worker are not deployed. A configuration example for the Linux DAST host is in
`modules/dast/README.md`.

`doctor` checks KVM, libvirt, the Docker/sinkhole tools, the base image, the stopped template, and the
attestation. The Scheduled Task and Sysmon/QGA are checked again after the real guest has booted and
before analysis starts, and if any one fails, it is recorded as a failed/partial result instead of a clean result. Raw Windows logs remain in `data/windows/raw/<analysis-id>/`.

## Network isolation (sinkhole, default)

The CLI's default network mode is `sinkhole`. pip requests going to `pypi.org` and `files.pythonhosted.org` go out only through the relay
(or the explicitly enabled direct) path in the table above, and all other DNS names and hardcoded-IP connections are
intercepted by the sinkhole. If you need another mode such as `full`/`disabled`, specify it directly with `dast analyze --network <mode>`.

For each analysis, `backend/app/sinkhole.py`:
1. Creates a dedicated Docker network (`dast-sh-<first 8 chars of analysis id>`) and binds to its gateway IP. The subnet is not left to Docker IPAM but is picked from the `10.87.x.0/24` pool. Automatic IPAM allocation once picked the range of the VM's own host gateway and the connection to the VM was lost, so before picking, it checks whether the range overlaps the machine's real interface addresses. Concurrent analyses also receive different ranges from each other.
2. Forces the container's DNS to that IP (`--dns`) so that all name resolution comes back to ourselves, and terminates TLS for 443/80 connections on the spot (leaf certificates per SNI are signed on the fly by a CA newly issued per analysis, and the container is made to trust it via `SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE`) and records the HTTP request body as is. The leaf certificate includes `extendedKeyUsage=serverAuth`. Without it, OpenSSL-family clients (`curl`, `wget`) reject it with `unsuitable certificate purpose` and the request content is recorded nowhere. The serial file is also created in a path that is writable in a read-only container. The SNI is validated against the character set `[A-Za-z0-9.-]` before being put into `-subj`/the extfile, and if it falls outside, it is replaced with a placeholder that is safe for certificate issuance only (the original stays in the log as is). This prevents injection, since the value is fully attacker-controlled.
3. Uses **host-level iptables DNAT** to rewrite every packet leaving that Docker network's subnet (including cases that bypass DNS and hardcode an IP) to the gateway. This closes the path that a DNS redirect alone cannot catch. It never forwards anything to the real destination.

If any one of the CA, Docker network creation, port binding, or iptables rules fails (no openssl, `cap_net_bind_service`/`cap_net_admin` not set, etc.), only the reason is left in `collector_status.sinkhole`, and **in that case the real network is forcibly switched to `restricted`** (`--network none`). If the sinkhole fails, the run never silently fails open to `bridge`, so the real internet is never exposed. This MITM also cannot catch code that turns off TLS verification with `verify=False` or pins its own CA bundle. And since DNAT does not change the port, it cannot catch traffic going out on a port other than 80/443 either (the connection itself is redirected to the gateway and does not reach the real internet, but nothing is listening on that port, so the request content is not recorded; this is the same constraint as the npm-side sinkhole).

## Current limitations

- **Container user name.** The container is run with the host uid, and that uid is not in the standard python image's `/etc/passwd`, so build code that
  calls `getpass.getuser()` would die with `KeyError: getpwuid(): uid not found`. `getpass` reads
  `USER`/`LOGNAME` before looking at `pwd`, so the runtime passes those environment variables, and because of the read-only
  root, `HOME` points to a writable tmpfs. The isolation level is unchanged.
- **A package with zero `.dist-info` directories** after install is a metadata problem on the package side, not in the sandbox
  path. Such runs are recorded as failures with the stage and reason.
- Missing build dependencies and import-stage failures are expected under offline hardening when the relay path is not on.

The tests for this runtime cannot be run on the host unless `httpx` is installed. They can be run by creating
`PyPI/.venv` inside the analysis VM and installing `requirements.txt`.


The gVisor syscall collector sends events in real time over a Unix socket through the seccheck remote sink of the `runsc-trace` Docker runtime, and the `dast-trace-collector` shared with npm records them as a per-analysis `gvisor-trace.json` JSONL. When a run ends, the events' own occurrence times are compared against the stage start times and the labels build/install/import/import_sweep/call_sweep/probe/execute are attached. The build/install stages are also observed, so even code that fires in `setup.py`/PEP517 build hooks is caught, and the analyzer makes an exception in the `python.runtime_install` rule only for our own `pip install` call that always appears in those stages (other rules apply as before). After import, it runs up to 3 console scripts registered in the package's own `entry_points.txt` with `--help` (the `probe:<script>` stage), observing an execution path one step beyond a bare import. The trace socket is protected by a per-slot file lock, and when there are several slots, a free slot is taken first (B-001 below). Even if the collector fails, execution continues through the other observation channels, and only resource limit verification failure is kept as a hard gate.

Also, this script does not overwrite `/etc/docker/daemon.json` and merges with `modules/dast/runtime/scripts/configure_runsc_trace.py`. `runsc-trace` is shared by npm and PyPI and other runtimes may be in the same file, so overwriting would silently drop that registration and the next run would die with `unknown or invalid runtime name`. It finds the npm session settings in both VM layouts (`flat`, `shared`).

The point list of the remote sink is also shared as is with npm's `npm/sandbox/session.json`. So `syscall_totals` is the sum of the syscalls this session subscribed to, and `chmod`/`nanosleep` and some raw escape syscalls, which used to be caught only by the old strace that output every syscall, are not included in gVisor's normalized events until a point/schema is added.

Additional collectors: `/proc` (runsc process RSS) and the docker cgroup (memory/pids/cpu) are sampled by a background thread at 0.5-second intervals during sandboxed stages and recorded in `resource_usage` as the full time series (`series`) together with the maximum. pcap uses tcpdump to capture the bridge interface in network modes other than `disabled`/`restricted` (including the default, sinkhole) (tcpdump needs `cap_net_raw`), the raw capture file is stored permanently in `data/analyses/<UUID>/logs/network.pcap`, and DNS query domain names are decoded from the captured packets and extracted separately as `behavior.dns_domains` (the seccheck-based `behavior.dns` shows only connection attempts at the IP:port level; caught even when the network is blocked, but without the domain name). eBPF is a bpftrace-based host-boundary observer and needs a `sudo NOPASSWD` registration. The setup script configures all three of these. eBPF observation covers the whole host, so it is not put into analyzer scoring and is recorded only in `behavior.host_boundary` for cross-checking. When a prerequisite is missing, each collector states the reason in the report and does not fabricate telemetry. The next steps are adding a fixture package and an API worker.

### B-001 trace runtime and slots

`setup_ubuntu.sh` registers the same `runsc-trace` runtime as npm by merging it into
`daemon.json` with the repository-wide `modules/dast/runtime/scripts/configure_runsc_trace.py`. With `--slots N` (`HYENA_DAST_TRACE_SLOTS`, default 1, max 8),
each slot gets its own runtime (`runsc-trace`, `runsc-trace-slot<k>`), session file, socket (`/tmp/gvisor_events[-slot<k>].sock`), and lock,
and the slot table (`/etc/hyena-dast/trace-slots`) is read by both the npm and PyPI runtimes. So analyses can be run
side by side on the same VM. You must use the same slot count as the npm `setup.sh` so that whichever runs later does not undo the earlier configuration.
Other Docker settings are not overwritten.

The only things the two ecosystems read from the strace log are `chmod`/`fchmod`/`fchmodat` (both) and `nanosleep`/`clock_nanosleep` (npm), which is the same as the restricted list of `--mode supplemental` that setup specifies. The remaining syscalls are observed through the remote stream, so no full strace log is made.
