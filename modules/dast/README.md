# DAST

## How to read the results

- For npm, the module renames the opaque file names of the common store to a safe `.tgz` delivery name.
  It generates the offline install target list and checks the install, module loading, and command-line check results separately.
  Exit code 0 or the existence of a result file alone is not treated as success.
- PyPI separates the execution stage from observation completeness. If packet parsing is only partly possible or impossible,
  `dast-summary` records `execution_status`, `observation_status`, `collector_status`, and per-stage times.
  Zero packets is not taken to mean no communication.
- PyPI packet capture uses immediate delivery and recording (`--immediate-mode -U`) and numeric address and port resolution (`-nn`).
  This reduces the problem of traffic just before a short check ends remaining in the capture buffer. The per-run internal network filter is kept.
  `dast-summary.packet_observation` separately records total records, IP packets, address resolution (ARP), parse failures,
  losses reported by the kernel (operating system), and the number of traffic flows.
  ARP is not a parse failure, but real losses, missing loss statistics, and unparsed records are incomplete observation.
  `complete` is the parse result for the chosen capture scope and does not guarantee lossless capture of all traffic.
  On the `any` interface, packets can be duplicated, so the count is not interpreted as unique packets.
- An execution result is one of three kinds: `SUCCEEDED` when every stage finished and the observation is intact,
  `FAILED` when no observation could be obtained or the execution itself collapsed, and **`PARTIAL` when the observation is valid but not
  all planned stages finished.** `PARTIAL` covers cases where a lifecycle script ended with a non-zero code,
  the module loading probe was cut off midway, or packets were only partly parsed.
  This split keeps evidence already obtained from being thrown away as a failure while still recording that the run is incomplete.
- The **reason for incompleteness is recorded separately.** In particular, the npm require probe has three different cases:
  no entry point (`npm_require_probe_no_entry_point`, a package-shape problem where there is no `index.js` and `main` points to a file that
  does not exist; the observation is valid), a real timeout, and other failures. Keeping the cases apart means the
  verdict logic, the model, and the report receive the real reason instead of a generic "timeout or failure".
- Whatever the result, signals are preserved and passed on as they are to the LLM input and the Reporter. The Reporter asks for human review of
  benign verdicts that came out with incomplete observation.
- For how the module is evaluated, see the [evaluation methodology](../../docs/evaluation/README.md).

The meaning of the capture options is based on the `--immediate-mode`, `-U`, and `-nn` entries of the [official tcpdump manual](https://github.com/the-tcpdump-group/tcpdump/blob/master/tcpdump.1.in).

The npm and PyPI runtimes are kept in `runtime/`, and an adapter converts their internal results into the common
`SignalBundle`.

## Deciding the PyPI execution OS

For PyPI, the execution target (`linux`, `windows`, or `both`) is chosen from the original file name and the platform evidence in the source
(`pypi_adapter.py`). For `both`, both isolated runtimes run, and `execution_platform` is
attached to the per-OS events to produce one merged summary. If only one side fails, the result is `partial`, keeping the other side's evidence.
A `dast.pypi.runtime-routing` signal is attached at the very front of the final `SignalBundle`, recording the detected target and evidence, the
OSes attempted and run, and observation gaps.

The Windows KVM runtime (`runtime/PyPI/windows`) runs only when the deployment environment explicitly sets `PYPI_WINDOWS_RUNTIME_ENABLED=true`.
It is off by default. While it is off, `both` targets are analyzed on Linux only, and
Windows-only targets return `unsupported` and a `skipped_platforms.windows=feature_disabled` evidence entry instead of failing.
The analyze worker does not count `unsupported`, like `skipped`, as a consecutive DAST failure.
If the detection itself ends with an exception, the package is analyzed on the Linux-only path (so a detection failure does not become an analysis failure).
While the flag is off, no remote detection request is sent to the DAST VM either.

## Who calls it

- **Continuous operation**: the analyze worker in `apps/worker` creates a `DastPlane` (`plane.py`) and
  passes it to `apps/orchestrator`. The per-ecosystem executors (`multipass-npm`, `multipass-pypi`), the safety profile, and
  the run budget are all chosen in this one place. The `multipass` in the executor name is kept to match
  existing attestation and preflight check records, and the actual connection method is set by `HYENA_DAST_TRANSPORT` below.
  `DastPlane` counts the runs that actually happened and issues no more once the approved run budget is exhausted.
  The worker stops with exit code 75 when the budget is exhausted or DAST fails 5 times in a row.
- **Evaluation cycles**: `scripts/run_cycle.py` uses the same `DastPlane`.
- **Standalone CLI**: `hyena-dast run --input dast-input.json --output signals.json`. If the environment variables are not
  set, it does not run the package and returns a `skipped` bundle.

`hyena_dast.analyze` filters in this order: an invalid execution attestation gives `blocked`,
execution not enabled gives `skipped`, a package that drops out of candidate selection gives `skipped`, and a package that fails the safety profile
gives `blocked`. Only a package that passes all of these reaches the executor.

## Enabling execution

To enable execution in standalone mode (`DastRuntimeConfig.from_env`), you must set all of these explicitly in an isolated environment.
The analyze worker receives the same values as command-line arguments (`--attestation`, `--preflight-report`,
`--dast-runtime-root`, `--dast-work-root`, `--dast-max-runs`).

- `HYENA_DAST_RUNTIME_ROOT`: the `runtime` path of this module
- `HYENA_DAST_WORK_ROOT`: a dedicated work path under `data/`
- `HYENA_DAST_ENABLE_EXECUTION=1`
- `HYENA_DAST_ATTESTATION_PATH`: the readiness attestation JSON of the sandbox VM
  (default validity 300 seconds, `HYENA_DAST_ATTESTATION_MAX_AGE_SECONDS`)
- `HYENA_DAST_APPROVED_RUN_COUNT`, `HYENA_DAST_MAX_RUNS`: the number of approved runs and the cap

## How to reach the sandbox VM

The executor runs commands on the VM and transfers files through `VmTransport` (`vm_transport.py`).
If the VM cannot be reached by the configured method, the run is recorded as failed and no other method is tried.

- `HYENA_DAST_TRANSPORT`: `multipass` (default, a local Multipass VM) or `ssh` (a cloud VM)
- `HYENA_DAST_SSH_DESTINATION`, `HYENA_DAST_SSH_IDENTITY`, `HYENA_DAST_SSH_PORT`: the ssh target.
  The analysis pod creates a `hyena-dast` ssh alias and fills in these values. The alias connects through
  `hyena-iap-proxy` over an IAP tunnel, or over the internal
  address when `HYENA_DAST_ROUTE=internal`. Host key checking is never weakened.
- `HYENA_DAST_VM_LAYOUT`: the runtime layout inside the VM. `flat` (default, a local Multipass VM) and
  `shared` (`<home>/dast/{npm,PyPI,scripts,dast_common}`, a cloud VM). The analysis pod uses `shared`.
- `HYENA_DAST_VM_HOME`: the home directory inside the VM (default `/home/ubuntu`)
- `HYENA_DAST_VM_NAME`: the Multipass VM name
- `HYENA_DAST_VM_REPO`, `HYENA_DAST_PYPI_VM_REPO`: to set the npm and PyPI runtime paths inside the VM directly

Windows execution also does not connect directly from the analysis plane to a separate VM. The existing boundary stays the
single `analysis VM → Linux DAST VM`. The Linux DAST VM detects the execution target with `PyPI/dast-win route`,
and only Windows targets are handed by `PyPI/dast-win-relay` to a separate Linux/KVM host.

```text
analysis VM → Linux DAST VM → Linux/gVisor
                           └→ Windows KVM host → nested Windows
```

The SSH settings for the second arrow live not in the analysis pod environment variables but in the Linux DAST VM's
`/etc/hyena-dast/windows-remote.json`. Here is an example. The key itself goes in neither the JSON nor
Git; only the file path is written.

```json
{
  "destination": "dast-runner@10.0.0.42",
  "identity_file": "/etc/hyena-dast/windows-ssh-key",
  "known_hosts_file": "/etc/hyena-dast/windows-known-hosts",
  "runtime_root": "/opt/hyena/dast",
  "python": "/usr/bin/python3",
  "port": 22
}
```

The relay always keeps host key checking strict and does not let a package decide the destination, key, or command.
The Windows KVM host does not need the full worker, SAST, or LLM, only `runtime/PyPI` and `runtime/dast_common`,
plus the KVM/libvirt base image setup. The common `AnalysisReport` JSON that `dast-win` produces
comes back in the order Windows KVM host, Linux DAST VM, analysis VM and goes unchanged into the existing `SignalBundle` conversion and the LLM stage.
The sample, raw run, and report on each hop are deleted after retrieval.

Set `PYPI_WINDOWS_RUNTIME_ENABLED=true` on the analysis worker only after the Windows host's doctor and synthetic smoke, the
internal SSH firewall allowance between the two servers, and the relay setup above have all been verified.

The VM-side runtime is brought in line with the repository by `scripts/sync_runtime_to_vm.py`. Each time it starts, the analysis pod
pushes the runtime inside its image to the VM (`--apply`), and if that fails it stops without attesting.

PyPI DAST also observes the installation of the package's dependencies. The sandbox VM has no outbound communication, so
the sinkhole receives requests for `pypi.org` and `files.pythonhosted.org` and passes them to the analysis pod's `pypi-relay` (`pypi_relay.py`,
port 8765). The relay serves only the index for names on the dependency list computed from registry metadata before the run (plus common build
requirements), and only files that match the SHA-256 written in the index it served itself.

npm DAST also receives dependencies through the same relay (`npm_relay.py`, same server, port, and token). Before the run, the analysis
pod reads only the target tarball's `package.json`, follows version ranges through registry metadata, and builds the list of
names that will be installed (up to 2,000). For each run, the VM host starts a front door
(`runtime/npm/collectors/registry-front.py`) on port 8443 of that run's gateway address, and the sandbox's npm uses only that front door as
its registry. The front door passes only GET and HEAD to the relay, and the relay serves metadata only for names on the allowlist and
serves only tarballs listed in the metadata it served itself, after checking integrity (sha512). The token goes to the VM over
standard input, not on the command line, and does not enter the container. When the install ends, the front door is taken down.
If dependencies cannot be fetched or a dependency build fails, npm rolls everything back and the sandbox installs only the target package
offline. This case, and requests the relay could not serve (outside the allowlist, not in the registry), are recorded as observation gaps (`dependencies_not_installed`,
`registry_requests_not_served`). The npm relay is off by default and is turned on only by setting
`HYENA_NPM_RELAY=1` in the pod environment. While it is off, npm installs offline only, as before.

PyPI installs the local artifact and does not itself query the registry, WHOIS, or reputation services. If the relay is
not on, it runs in offline mode and installs only files in the work path. If it is on, dependencies are also received only through the relay above.
npm samples and logs are also recorded only in the designated work path. A real malicious package
may be run only in a separately approved and verified DAST sandbox, never on the host.

The runtimes include Zip Slip and analysis ID path traversal protection for PyPI, a parent-level timeout for npm, per-run network
address records, and linking of observed facts that are close in time. This linking is only a review clue and is not
a verdict. A reputation lookup that talks to the npm registry for real would conflict with this repository's safety policy and is
not used. All DNS, including the registry, goes to the per-run sinkhole, TCP/UDP is
blocked by per-run DNAT, and other IP protocols are blocked by FORWARD drop rules. Instead of a static `resolv.conf`,
a file matched to each run's isolated subnet is generated in the `data/` work path.

The per-run subnet is not left to Docker IPAM. It is chosen from the `10.86.x.0/24` (npm) and `10.87.x.0/24` (PyPI) pools,
and before choosing, `ip -o addr` checks whether it overlaps the machine's actual interface addresses.
Taking an overlapping range would hide the VM's own gateway and make the VM unreachable from the host.

The sinkhole server (`sandbox/netsim/`) issues leaf certificates on the fly per SNI. The certificate
needs `extendedKeyUsage=serverAuth` for OpenSSL-family clients (`curl`, `wget`) to accept it,
and the serial file must be created at a path writable from a read-only container. If either is missing, the
TLS handshake breaks and **the request contents are recorded nowhere**. The run looks like it succeeded
while only the evidence disappears. `run.sh` checks that the sinkhole is actually listening on 80 and 443,
and aborts that run if it is not.

## Candidate selection (`dast-eligibility-v4`)

Not every package is run. `eligibility.py` chooses by looking only at SAST evidence, and rejects input that has evaluation identifiers
(`sample_id`, `ground_truth`, and so on) mixed in. A package is selected if any one of these applies, checked in this order:

1. A HIGH or CRITICAL severity signal, a risk tier (`credential`, `evasion`, `exfil`, `high_confidence`),
   SAST's `escalate_to_dast` or `high_confidence_malicious` hint, or a complete static behavior chain.
2. A signal saying that it cannot be seen through static analysis. Right now this is just `dependency-only-delivery`
   (a package with almost no code of its own that only declares dependencies). It is weak as evidence of risk but strong as a reason to run it (v4).
3. **Both** a signal about when the code runs (install lifecycle hook, PyPI install hook, and so on) and a signal about what it does
   after running (spawn, eval, base64 decoding, and so on) are present (v2).
4. **npm only**: a risky-behavior signal alone is enough to select. The npm runtime actually loads the
   package with a require probe after install, so code at module top level or in the main export runs even without an install trigger (v3).
5. **npm only**: an install trigger alone, with no behavior signal, is enough to select. If static analysis found
   no behavior, running the package is the only way to learn about it (v4).

If none applies, the result is `skipped` with `no_eligible_static_evidence`. The two npm-only paths are not used for PyPI.

Widening selection has a cost: packages that were skipped before are now run, which adds run time per package, and benign
packages with incomplete observation can move from benign confirmation to human review. Results of running the
selection on a benchmark are not published here; see the [evaluation methodology](../../docs/evaluation/README.md) for how
such changes are measured.

## Safety gates

Besides enabling execution, both evidence-only candidate selection and `DastSafetyProfile` are required.
`scripts/isolation/dast_vm_readiness.sh` checks gVisor, firewall, mounts, credentials, leftover containers and
networks, and the synthetic smoke, and produces a short-lived attestation. When the analysis pod connects to the VM, it
reads the machine on the spot with `sandbox_attestation.py` and writes the attestation, and it must pass the same validator
(`vm_readiness.py`). Items that could not be read are recorded as false, and if any required item is
false, no attestation is made. The run-count approval does not trust this file;
it is combined in from a separate environment variable. The profile
verifies the approved executor, Linux and gVisor-family isolation, socket/mount, non-root, capability, read-only root,
resource limits, metadata/credential, egress/sinkhole, per-run isolation, cleanup, synthetic smoke, and
the run count. If any one is missing, it returns a `blocked` bundle and does not call the
executor. The detailed checklist is in [DAST Safety Gate](../../docs/security/dast-safety-gate.md).
