# Host eBPF collector

Host eBPF is an optional boundary collector. It does not replace gVisor application telemetry.

It is implemented as `EbpfCollector` in `../backend/app/collectors.py`: a `bpftrace` script started
with `sudo -n` (the setup script registers the NOPASSWD entry). Its observations are recorded in
`behavior.host_boundary` for cross-checking only and never feed the analyzer's scoring.

It may observe:

- runsc/container lifecycle
- host-visible process activity
- host-visible networking
- cgroup correlation

When kernel support, `bpftrace`, or privileges are missing, the collector must record why in its
status (for example `bpftrace not installed`) instead of producing events. It must never synthesize events.

```bash
bpftool feature probe
uname -r
cat /sys/fs/cgroup/cgroup.controllers
```
