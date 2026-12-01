from dataclasses import dataclass
import os
from pathlib import Path
import shutil


_REPO_ROOT = Path(__file__).resolve().parents[3]
_REPO_TRACE_COLLECTOR = _REPO_ROOT / "npm" / "sandbox" / "trace-collector" / "trace-collector"
_DEFAULT_TRACE_COLLECTOR = shutil.which("dast-trace-collector") or str(_REPO_TRACE_COLLECTOR)
_REPO_STRACE_COLLECTOR = _REPO_ROOT / "npm" / "collectors" / "gvisor-strace.py"


@dataclass(frozen=True)
class Settings:
    data_dir: Path = Path(os.getenv("DATA_DIR", "data/analyses"))
    samples_dir: Path = Path(os.getenv("SAMPLES_DIR", "samples"))
    network_mode: str = os.getenv("NETWORK_MODE", "sinkhole")
    sandbox_runtime: str = os.getenv("SANDBOX_RUNTIME", "runsc")
    trace_runtime: str = os.getenv("PYPI_TRACE_RUNTIME", "runsc-trace")
    # Resource policy belongs to deployment configuration, not the Docker command
    # builder.  Accuracy runs can give native builds more headroom while smaller
    # installations can retain a tighter limit without changing application code.
    sandbox_memory: str = os.getenv("PYPI_SANDBOX_MEMORY", "1g")
    # Native builds unpack sources and create object files under /tmp. Keep its
    # ceiling independent from the container memory limit so accuracy runs can
    # tune both without editing the Docker command builder.
    sandbox_tmpfs_size: str = os.getenv("PYPI_SANDBOX_TMPFS_SIZE", "1g")
    sandbox_image_repository: str = os.getenv("PYPI_SANDBOX_IMAGE_REPOSITORY", "dast-pypi-sandbox")
    # PyPI shares the traced runtime and its slots with npm (one socket and lock per slot).
    # PyPI intentionally reuses npm's collector/protocol implementation instead of maintaining a
    # second decoder for the same wire format.
    trace_collector_bin: Path = Path(os.getenv(
        "GVISOR_TRACE_COLLECTOR_BIN",
        _DEFAULT_TRACE_COLLECTOR,
    ))
    gvisor_trace_socket: Path = Path(os.getenv("GVISOR_TRACE_SOCKET", "/tmp/gvisor_events.sock"))
    gvisor_trace_lock: Path = Path(os.getenv("GVISOR_TRACE_LOCK", "/tmp/dast-gvisor-events.lock"))
    # One "runtime socket lock" line per traced runtime the machine registered
    # (scripts/configure_runsc_trace.py --slots). More than one lets analyses run side by
    # side. An explicit GVISOR_TRACE_SOCKET pins the single socket and ignores the table.
    trace_slot_table: Path = Path(os.getenv("GVISOR_TRACE_SLOT_TABLE", "/etc/hyena-dast/trace-slots"))
    trace_socket_pinned: bool = bool(os.getenv("GVISOR_TRACE_SOCKET"))
    # chmod has no seccheck trace point, so it is read from runsc's --strace debug log instead --
    # archived by npm's collector script, for the same reason the wire decoder is shared.
    strace_collector_script: Path = Path(os.getenv("GVISOR_STRACE_COLLECTOR", str(_REPO_STRACE_COLLECTOR)))
    # runsc-trace and every slot write their --strace logs here (configure_runsc_trace.py).
    runsc_log_dir: Path = Path(os.getenv("PYPI_RUNSC_LOG_DIR", "/var/log/runsc"))
    # Whether the sinkhole lets the sandbox reach the two official PyPI hosts (TCP 443, passed
    # through unintercepted) so pip can fetch the dependency closure. Off by default and off on
    # the analysis VM: that machine has no outbound network by design (VPC deny-egress, host
    # OUTPUT DROP, attested as egress_blocked), and a passthrough to a CDN address shared by
    # other sites would be an unobserved way out for the package under analysis. With it off,
    # pip installs from /workspace only (--no-index) and the sinkhole answers every name itself.
    pypi_registry_egress: bool = os.getenv("PYPI_SANDBOX_REGISTRY_EGRESS", "0") == "1"
    # The analysis plane's PyPI relay (hyena_dast.pypi_relay), set per run by the analysis
    # worker. With it the sandbox's pip installs the full dependency closure, but every
    # registry request is terminated by the sinkhole on its registry front port and fetched by
    # the relay against a per-analysis allowlist -- this machine itself never reaches PyPI.
    registry_relay_url: str = os.getenv("PYPI_REGISTRY_RELAY_URL", "")
    registry_relay_token: str = os.getenv("PYPI_REGISTRY_RELAY_TOKEN", "")
    registry_relay_key: str = os.getenv("PYPI_REGISTRY_RELAY_KEY", "")
    max_output_bytes: int = int(os.getenv("MAX_OUTPUT_BYTES", "65536"))
    # Packet capture must be bounded in both size and count. A package that pushes
    # bulk traffic at the sinkhole can produce a huge pcap quickly --
    # and pcap_tls reads the whole file into memory, so the size is a memory
    # ceiling as much as a disk one. Nothing downstream needs packet payloads:
    # the signals are DNS names, TLS SNI and connection endpoints, all of which
    # sit in the first bytes of a packet and in the first packets of a flow.
    #
    # 512 rather than 256 because "the first bytes" are nearly all of them: the SNI
    # of a typical ClientHello ends only a little past byte 200, so a 256-byte cap
    # leaves almost no headroom. Hostnames a few characters longer, or a couple of extra
    # TCP option bytes, would run past it and yield truncated names. 512 buys ample
    # headroom for under twice the capture size. It does NOT recover the
    # few ClientHellos whose SNI sits very late (oversized handshakes);
    # those need a much larger snaplen, which costs several times the capture size and
    # crowds pcap_tls's own read ceiling, so they stay unnamed by design.
    pcap_snaplen: int = int(os.getenv("PYPI_PCAP_SNAPLEN", "512"))
    pcap_max_packets: int = int(os.getenv("PYPI_PCAP_MAX_PACKETS", "100000"))
    # Cap on typed events kept from one analysis's remote gVisor stream. The collector still scans
    # beyond the cap so totals for subscribed syscall points and gVisor's own dropped-event count
    # remain truthful.
    max_trace_events: int = int(os.getenv("MAX_TRACE_EVENTS", "2000"))
    max_import_targets: int = int(os.getenv("MAX_IMPORT_TARGETS", "10"))
    top_packages_cache_ttl_hours: int = int(os.getenv("TOP_PACKAGES_CACHE_TTL_HOURS", "168"))
    whois_timeout: int = int(os.getenv("WHOIS_TIMEOUT", "5"))

    def validate(self) -> None:
        if self.network_mode not in {"disabled", "restricted", "full", "sinkhole"}:
            raise ValueError("NETWORK_MODE must be disabled, restricted, full, or sinkhole")
        if not self.sandbox_memory.strip():
            raise ValueError("PYPI_SANDBOX_MEMORY must be a non-empty Docker memory value")
        if not self.sandbox_tmpfs_size.strip():
            raise ValueError("PYPI_SANDBOX_TMPFS_SIZE must be a non-empty Docker size value")
        if not self.sandbox_image_repository.strip():
            raise ValueError("PYPI_SANDBOX_IMAGE_REPOSITORY must be non-empty")


settings = Settings()
