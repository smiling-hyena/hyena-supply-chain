import hashlib
import http.client
import ipaddress
import json
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from dast_common.certificates import issue_leaf_certificate, safe_host as _safe_host
from dast_common.request_evidence import lowercase_headers

_OPENSSL_TIMEOUT = 15
_DOCKER_TIMEOUT = 20
# Far from Docker's default pool (172.17.0.0/16 upward) and from the ranges a hypervisor host
# switch or an office LAN usually hands out. Override only with a range this machine does not use.
_SUBNET_POOL_PREFIX = "10.87"
_IPTABLES_TIMEOUT = 10
_CERT_DAYS = "2"  # ephemeral: regenerated every analysis, discarded with the workspace — never a lasting trust anchor
_MAX_REQUEST_BYTES = 65536
_ACCEPT_POLL_S = 0.5
_CONN_TIMEOUT_S = 5
_PYPI_REGISTRY_HOSTS = ("pypi.org", "files.pythonhosted.org")
# The registry front: pip is pointed at https://pypi.org:8443/simple when a relay is
# configured, and index pages come back rewritten to files.pythonhosted.org:8443. A port of
# its own is what lets registry traffic be told apart from anything the package does -- a
# connect to (sinkhole, 8443) is pip talking to the relay. Everything that arrives here is
# validated and handed to the analysis plane's relay (hyena_dast.pypi_relay); nothing from
# this machine goes to PyPI directly.
REGISTRY_FRONT_PORT = 8443
RELAY_TOKEN_HEADER = "X-Hyena-Relay-Token"
_RELAY_HEALTH_TIMEOUT_S = 3
_RELAY_TIMEOUT_S = 90
_MAX_RELAYED_BYTES = 160 * 1024 * 1024

# Body/header patterns worth flagging as "this looks like it's exfiltrating a secret" — deliberately
# simple substring/regex matching (no ML), mirrors the plain-heuristic style used throughout signals.py.
# Kept as a standalone pure function (not called from the capture path below) so signals.py can run it
# over the raw captures at signal-extraction time — netsim.json itself stays a pure, unopinionated record
# of what was seen, matching the raw-vs-derived split used everywhere else in this pipeline.
_CRED_PATTERNS = {
    "aws_access_key_id": re.compile(rb"AKIA[0-9A-Z]{16}"),
    "private_key_pem": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "bearer_token": re.compile(rb"Authorization:\s*Bearer\s+[A-Za-z0-9\-_.]{20,}", re.IGNORECASE),
    "secret_like_assignment": re.compile(rb"\b[A-Z][A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_KEY|ACCESS_KEY)[A-Z0-9_]*\s*[:=]\s*[\"']?[^\s\"'&]{6,}", re.IGNORECASE),
}


def scan_credential_patterns(head: bytes, body: bytes) -> list[dict[str, str]]:
    """Pure function (no sockets/openssl involved) so this is unit-testable on its own."""
    blob = head + b"\n" + body
    matches = []
    for name, pattern in _CRED_PATTERNS.items():
        found = pattern.search(blob)
        if found:
            matches.append({"pattern": name, "preview": found.group(0)[:80].decode("utf-8", errors="replace")})
    return matches


def _dns_question(query: bytes) -> tuple[str, int, bytes] | None:
    """Returns the uncompressed first question as (lowercase name, qtype, wire question)."""
    if len(query) < 12 or struct.unpack(">H", query[4:6])[0] < 1:
        return None
    pos = 12
    labels: list[str] = []
    try:
        while query[pos] != 0:
            length = query[pos]
            # Compression pointers are valid in responses but should not occur in a client's first
            # question. Reject them instead of following attacker-controlled offsets recursively.
            if length & 0xC0:
                return None
            pos += 1
            labels.append(query[pos : pos + length].decode("ascii"))
            pos += length
        name_end = pos + 1
        qtype = struct.unpack(">H", query[name_end : name_end + 2])[0]
        end = name_end + 4
    except (IndexError, UnicodeDecodeError, struct.error):
        return None
    return ".".join(labels).lower().rstrip("."), qtype, query[12:end]


def build_dns_a_response(query: bytes, answer_ip: str) -> bytes | None:
    """Builds a DNS response answering an A query with a single record pointing at answer_ip.

    Non-A queries (AAAA,
    etc.) get a clean NODATA reply (no answer section) instead of an A-record stuffed into a mismatched
    answer, since some stub resolvers treat a broken/mismatched AAAA answer as a hard failure for the
    whole lookup rather than just "no IPv6". Returns None for a malformed query rather than raising, since
    this reads untrusted bytes off the wire."""
    parsed = _dns_question(query)
    if parsed is None:
        return None
    txid = query[:2]
    _, qtype, question = parsed
    if qtype != 1:
        return txid + b"\x81\x80" + struct.pack(">HHHH", 1, 0, 0, 0) + question
    header = txid + b"\x81\x80" + struct.pack(">HHHH", 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 30, 4) + socket.inet_aton(answer_ip)
    return header + question + answer


def build_routed_dns_response(
    query: bytes, sinkhole_ip: str, allowed_ips: dict[str, list[str]],
) -> bytes | None:
    """Routes only the two official PyPI hosts to their real resolved IPv4 addresses.

    Every other name still resolves to the local sinkhole. Matching is exact: a malicious dependency
    cannot escape by asking for ``pypi.org.attacker.example``.
    """
    parsed = _dns_question(query)
    if parsed is None:
        return None
    name, _, _ = parsed
    real = allowed_ips.get(name, [])
    return build_dns_a_response(query, real[0] if real else sinkhole_ip)


def resolve_registry_ipv4() -> dict[str, list[str]]:
    """Resolves the official registry hosts on the host before the sandbox DNS takes over."""
    resolved: dict[str, list[str]] = {}
    for hostname in _PYPI_REGISTRY_HOSTS:
        addresses = {
            item[4][0]
            for item in socket.getaddrinfo(hostname, 443, socket.AF_INET, socket.SOCK_STREAM)
        }
        resolved[hostname] = sorted(addresses, key=ipaddress.IPv4Address)
    return resolved


def _decode_body_preview(data: bytes) -> str:
    """utf-8 first, hex fallback — lossless (unlike errors="replace", which discards the original bytes
    of anything that fails to decode)."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.hex()


_QTYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}


def dns_log_records(query: bytes, client_ip: str | None, sinkhole_ip: str, allowed_ips: dict[str, list[str]], time: str) -> list[dict[str, Any]]:
    """npm's dns.log entries (npm/analysis/extractor/rawlogs.go dnsEvent): one "query" per question, plus
    a "reply" for the A record build_routed_dns_response actually answers with."""
    parsed = _dns_question(query)
    if parsed is None:
        return []
    name, qtype, _ = parsed
    records: list[dict[str, Any]] = [{"time": time, "kind": "query", "q_type": _QTYPE_NAMES.get(qtype, str(qtype)), "domain": name, "from": client_ip}]
    if qtype == 1:
        real = allowed_ips.get(name, [])
        records.append({"time": time, "kind": "reply", "domain": name, "address": real[0] if real else sinkhole_ip})
    return records


def capture_host(record: dict[str, Any]) -> str | None:
    """The host a captured request was addressed to: its TLS SNI, else the plain-HTTP Host header."""
    if record.get("sni"):
        return record["sni"]
    for key, value in (record.get("headers") or {}).items():
        if key.lower() == "host":
            return str(value).split(":")[0]
    return None


class Sinkhole:
    """Allows official PyPI downloads and forces every other outbound connection into a local listener.

    The container's DNS returns real addresses only for pypi.org and files.pythonhosted.org and returns our
    own IP for every other name. A host-level iptables NAT rule exempts HTTPS to those resolved addresses,
    then DNATs
    every other packet from this analysis's own docker network to us too, which catches code that skips
    DNS and connects to a hardcoded IP directly (a DNS-only sinkhole can't see that at all). The sinkhole
    never relays traffic. A fresh docker network + NAT chain is created
    per analysis (not a single fixed subnet) so concurrent analyses don't collide. Follows the same
    start()/stop()/status lifecycle as the other collectors (PcapCollector, EbpfCollector)."""

    name = "sinkhole"

    def __init__(
        self,
        workspace: Path,
        analysis_id: str,
        allow_registry: bool = False,
        relay: dict[str, str] | None = None,
    ):
        self.workspace = workspace
        # {"url", "token", "key"} for the analysis plane's PyPI relay, or None. Only used when
        # it answers its health check at start; relay_active says whether it did.
        self.relay = relay if relay and all(relay.get(k) for k in ("url", "token", "key")) else None
        self.relay_active = False
        self.relay_status = "not configured" if self.relay is None else "not checked"
        self._registry_fetches: list[dict[str, Any]] = []
        # Off: no PyPI passthrough at all -- every name resolves to the sinkhole and every
        # connection is intercepted, the way this repository's offline analysis VM runs.
        self.allow_registry = allow_registry
        self.ca_key = workspace / "mitm-ca.key"
        self.ca_pem = workspace / "mitm-ca.pem"
        self.resolv_conf = workspace / "sinkhole-resolv.conf"
        suffix = re.sub(r"[^A-Za-z0-9]", "", analysis_id)[:8].lower() or "default"
        self.docker_network = f"dast-sh-{suffix}"
        self._nat_chain = f"DAST_SH_{suffix.upper()}"
        self._nat_subnet: str | None = None
        self.bind_ip = "127.0.0.1"
        self.active = False
        self.status = "not started"
        self._network_created = False
        self.bridge_interface: str | None = None
        self.subnet: str | None = None
        self.allowed_ips: dict[str, list[str]] = {}
        self._nat_installed = False
        self._leaf_cache: dict[str, ssl.SSLContext] = {}
        self._sockets: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        # Per-connection handler threads (_handle_http/_accept_tls), spawned one-per-request by
        # _serve_plain/_serve_tls -- separate from self._threads (the 3 fixed listener threads)
        # because there can be any number of these. Never tracked here before, so stop() never
        # joined them: a connection still mid-flight (up to _CONN_TIMEOUT_S) when the caller
        # decided to stop could leave a live daemon thread behind after stop() returns.
        self._conn_threads: list[threading.Thread] = []
        self._captures: list[dict[str, Any]] = []
        self._dns_log: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._stop_flag = threading.Event()

    def _run(self, cmd: list[str], timeout: int = _OPENSSL_TIMEOUT) -> subprocess.CompletedProcess:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    def _generate_ca(self) -> bool:
        result = self._run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(self.ca_key), "-out", str(self.ca_pem), "-days", _CERT_DAYS, "-subj", "/CN=pypi-dast-mitm-ca"])
        return result.returncode == 0 and self.ca_pem.exists()

    def _host_networks(self) -> list[ipaddress.IPv4Network]:
        """This machine's own IPv4 networks, ignoring docker's own bridges."""
        listing = self._run(["ip", "-4", "-o", "addr", "show"], timeout=10)
        networks: list[ipaddress.IPv4Network] = []
        for line in listing.stdout.splitlines():
            fields = line.split()
            if len(fields) < 4 or fields[1].startswith(("docker", "br-", "veth")):
                continue
            try:
                networks.append(ipaddress.IPv4Interface(fields[3]).network)
            except ValueError:
                continue
        return networks

    def _create_docker_network(self) -> bool:
        # Docker's IPAM allocator only avoids collisions with other *Docker* networks; it does not know
        # about this machine's own interfaces, and its default pool (172.17.0.0/16 upward) runs straight
        # through the range a hypervisor's default switch hands out. When that collides, the analysis VM can route host-bound traffic into a container
        # bridge and become unreachable.
        # So the subnet is chosen here, from a pool checked against the real interfaces first. Each
        # analysis still gets its own subnet, so concurrent analyses stay independent.
        host_networks = self._host_networks()
        for octet in range(256):
            candidate = ipaddress.IPv4Network(f"{_SUBNET_POOL_PREFIX}.{octet}.0/24")
            if any(candidate.overlaps(existing) for existing in host_networks):
                continue
            result = self._run(
                ["docker", "network", "create", "--subnet", str(candidate), self.docker_network],
                timeout=_DOCKER_TIMEOUT,
            )
            if result.returncode == 0:
                self._network_created = True
                return True
        self._network_created = False
        return False

    def _network_gateway_and_subnet(self) -> tuple[str, str] | None:
        result = self._run(["docker", "network", "inspect", self.docker_network, "--format", "{{(index .IPAM.Config 0).Gateway}} {{(index .IPAM.Config 0).Subnet}}"], timeout=10)
        if result.returncode != 0 or not result.stdout.strip():
            return None
        parts = result.stdout.strip().split()
        return (parts[0], parts[1]) if len(parts) == 2 else None

    def _network_bridge_interface(self) -> str | None:
        result = self._run(["docker", "network", "inspect", self.docker_network, "--format", "{{.Id}}"], timeout=10)
        network_id = result.stdout.strip()
        if result.returncode != 0 or len(network_id) < 12:
            return None
        return f"br-{network_id[:12]}"

    def _input_rules(self, subnet: str) -> list[list[str]]:
        """What the sandbox subnet may reach on this host: the sinkhole's own sockets, nothing else.

        The DNAT below delivers every connection to this host, so it passes the host's INPUT
        chain. On a host whose INPUT policy is ACCEPT that is invisible; on a
        cloud analysis VM, which denies inbound by default, every redirected request would die
        there and the sinkhole would capture nothing. Scoped to this run's subnet, address and ports, and removed with
        the NAT rules.
        """
        ports = [("udp", "53"), ("tcp", "80"), ("tcp", "443")]
        if self.relay is not None:
            ports.append(("tcp", str(REGISTRY_FRONT_PORT)))
        return [
            ["-s", subnet, "-d", self.bind_ip, "-p", proto, "--dport", port, "-j", "ACCEPT"]
            for proto, port in ports
        ]

    def _setup_nat(self, subnet: str) -> bool:
        commands = [
            ["iptables", "-w", "10", "-t", "nat", "-N", self._nat_chain],
            ["iptables", "-w", "10", "-t", "nat", "-A", self._nat_chain, "-d", self.bind_ip, "-j", "RETURN"],  # don't DNAT traffic already headed to us
            *[
                ["iptables", "-w", "10", "-t", "nat", "-A", self._nat_chain,
                 "-p", "tcp", "-d", address, "--dport", "443", "-j", "RETURN"]
                for address in sorted({ip for addresses in self.allowed_ips.values() for ip in addresses}, key=ipaddress.IPv4Address)
            ],
            ["iptables", "-w", "10", "-t", "nat", "-A", self._nat_chain, "-j", "DNAT", "--to-destination", self.bind_ip],
            ["iptables", "-w", "10", "-t", "nat", "-I", "PREROUTING", "-s", subnet, "-j", self._nat_chain],
        ]
        # Recorded before they go in, so a failure halfway still has them torn down.
        self._nat_subnet = subnet
        self._nat_installed = True
        commands += [["iptables", "-w", "10", "-I", "INPUT", *rule] for rule in self._input_rules(subnet)]
        for cmd in commands:
            if self._run(cmd, timeout=_IPTABLES_TIMEOUT).returncode != 0:
                return False
        return True

    def _teardown_nat(self) -> None:
        if not self._nat_installed:
            return
        for rule in self._input_rules(self._nat_subnet):
            self._run(["iptables", "-w", "10", "-D", "INPUT", *rule], timeout=_IPTABLES_TIMEOUT)
        self._run(["iptables", "-w", "10", "-t", "nat", "-D", "PREROUTING", "-s", self._nat_subnet, "-j", self._nat_chain], timeout=_IPTABLES_TIMEOUT)
        self._run(["iptables", "-w", "10", "-t", "nat", "-F", self._nat_chain], timeout=_IPTABLES_TIMEOUT)
        self._run(["iptables", "-w", "10", "-t", "nat", "-X", self._nat_chain], timeout=_IPTABLES_TIMEOUT)

    def _remove_docker_network(self) -> None:
        if self._network_created:
            self._run(["docker", "network", "rm", self.docker_network], timeout=_DOCKER_TIMEOUT)

    def _leaf_context(self, safe_hostname: str) -> ssl.SSLContext:
        """Cache a TLS context for each validated SNI hostname."""
        with self._lock:
            ctx = self._leaf_cache.get(safe_hostname)
            if ctx is not None:
                return ctx
            leaf_pem, leaf_key = issue_leaf_certificate(
                safe_hostname, self.workspace, self.ca_pem, self.ca_key, days=int(_CERT_DAYS)
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(leaf_pem), keyfile=str(leaf_key))
            self._leaf_cache[safe_hostname] = ctx
            return ctx

    def _sni_callback(self, sslsock: ssl.SSLSocket, server_name: str | None, ssl_context: ssl.SSLContext) -> None:
        sslsock._sinkhole_host = server_name or "unknown-no-sni"  # raw value, only ever used for logging
        try:
            sslsock.context = self._leaf_context(_safe_host(server_name))
        except (OSError, ssl.SSLError):
            pass  # leaf issuance failed -> handshake will fail on an unconfigured context; connection just drops

    def _cleanup_partial(self) -> None:
        self._teardown_nat()
        for s in self._sockets:
            try:
                s.close()
            except OSError:
                pass
        self._sockets = []
        self._remove_docker_network()

    def start(self) -> None:
        if shutil.which("openssl") is None:
            self.status = "openssl not installed"
            return
        if self.allow_registry:
            try:
                self.allowed_ips = resolve_registry_ipv4()
            except OSError as exc:
                self.status = f"PyPI registry DNS resolution failed: {exc}"
                return
            missing = [host for host in _PYPI_REGISTRY_HOSTS if not self.allowed_ips.get(host)]
            if missing:
                self.status = f"PyPI registry DNS resolution returned no IPv4 address: {', '.join(missing)}"
                return
        else:
            self.allowed_ips = {}
        if not self._generate_ca():
            self.status = "CA generation failed (openssl req -x509 did not produce a cert)"
            return
        if not self._create_docker_network():
            self.status = "docker network creation failed"
            return
        gateway_subnet = self._network_gateway_and_subnet()
        if gateway_subnet is None:
            self._cleanup_partial()
            self.status = "could not determine docker network gateway/subnet"
            return
        self.bind_ip, subnet = gateway_subnet
        self.subnet = subnet
        self.bridge_interface = self._network_bridge_interface()
        if self.bridge_interface is None:
            self._cleanup_partial()
            self.status = "could not determine docker bridge interface"
            return
        self.resolv_conf.write_text(
            f"nameserver {self.bind_ip}\noptions timeout:1 attempts:1\n",
            encoding="ascii",
        )
        self.resolv_conf.chmod(0o444)
        opened: list[socket.socket] = []
        try:
            dns_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            dns_sock.bind((self.bind_ip, 53))
            opened.append(dns_sock)
            http_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            http_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            http_sock.bind((self.bind_ip, 80))
            http_sock.listen(16)
            opened.append(http_sock)
            https_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            https_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            https_sock.bind((self.bind_ip, 443))
            https_sock.listen(16)
            opened.append(https_sock)
            registry_sock = None
            if self.relay is not None and self._relay_healthy():
                registry_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                registry_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                registry_sock.bind((self.bind_ip, REGISTRY_FRONT_PORT))
                registry_sock.listen(16)
                opened.append(registry_sock)
        except PermissionError:
            self._sockets = opened
            self._cleanup_partial()
            self.status = "permission denied: setcap cap_net_bind_service+ep on python3 (see scripts/setup_ubuntu.sh)"
            return
        except OSError as exc:
            self._sockets = opened
            self._cleanup_partial()
            self.status = f"bind failed: {exc}"
            return
        self._sockets = opened
        if not self._setup_nat(subnet):
            self._cleanup_partial()
            self.status = "permission denied: setcap cap_net_admin+ep on iptables (see scripts/setup_ubuntu.sh)"
            return
        base_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        base_ctx.sni_callback = self._sni_callback
        self._threads = [
            threading.Thread(target=self._serve_dns, args=(dns_sock,), daemon=True),
            threading.Thread(target=self._serve_plain, args=(http_sock,), daemon=True),
            threading.Thread(target=self._serve_tls, args=(https_sock, base_ctx), daemon=True),
        ]
        if registry_sock is not None:
            self._threads.append(
                threading.Thread(
                    target=self._serve_tls, args=(registry_sock, base_ctx, True), daemon=True
                )
            )
            self.relay_active = True
        for t in self._threads:
            t.start()
        self.active = True
        registry = "PyPI registry allowed" if self.allow_registry else "no registry passthrough"
        self.status = f"capturing ({registry}, bind {self.bind_ip}, network {self.docker_network})"

    def _serve_dns(self, sock: socket.socket) -> None:
        sock.settimeout(_ACCEPT_POLL_S)
        while not self._stop_flag.is_set():
            try:
                data, addr = sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                return
            response = build_routed_dns_response(data, self.bind_ip, self.allowed_ips)
            records = dns_log_records(data, addr[0], self.bind_ip, self.allowed_ips, datetime.now(timezone.utc).isoformat())
            with self._lock:
                self._dns_log.extend(records)
            if response:
                try:
                    sock.sendto(response, addr)
                except OSError:
                    pass

    def _serve_plain(self, listen_sock: socket.socket) -> None:
        listen_sock.settimeout(_ACCEPT_POLL_S)
        while not self._stop_flag.is_set():
            try:
                conn, _ = listen_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            handler = threading.Thread(target=self._handle_http, args=(conn, "unknown-http", 80), daemon=True)
            with self._lock:
                self._conn_threads.append(handler)
            handler.start()

    def _serve_tls(self, listen_sock: socket.socket, base_ctx: ssl.SSLContext, registry: bool = False) -> None:
        listen_sock.settimeout(_ACCEPT_POLL_S)
        while not self._stop_flag.is_set():
            try:
                conn, _ = listen_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            handler = threading.Thread(target=self._accept_tls, args=(conn, base_ctx, registry), daemon=True)
            with self._lock:
                self._conn_threads.append(handler)
            handler.start()

    def _accept_tls(self, conn: socket.socket, base_ctx: ssl.SSLContext, registry: bool = False) -> None:
        try:
            conn.settimeout(_CONN_TIMEOUT_S)
            tls_conn = base_ctx.wrap_socket(conn, server_side=True)
        except (ssl.SSLError, OSError):
            conn.close()
            return
        hostname = getattr(tls_conn, "_sinkhole_host", "unknown-no-sni")
        if registry:
            self._handle_registry(tls_conn, hostname)
        else:
            self._handle_http(tls_conn, hostname, 443)

    def _relay_target(self) -> tuple[str, int] | None:
        if self.relay is None:
            return None
        parts = urlsplit(self.relay["url"])
        if parts.scheme != "http" or not parts.hostname:
            return None
        return parts.hostname, parts.port or 80

    def _relay_healthy(self) -> bool:
        """One GET /health with the token. A relay that does not answer leaves the run offline."""
        target = self._relay_target()
        if target is None or self.relay is None:
            self.relay_status = "relay url is not http://host:port"
            return False
        try:
            connection = http.client.HTTPConnection(*target, timeout=_RELAY_HEALTH_TIMEOUT_S)
            connection.request("GET", "/health", headers={RELAY_TOKEN_HEADER: self.relay["token"]})
            response = connection.getresponse()
            response.read(64)
            connection.close()
        except (OSError, http.client.HTTPException) as exc:
            self.relay_status = f"relay unreachable: {exc}"
            return False
        if response.status != 200:
            self.relay_status = f"relay health check returned {response.status}"
            return False
        self.relay_status = "active"
        return True

    def _handle_registry(self, sock: socket.socket, sni: str) -> None:
        """pip, asking the registry for an index page or a file. Validated, then relayed.

        Only GET/HEAD, only the two registry hosts, and the Host header must agree with the
        TLS name. Anything else is recorded like any other intercepted request -- it is not
        pip -- and refused.
        """
        try:
            sock.settimeout(_RELAY_TIMEOUT_S)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < _MAX_REQUEST_BYTES:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            head = buf.partition(b"\r\n\r\n")[0].decode("latin-1", errors="replace")
            request_line, *header_lines = head.splitlines() or [""]
            method, _, rest = request_line.partition(" ")
            path = rest.split(" ")[0] if rest else ""
            headers = {}
            for line in header_lines:
                key, sep, value = line.partition(":")
                if sep:
                    headers[key.strip().lower()] = value.strip()
            host_header = headers.get("host", "").split(":")[0].lower()
            target = self._relay_target()
            valid = (
                method in ("GET", "HEAD")
                and sni in _PYPI_REGISTRY_HOSTS
                and host_header == sni
                and path.startswith("/")
                and target is not None
                and self.relay is not None
            )
            fetched_at = datetime.now(timezone.utc).isoformat()
            if not valid:
                with self._lock:
                    self._captures.append({
                        "time": fetched_at,
                        "capture_id": hashlib.sha256(f"{fetched_at}|{sni}|{method}|{path}".encode()).hexdigest()[:16],
                        "scheme": "https",
                        "sni": sni if sni != "unknown-no-sni" else None,
                        "client": None,
                        "method": method or None,
                        "path": path or None,
                        "headers": lowercase_headers(headers),
                        "body": "",
                        "declared_body_bytes": None,
                        "captured_body_bytes": 0,
                        "body_sha256": None,
                        "body_encoding": "utf-8",
                        "body_capture_status": "registry_front_refused",
                    })
                sock.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            connection = http.client.HTTPConnection(*target, timeout=_RELAY_TIMEOUT_S)
            connection.request(
                method,
                f"/pypi/{self.relay['key']}/{sni}{path}",
                headers={RELAY_TOKEN_HEADER: self.relay["token"]},
            )
            response = connection.getresponse()
            body = response.read(_MAX_RELAYED_BYTES + 1)
            connection.close()
            status = response.status if len(body) <= _MAX_RELAYED_BYTES else 502
            if status == 502 and len(body) > _MAX_RELAYED_BYTES:
                body = b""
            content_type = response.getheader("Content-Type") or "application/octet-stream"
            with self._lock:
                self._registry_fetches.append({
                    "time": fetched_at, "host": sni, "path": path, "method": method,
                    "status": status, "bytes": len(body),
                })
            reason = http.client.responses.get(status, "")
            sock.sendall(
                f"HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("latin-1")
                + (b"" if method == "HEAD" else body)
            )
        except (OSError, ssl.SSLError, socket.timeout, http.client.HTTPException):
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def registry_fetches(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._registry_fetches)

    def _handle_http(self, sock: socket.socket, hostname: str, dst_port: int) -> None:
        try:
            sock.settimeout(_CONN_TIMEOUT_S)
            try:
                client_ip = sock.getpeername()[0]
            except OSError:
                client_ip = None
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < _MAX_REQUEST_BYTES:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
            head, separator, rest = buf.partition(b"\r\n\r\n")
            headers_text = head.decode("latin-1", errors="replace")
            declared_content_length: int | None = None
            match = re.search(r"(?im)^content-length:\s*(\d+)", headers_text)
            if match:
                declared_content_length = int(match.group(1))
            read_length = min(declared_content_length or 0, _MAX_REQUEST_BYTES)
            body = rest[:_MAX_REQUEST_BYTES]
            while len(body) < read_length:
                chunk = sock.recv(min(4096, read_length - len(body)))
                if not chunk:
                    break
                body += chunk
            request_line, *header_lines = headers_text.splitlines() or [""]
            method, _, rest_of_line = request_line.partition(" ")
            path = rest_of_line.split(" ")[0] if rest_of_line else None
            headers: dict[str, str] = {}
            for line in header_lines:
                key, sep, value = line.partition(":")
                if sep:
                    headers[key.strip()] = value.strip()
            try:
                body_text = body.decode("utf-8")
                body_encoding = "utf-8"
            except UnicodeDecodeError:
                body_text = body.hex()
                body_encoding = "hex"
            transfer_encoding = next(
                (value for key, value in headers.items() if key.lower() == "transfer-encoding"),
                "",
            ).lower()
            if not separator:
                capture_status = "incomplete_headers"
            elif "chunked" in transfer_encoding:
                capture_status = "unsupported_transfer_encoding"
            elif declared_content_length is None and not body:
                capture_status = "empty"
            elif declared_content_length is None:
                capture_status = "unknown"
            elif len(body) == declared_content_length:
                capture_status = "complete" if body else "empty"
            else:
                capture_status = "partial"
            captured_hash = hashlib.sha256(body).hexdigest() if body else None
            captured_at = datetime.now(timezone.utc).isoformat()
            capture_identity = "|".join(
                str(item)
                for item in (captured_at, hostname, method, path, captured_hash)
            )
            with self._lock:
                # npm netsim's record shape (npm/sandbox/netsim/netsim.py, rawlogs.go netsimEvent).
                self._captures.append({
                    "time": captured_at,
                    "capture_id": hashlib.sha256(capture_identity.encode()).hexdigest()[:16],
                    "scheme": "https" if dst_port == 443 else "http",
                    "sni": hostname if dst_port == 443 and hostname != "unknown-no-sni" else None,
                    "client": client_ip,
                    "method": method or None,
                    "path": path,
                    "headers": lowercase_headers(headers),
                    "body": body_text,
                    "declared_body_bytes": declared_content_length,
                    "captured_body_bytes": len(body),
                    "body_sha256": captured_hash,
                    "body_encoding": body_encoding,
                    "body_capture_status": capture_status,
                })
            try:
                sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
        except (OSError, ssl.SSLError, socket.timeout):
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def stop(self) -> None:
        if not self.active:
            return
        self._stop_flag.set()
        for t in self._threads:
            t.join(timeout=2)
        with self._lock:
            conn_threads = list(self._conn_threads)
        for t in conn_threads:
            t.join(timeout=_CONN_TIMEOUT_S + 1)
        for s in self._sockets:
            try:
                s.close()
            except OSError:
                pass
        self._teardown_nat()
        self._remove_docker_network()
        # Match the final "success (...)" convention used by the other collectors.
        # Report consumers treat any other final value as a failure.
        registry = "PyPI registry allowed" if self.allow_registry else "no registry passthrough"
        self.status = f"success ({len(self._captures)} non-registry HTTP request(s) captured, {registry}, bind {self.bind_ip})"

    def records(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._captures)

    def dns_records(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._dns_log)

    def to_netsim_jsonl(self) -> str:
        """npm's netsim.json: one captured request per line. Whether the sinkhole came up at all is
        recorded in collector_status.sinkhole, so a sinkhole that never started simply writes nothing."""
        return "".join(json.dumps(record, default=str) + "\n" for record in self.records())
