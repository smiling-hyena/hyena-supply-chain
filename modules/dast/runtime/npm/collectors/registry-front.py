#!/usr/bin/env python3
"""The npm registry front: npm's one way to its dependencies, for one run.

npm in the sandbox is pointed at http://<this run's gateway>:8443/. This process, on the
DAST VM host, takes those requests and hands them to the analysis plane's registry relay
(hyena_dast.npm_relay) over the host's one outbound rule, adding the relay token and this
run's key. The relay decides what is served; this front only refuses what is plainly not a
registry read, and writes one JSON line per request to stdout so the run keeps a record of
what npm fetched and what was refused.

It runs on the host rather than inside the netsim sidecar because the sidecar sits on the
run's isolated network, and a sandboxed container's traffic that leaves the host goes
through FORWARD, where everything is sent to the sinkhole. The host's own traffic is what
the firewall lets through to the relay (the DAST VM startup script).

Configuration comes from the environment, not argv, so the token is not in `ps`:
NPM_REGISTRY_RELAY_URL, NPM_REGISTRY_RELAY_TOKEN, NPM_REGISTRY_RELAY_KEY.

Usage: registry-front.py [--hyena-npm-registry-front] <listen-ip> <port>
(the flag only marks the process for sandbox/reap-orphans.sh)
"""

from __future__ import annotations

import http.client
import json
import os
import re
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

TOKEN_HEADER = "X-Hyena-Relay-Token"
FRONT_BASE_HEADER = "X-Hyena-Front-Base"
MAX_RELAYED_BYTES = 160 * 1024 * 1024
RELAY_TIMEOUT_S = 90
HEALTH_TIMEOUT_S = 5
_PATH = re.compile(r"^/[A-Za-z0-9@%._~/-]{1,600}$")
_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")

_LOG_LOCK = threading.Lock()


def log(**fields: object) -> None:
    fields = {"time": datetime.now(timezone.utc).isoformat(), **fields}
    with _LOG_LOCK:
        sys.stdout.write(json.dumps(fields, sort_keys=True) + "\n")
        sys.stdout.flush()


def relay_target(url: str) -> tuple[str, int] | None:
    parts = urlsplit(url)
    if parts.scheme != "http" or not parts.hostname:
        return None
    return parts.hostname, parts.port or 80


def relay_healthy(target: tuple[str, int], token: str) -> str | None:
    """None when the relay answers its health check, else why not."""

    try:
        connection = http.client.HTTPConnection(*target, timeout=HEALTH_TIMEOUT_S)
        connection.request("GET", "/health", headers={TOKEN_HEADER: token})
        response = connection.getresponse()
        response.read(64)
        connection.close()
    except (OSError, http.client.HTTPException, ValueError) as error:
        # ValueError: a token http.client refuses to put in a header.
        return f"relay unreachable: {error}"
    if response.status != 200:
        return f"relay health check returned {response.status}"
    return None


def allowed(method: str, path: str) -> bool:
    return method in ("GET", "HEAD") and bool(_PATH.fullmatch(path)) and ".." not in path


def make_handler(target: tuple[str, int], token: str, key: str, front_base: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "hyena-npm-registry-front"
        protocol_version = "HTTP/1.0"

        def log_message(self, format: str, *args: object) -> None:
            return  # one JSON line per request instead, below

        def _send(self, status: int, content_type: str, body: bytes, head: bool) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def _relay(self) -> None:
            method, path = self.command, self.path
            head = method == "HEAD"
            client = self.client_address[0]
            if not allowed(method, path):
                log(client=client, method=method, path=path[:600], status=403, bytes=0, refused_by="front")
                self._send(403, "text/plain", b"not a registry read\n", head)
                return
            try:
                connection = http.client.HTTPConnection(*target, timeout=RELAY_TIMEOUT_S)
                connection.request(
                    method,
                    f"/npm/{key}{path}",
                    headers={TOKEN_HEADER: token, FRONT_BASE_HEADER: front_base},
                )
                response = connection.getresponse()
                body = response.read(MAX_RELAYED_BYTES + 1)
                connection.close()
            except (OSError, http.client.HTTPException) as error:
                log(client=client, method=method, path=path, status=502, bytes=0, error=str(error)[:300])
                self._send(502, "text/plain", b"relay unreachable\n", head)
                return
            status = response.status
            if len(body) > MAX_RELAYED_BYTES:
                status, body = 502, b""
            content_type = response.getheader("Content-Type") or "application/octet-stream"
            entry = {"client": client, "method": method, "path": path, "status": status, "bytes": len(body)}
            if status >= 400:
                entry["reason"] = body[:200].decode("utf-8", "replace").strip()
            log(**entry)
            self._send(status, content_type, body, head)

        do_GET = do_HEAD = _relay

        def _refuse(self) -> None:
            log(client=self.client_address[0], method=self.command, path=self.path[:600], status=405, bytes=0, refused_by="front")
            self._send(405, "text/plain", b"GET only\n", False)

        do_POST = do_PUT = do_DELETE = do_PATCH = _refuse

    return Handler


def main(argv: list[str]) -> int:
    arguments = [a for a in argv[1:] if a != "--hyena-npm-registry-front"]
    if len(arguments) != 2:
        print("usage: registry-front.py [--hyena-npm-registry-front] <listen-ip> <port>", file=sys.stderr)
        return 2
    listen, port = arguments[0], int(arguments[1])
    url = os.environ.get("NPM_REGISTRY_RELAY_URL", "")
    token = os.environ.get("NPM_REGISTRY_RELAY_TOKEN", "")
    key = os.environ.get("NPM_REGISTRY_RELAY_KEY", "")
    target = relay_target(url)
    if target is None or not token or not _KEY.fullmatch(key):
        log(event="not_started", reason="relay url, token or key missing or malformed")
        return 2
    problem = relay_healthy(target, token)
    if problem is not None:
        log(event="not_started", reason=problem)
        return 3
    server = ThreadingHTTPServer((listen, port), make_handler(target, token, key, f"http://{listen}:{port}"))
    server.daemon_threads = True
    log(event="listening", listen=listen, port=port)
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
