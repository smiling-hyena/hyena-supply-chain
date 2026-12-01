#!/usr/bin/env python3
# Catch-all HTTP/HTTPS responder. Everything the target container tries to
# reach resolves to
# this container's IP instead of the real internet -- so whatever the
# malware tries to send lands here instead of a real server.
#
# For HTTPS, a single fixed leaf cert isn't enough: TLS clients that verify
# the certificate (Node's https module does, by default) check the hostname
# against the cert, and a malicious package can try any domain name. So this
# mints a fresh leaf cert per SNI hostname, signed on the fly by our own CA
# (/ca-cert.pem + /ca-key.pem) -- the target image trusts that CA via
# NODE_EXTRA_CA_CERTS (see sandbox/Dockerfile), so the chain validates and
# the client actually sends its request instead of aborting the handshake.
import hashlib
import http.server
import json
import ssl
import sys
import threading
import time
from pathlib import Path

from dast_common.certificates import issue_leaf_certificate, safe_host as _safe_host
from dast_common.request_evidence import lowercase_headers

_MAX_REQUEST_BYTES = 65536


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _handle(self, method):
        declared_header = self.headers.get("Content-Length")
        invalid_content_length = False
        try:
            declared_length = int(declared_header) if declared_header else None
            if declared_length is not None and declared_length < 0:
                raise ValueError
        except ValueError:
            declared_length = None
            invalid_content_length = True
        read_length = min(declared_length or 0, _MAX_REQUEST_BYTES)
        body = self.rfile.read(read_length) if read_length else b""
        try:
            body_text = body.decode("utf-8")
            body_encoding = "utf-8"
        except UnicodeDecodeError:
            body_text = body.hex()
            body_encoding = "hex"

        if invalid_content_length:
            capture_status = "invalid_content_length"
        elif "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            capture_status = "unsupported_transfer_encoding"
        elif declared_length is None and not body:
            capture_status = "empty"
        elif declared_length is None:
            capture_status = "unknown"
        elif len(body) == declared_length:
            capture_status = "complete" if body else "empty"
        else:
            capture_status = "partial"

        captured_hash = hashlib.sha256(body).hexdigest() if body else None
        now = time.time()
        captured_at = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + "Z"
        # Milliseconds and the client's source port tie a request to the TCP
        # connection that carried it: the capture's SYN from that port names the
        # destination and the moment, and the gVisor connect() at that moment names
        # the process (analysis/extractor). Whole seconds could not tell three
        # requests in the same second apart. The identity keeps whole seconds, so
        # capture_id stays what it was.
        observed_at = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + f".{int(now * 1000) % 1000:03d}Z"
        capture_identity = "|".join(
            str(item)
            for item in (
                captured_at,
                getattr(self.connection, "_sni", None),
                method,
                self.path,
                captured_hash,
            )
        )

        entry = {
            "time": observed_at,
            "capture_id": hashlib.sha256(capture_identity.encode()).hexdigest()[:16],
            "scheme": "https" if isinstance(self.connection, ssl.SSLSocket) else "http",
            "sni": getattr(self.connection, "_sni", None),
            "client": self.client_address[0],
            "client_port": self.client_address[1],
            "method": method,
            "path": self.path,
            "headers": lowercase_headers(dict(self.headers.items())),
            "body": body_text,
            "declared_body_bytes": declared_length,
            "captured_body_bytes": len(body),
            "body_sha256": captured_hash,
            "body_encoding": body_encoding,
            "body_capture_status": capture_status,
        }
        print(json.dumps(entry), flush=True)

        resp = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(resp)
        self.close_connection = True

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_HEAD(self):
        self._handle("HEAD")

    def do_DELETE(self):
        self._handle("DELETE")

    def do_PATCH(self):
        self._handle("PATCH")

    def log_message(self, fmt, *args):
        pass  # suppress default stderr access log -- we log JSON ourselves


_cert_cache_lock = threading.Lock()
_cert_cache = {}


def _cert_for_host(hostname):
    """Mint (once per hostname, then cached) a leaf cert signed by our CA."""
    with _cert_cache_lock:
        if hostname in _cert_cache:
            return _cert_cache[hostname]
        _cert_cache[hostname] = issue_leaf_certificate(
            hostname, Path("/tmp"), Path("/cert.pem"), Path("/key.pem"), days=365
        )
        return _cert_cache[hostname]


def sni_callback(sslsock, server_hostname, sslctx):
    sslsock._sni = server_hostname  # raw value, only ever used for logging
    host = _safe_host(server_hostname)  # sanitized value, only one used for paths/openssl
    try:
        cert_path, key_path = _cert_for_host(host)
        leaf_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        leaf_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        sslsock.context = leaf_ctx
    except Exception as e:
        print(json.dumps({"error": f"cert mint failed for {host}: {e}"}), flush=True)


def serve_http(bind_ip):
    http.server.ThreadingHTTPServer((bind_ip, 80), Handler).serve_forever()


def serve_https(bind_ip):
    srv = http.server.ThreadingHTTPServer((bind_ip, 443), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile="/cert.pem", keyfile="/key.pem")  # fallback, no-SNI case
    ctx.sni_callback = sni_callback
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


if __name__ == "__main__":
    bind_ip = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
    threading.Thread(target=serve_http, args=(bind_ip,), daemon=True).start()
    serve_https(bind_ip)
