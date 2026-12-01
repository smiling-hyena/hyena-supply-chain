"""hook.cjs's network record: which code opened each connection.

The extractor joins a sinkholed request to the code that sent it on the socket's
local port, which netsim records as the client's port. So the port the hook writes
has to be the one the server saw, and the code has to be the module that asked --
a dependency's SDK and the package itself, loaded into one process by the probe.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

HOOK = (
    Path(__file__).resolve().parents[2]
    / "modules"
    / "dast"
    / "runtime"
    / "npm"
    / "sandbox"
    / "instrument"
    / "hook.cjs"
)

SDK = """
const http = require('http');
module.exports = (port, done) =>
  http.get({ host: '127.0.0.1', port, path: '/sdk' }, (r) => { r.resume(); r.on('end', done); });
"""

MAIN = """
const http = require('http');
const seen = {};
const server = http.createServer((req, res) => {
  seen[req.url] = req.socket.remotePort;
  res.end('ok');
});
server.listen(0, '127.0.0.1', () => {
  const port = server.address().port;
  require('sdk')(port, () => {
    http.get({ host: '127.0.0.1', port, path: '/main' }, (r) => {
      r.resume();
      r.on('end', () => { console.log(JSON.stringify(seen)); server.close(); });
    });
  });
});
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_each_connection_names_its_local_port_and_the_module_that_opened_it(tmp_path: Path) -> None:
    (tmp_path / "node_modules" / "sdk").mkdir(parents=True)
    (tmp_path / "node_modules" / "sdk" / "index.js").write_text(SDK, encoding="utf-8")
    (tmp_path / "main.js").write_text(MAIN, encoding="utf-8")
    logs = {name: tmp_path / f"{name}.log" for name in ("net", "env", "code")}

    result = subprocess.run(
        ["node", "--require", str(HOOK), "main.js"],
        cwd=tmp_path,
        env={
            **{k: v for k, v in os.environ.items() if k != "NODE_OPTIONS"},
            "DAST_NET_ACCESS_LOG": str(logs["net"]),
            "DAST_ENV_ACCESS_LOG": str(logs["env"]),
            "DAST_CODE_EXEC_LOG": str(logs["code"]),
        },
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    seen = json.loads(result.stdout.strip().splitlines()[-1])

    connects = [
        json.loads(line)
        for line in logs["net"].read_text(encoding="utf-8").splitlines()
        if json.loads(line)["type"] == "connect"
    ]
    by_port = {record["local_port"]: record for record in connects}
    calls = [
        json.loads(line)
        for line in logs["net"].read_text(encoding="utf-8").splitlines()
        if json.loads(line)["type"] == "connect_call"
    ]
    # Each connect() is recorded as it is called too, before any port exists.
    assert len(calls) == len(connects) == 2
    assert {Path(call["origin_file"]).name for call in calls} == {"index.js", "main.js"}
    sdk, main = by_port[seen["/sdk"]], by_port[seen["/main"]]
    assert Path(sdk["origin_file"]).parts[-3:] == ("node_modules", "sdk", "index.js")
    assert Path(main["origin_file"]).name == "main.js"
    for record in (sdk, main):
        assert record["remote_address"] == "127.0.0.1"
        # The host the code asked for: a DNS query finds its code through it.
        assert record["host"] == "127.0.0.1"
        assert record["caller_internal"] is True  # node:net opened it on the module's behalf
        assert record["pid"] > 0


WORKER = """
const http = require('http');
const pkg = require(process.argv[2]);
const server = http.createServer((req, res) => res.end('ok'));
server.listen(0, '127.0.0.1', () => {
  const port = server.address().port;
  // The probe calling the package: the package's connect, with the probe below it.
  pkg(port, () => {
    // The probe's own socket.
    http.get({ host: '127.0.0.1', port, path: '/harness' }, (r) => {
      r.resume();
      r.on('end', () => server.close());
    });
  });
});
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node")
def test_a_connect_the_package_makes_under_the_call_worker_is_kept(tmp_path: Path) -> None:
    """The call worker calls the package's functions, so the probe is on the stack
    of every connect the package makes there. Only a socket the probe's own code
    asked for is left out."""
    instrument = tmp_path / "instrument"
    instrument.mkdir()
    shutil.copy(HOOK, instrument / "hook.cjs")
    (instrument / "call-worker.cjs").write_text(WORKER, encoding="utf-8")
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "index.js").write_text(SDK, encoding="utf-8")
    net_log = tmp_path / "net.log"

    subprocess.run(
        [
            "node",
            "--require",
            str(instrument / "hook.cjs"),
            str(instrument / "call-worker.cjs"),
            str(tmp_path / "pkg"),
        ],
        cwd=tmp_path,
        env={
            **{k: v for k, v in os.environ.items() if k != "NODE_OPTIONS"},
            "DAST_NET_ACCESS_LOG": str(net_log),
            "DAST_ENV_ACCESS_LOG": str(tmp_path / "env.log"),
            "DAST_CODE_EXEC_LOG": str(tmp_path / "code.log"),
        },
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )

    connects = [
        json.loads(line)
        for line in net_log.read_text(encoding="utf-8").splitlines()
        if json.loads(line)["type"] == "connect"
    ]
    assert [Path(c["origin_file"]).parts[-2:] for c in connects] == [("pkg", "index.js")]
