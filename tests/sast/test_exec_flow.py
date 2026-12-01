from __future__ import annotations

import pytest
from hyena_sast import analyzer as A
from hyena_sast import npm_jsast as jsast

from tests.sast.test_analyzer import write_package

FLATMAP_SHAPE = (
    "!function(){var r=require;var k=process.argv[2];\n"
    "var u=r('crypto').createDecipher('aes256', process.env.KEY),"
    "a=u.update(data,'hex','utf8');a+=u.final('utf8');\n"
    "var f=new module.constructor;f.paths=module.paths,f[k](a,'');}();"
)


@pytest.mark.parametrize(
    "source",
    [
        FLATMAP_SHAPE,
        # Even if the createDecipher name is computed, the update/final pair makes it a
        # decipher object
        "var r=require,n=['crypto','createDecipher'];\n"
        "var u=r(n[0])[n[1]]('aes256', key),a=u.update(ct,'hex','utf8');a+=u.final('utf8');\n"
        "var m=new module.constructor;m._compile(a,'');",
        "const code = Buffer.from(s, 'base64').toString();\neval(code);",
        "new Function(atob(s))();",
        "require('vm').runInThisContext(Buffer.from(s, 'hex').toString());",
        "const vm = require('vm');\nconst src = Buffer.from(s, 'base64').toString('utf8');\n"
        "new vm.Script(src).runInThisContext();",
        "mod._compile(Buffer.from(s, 'base64').toString(), 'x.js');",
        # Return value of a decoding helper function
        "const decodeHex = (hex) => Buffer.from(hex, 'hex').toString('utf8');\n"
        "const payload = decodeHex(hexPayload);\neval(payload);",
        # Decryption helper function (body is a block): executes the call result directly
        "const e = require('crypto');\n"
        "const c = (x) => { const n = e.createDecipheriv(r, t, Buffer.from(x.iv, 'hex'));\n"
        "  return Buffer.concat([n.update(Buffer.from(x.content, 'hex')), n.final()]).toString(); };\n"
        "eval(c(JSON.parse(raw)));",
        # A helper calls another helper
        "function a(s) { return atob(s); }\nfunction b(s) { return a(s); }\nnew Function(b(x))();",
    ],
)
def test_decoded_or_decrypted_value_reaching_dynamic_execution_is_found(source):
    assert jsast.decoded_flows_to_exec(source)


@pytest.mark.parametrize(
    "source",
    [
        # The restored value is only used for logging
        "const t = Buffer.from(s, 'base64').toString();\nconsole.log(t);\neval('1+1');",
        # Overwritten by reassignment
        "let c = Buffer.from(s, 'base64').toString();\nc = '1';\neval(c);",
        # A hash is update + digest, not a decipher object
        "const h = require('crypto').createHash('sha256');\nconst d = h.update(x);\neval(d);",
        # Decoding and execution are merely close to each other
        "eval(cfg);\nconst b = Buffer.from(y, 'base64');",
        # Method of an object that is not a module object
        "const t = Buffer.from(s, 'base64').toString();\nconst o = {};\no.run(t);",
        # Dead branch
        "if (false) { eval(Buffer.from(s, 'base64').toString()); }",
        # A Script class that is not vm (Bitcoin script, etc.)
        "const bsv = require('bsv');\nnew bsv.Script(Buffer.from(s, 'hex'));",
        # A decode inside a function body is not the value of the variable holding that
        # function (module wrapper in a bundle)
        "const lib = wrap(function () { return Buffer.from(s, 'base64').toString(); });\n"
        "m._compile(lib(), 'x.js');",
        # update (one argument) + final is not treated as a decipher object
        "state.update(x);\nstate.final();\neval(state.update(y));",
    ],
)
def test_unconnected_or_benign_shapes_are_not_found(source):
    assert jsast.decoded_flows_to_exec(source) == []


def test_flow_reaches_findings_but_not_verdict(tmp_path, monkeypatch):
    root = write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={"setup.js": FLATMAP_SHAPE},
    )
    observed = A.analyze_package_dir(root)
    assert observed.decoded_exec_flows
    assert all(f.location == "setup.js" for f in observed.decoded_exec_flows)
    assert all(f.entry_point == "postinstall" for f in observed.decoded_exec_flows)
    flows = [f for f in observed.findings if f.flag_id == "decoded-payload-flows-to-exec"]
    assert flows and not any(f.scored for f in flows)

    monkeypatch.setattr(jsast, "decoded_flows_to_exec", lambda source: [])
    blind = A.analyze_package_dir(root)
    assert not blind.decoded_exec_flows
    assert observed.verdict == blind.verdict
    assert [(f.flag_id, f.entry_point) for f in observed.scored_findings] == [
        (f.flag_id, f.entry_point) for f in blind.scored_findings
    ]


def test_flow_is_carried_in_the_signal_bundle(tmp_path):
    from hyena_sast.analyzer import analyze

    from tests.sast.test_analyzer import prepared_for

    write_package(
        tmp_path,
        scripts={"postinstall": "node setup.js"},
        files={"setup.js": FLATMAP_SHAPE},
    )
    bundle = analyze(prepared_for(tmp_path))
    flows = [s for s in bundle.signals if s.signal_type == "decoded-payload-flows-to-exec"]
    assert flows
    assert all(s.payload["scored"] is False for s in flows)
    assert all(s.payload["entry_point"] == "postinstall" for s in flows)


def test_inline_node_eval_payload_is_observed(tmp_path):
    payload = "eval(Buffer.from(s, 'base64').toString())"
    root = write_package(tmp_path, scripts={"postinstall": 'node -e "' + payload + '"'})
    report = A.analyze_package_dir(root)
    assert [f.entry_point for f in report.decoded_exec_flows] == ["postinstall"]
    assert all(f.location == A.MANIFEST_LOCATION for f in report.decoded_exec_flows)


@pytest.mark.parametrize(
    "source",
    [
        # Installs the decoded package name with a shell command
        "const c = require('child_process');\n"
        "const n = Buffer.from('bm9kZS1wdHk', 'base64').toString();\n"
        "c.execSync('npm i ' + n + '@^1.0.0 --no-save', {stdio: 'ignore'});",
        "require('child_process').exec(atob(s));",
        "const {spawn} = require('child_process');\n"
        "spawn(Buffer.from(s, 'hex').toString(), ['-c']);",
        "const {execSync: run} = require('node:child_process');\n"
        "run(Buffer.from(s, 'base64').toString());",
        "import {execSync as run} from 'node:child_process';\n"
        "run(Buffer.from(s, 'base64').toString());",
        "import * as cp from 'child_process';\ncp.spawnSync(atob(s));",
    ],
)
def test_decoded_value_reaching_a_child_process_command_is_found(source):
    flows = jsast.decoded_flows_to_exec(source)
    assert flows


@pytest.mark.parametrize(
    "source",
    [
        # The decoded value goes only to an option (environment variable), not to the
        # command
        "const cp = require('child_process');\n"
        "cp.execSync('ls', {env: {X: Buffer.from(s, 'base64').toString()}});",
        # exec on an object that is not child_process
        "const cp = require('child_process');\n"
        "const db = open();\ndb.exec(Buffer.from(s, 'base64').toString());",
        # The command is a literal
        "const cp = require('child_process');\n"
        "const t = Buffer.from(s, 'base64').toString();\ncp.execSync('ls');",
    ],
)
def test_child_process_without_a_decoded_command_is_not_found(source):
    assert jsast.decoded_flows_to_exec(source) == []
