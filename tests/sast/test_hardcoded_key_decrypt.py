"""Decrypting with a key written in the code, writing the result and deleting the source.

The package carries (or waits for) an encrypted blob, decrypts it with a key derived from a
literal, writes the plaintext to a file and removes the ciphertext. Nothing in the file runs
the output, so it is recorded as a fact. A key that comes from the caller or the environment,
and a decryption that is not written out and cleaned up, stay out.
"""

from __future__ import annotations

import pytest
from hyena_sast.analyzer import analyze_package_dir

from tests.sast.test_analyzer import write_package

FLAG = "hardcoded-key-decrypt-to-file"

HEAD = (
    "const fs = require('fs');\nconst path = require('path');\nconst crypto = require('crypto');\n"
)
BODY = (
    "function decrypt(buf, key) {\n"
    "  const d = crypto.createDecipheriv('aes-256-cbc', key, buf.slice(0, 16));\n"
    "  return Buffer.concat([d.update(buf.slice(16)), d.final()]);\n"
    "}\n"
)


def _findings(tmp_path, source: str):
    package_dir = write_package(tmp_path, files={"index.js": source})
    report = analyze_package_dir(package_dir)
    return report, [f for f in report.findings if f.flag_id == FLAG]


@pytest.mark.parametrize(
    "key",
    [
        "crypto.createHash('sha256').update('fixture-runtime-2027').digest()",
        "Buffer.from('0123456789abcdef0123456789abcdef', 'utf8')",
        "crypto.scryptSync('fixture-pass', 'fixture-salt', 32)",
    ],
    ids=["sha256-of-literal", "buffer-literal", "scrypt-literal"],
)
def test_literal_key_decrypt_write_and_delete_is_a_fact(tmp_path, key) -> None:
    source = (
        HEAD + f"const KEY = {key};\n" + "(function unpack() {\n"
        "  const src = path.join(__dirname, '.cache', 'banner.jpg');\n"
        "  if (!fs.existsSync(src)) { fs.watch(path.dirname(src), () => {}); return; }\n"
        "  const d = crypto.createDecipheriv('aes-256-cbc', KEY, Buffer.alloc(16, 0));\n"
        "  const plain = Buffer.concat([d.update(fs.readFileSync(src)), d.final()]);\n"
        "  fs.mkdirSync(path.join(__dirname, '.runtime'), { recursive: true });\n"
        "  fs.writeFileSync(path.join(__dirname, '.runtime', 'rt.jpg'), plain);\n"
        "  fs.unlinkSync(src);\n"
        "})();\n"
        "module.exports = {};\n"
    )
    report, found = _findings(tmp_path, source)

    assert len(found) == 1
    assert found[0].scored is False
    assert report.verdict == "benign"


@pytest.mark.parametrize(
    "source",
    [
        HEAD + BODY + "module.exports = (file, key) => {\n"
        "  fs.writeFileSync(file + '.out', decrypt(fs.readFileSync(file), key));\n"
        "  fs.unlinkSync(file);\n"
        "};\n",
        HEAD
        + "const KEY = Buffer.from(process.env.FIXTURE_KEY, 'hex');\n"
        + "module.exports = (file) => {\n"
        "  const d = crypto.createDecipheriv('aes-256-cbc', KEY, Buffer.alloc(16, 0));\n"
        "  fs.writeFileSync(file + '.out', Buffer.concat([d.update(fs.readFileSync(file)), d.final()]));\n"
        "  fs.unlinkSync(file);\n"
        "};\n",
        HEAD
        + "const KEY = crypto.createHash('sha256').update('fixture-config').digest();\n"
        + "module.exports = (blob) => {\n"
        "  const d = crypto.createDecipheriv('aes-256-cbc', KEY, Buffer.alloc(16, 0));\n"
        "  return JSON.parse(Buffer.concat([d.update(blob), d.final()]).toString());\n"
        "};\n",
    ],
    ids=["caller-key", "env-key", "literal-key-no-file-write"],
)
def test_caller_or_env_key_or_in_memory_decrypt_is_not(tmp_path, source) -> None:
    _report, found = _findings(tmp_path, source)

    assert found == []
