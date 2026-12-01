"""Source provenance using inert expressions; no fixture code is executed."""

import pytest

from tests.sast.test_pypi import _signals


def origin(tmp_path, source):
    signals = _signals(tmp_path, {"setup.py": source})
    return signals["py-decoded-payload-execution"].payload["decoded_source"]


@pytest.mark.parametrize(
    "expression",
    [
        "codecs.getencoder('utf-8')('dmFsdWUgPSAx')[0]",
        "codecs.getdecoder('utf-8')(b'dmFsdWUgPSAx')[0]",
        "codecs.encode('dmFsdWUgPSAx', 'utf-8')",
        "bytes('dmFsdWUgPSAx', 'utf-8')",
        "str.encode('dmFsdWUgPSAx')",
        "'dmFsdWUgPSAx'.encode()",
    ],
)
def test_known_text_conversion_preserves_embedded_origin(tmp_path, expression):
    assert (
        origin(tmp_path, f"import base64, codecs\nexec(base64.b64decode({expression}))\n")
        == "embedded"
    )


def test_encoder_alias_and_assignment_preserve_origin(tmp_path):
    source = "from codecs import getencoder as encoder\nimport base64\nx = encoder('utf-8')('dmFsdWUgPSAx')[0]\nexec(base64.b64decode(x))\n"
    assert origin(tmp_path, source) == "embedded"


def test_arbitrary_subscription_does_not_invent_embedded_origin(tmp_path):
    source = "import base64\ndef parse(values):\n    exec(base64.b64decode(values[0]))\n"
    assert origin(tmp_path, source) == "runtime_data"


@pytest.mark.parametrize("embedded", [True, False])
def test_xor_tracks_the_iterated_bytes_not_the_key(tmp_path, embedded):
    source = "import subprocess\ndef run(data, key):\n"
    if embedded:
        source += "    data = b'echo fixture'\n"
    source += "    command = bytes([b ^ key for b in data]).decode('utf-8')\n    subprocess.run(command, shell=True)\n"
    assert origin(tmp_path, source) == ("embedded" if embedded else "runtime_data")


@pytest.mark.parametrize(
    "read",
    [
        "open(os.path.join(os.path.dirname(__file__), 'data', 'fixture.index')).read()",
        "(Path(__file__).parent / 'fixture.index').read_bytes()",
        "resources.files('fixture').joinpath('fixture.index').read_text()",
        "resources.read_text('fixture', 'fixture.index')",
    ],
)
def test_fixed_package_file_is_distinct_from_user_data(tmp_path, read):
    source = f"import os, base64\nfrom pathlib import Path\nfrom importlib import resources\nexec(base64.b64decode({read}))\n"
    assert origin(tmp_path, source) == "package_file"


def test_package_file_handle_and_path_aliases_keep_origin(tmp_path):
    source = "import os, base64\nroot = os.path.dirname(__file__)\np = os.path.join(root, 'fixture.index')\nwith open(p) as f:\n    data = f.read()\nexec(base64.b64decode(data))\n"
    assert origin(tmp_path, source) == "package_file"


@pytest.mark.parametrize(
    "path",
    [
        "os.path.join(os.path.dirname(__file__), filename)",
        "os.path.join(os.path.dirname(__file__), '/outside/fixture')",
        "os.path.join(os.path.dirname(__file__), '..', 'fixture')",
        "filename",
    ],
)
def test_unresolved_or_nonpackage_path_stays_runtime(tmp_path, path):
    source = f"import os, base64\ndef parse(filename):\n    exec(base64.b64decode(open({path}).read()))\n"
    assert origin(tmp_path, source) == "runtime_data"
