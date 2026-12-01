"""Inert fixtures for decoded files used as Python code, not data arguments."""

import pytest
from hyena_sast.pypi import scan_pypi

HEADER = "import base64, subprocess, sys, os\n"
WRITE = "with open('fixture.pyw', 'wb') as f:\n    f.write(base64.b64decode('cGFzcw=='))\n"


def detected(tmp_path, source):
    (tmp_path / "setup.py").write_text(source)
    findings, skipped = scan_pypi(tmp_path, ["setup.py"])
    assert not skipped
    return any(f.details.get("via") == "decoded_python_file" for f in findings)


@pytest.mark.parametrize(
    "tail",
    [
        "subprocess.Popen('pythonw fixture.pyw')\n",
        "subprocess.run([sys.executable, 'fixture.pyw'])\n",
        "subprocess.run(['python3', '-u', 'fixture.pyw'])\n",
        "os.system('python fixture.pyw')\n",
    ],
)
def test_decoded_file_is_the_python_script(tmp_path, tail):
    assert detected(tmp_path, HEADER + WRITE + tail)


def test_called_helper_file_effects_within_its_own_scope(tmp_path):
    body = WRITE + "subprocess.Popen('pythonw fixture.pyw')\n"
    source = (
        HEADER
        + "def launch():\n"
        + "".join("    " + line for line in body.splitlines(keepends=True))
        + "launch()\n"
    )
    assert detected(tmp_path, source)


def test_absolute_file_identity_survives_direct_cwd_change(tmp_path):
    source = HEADER + WRITE.replace("fixture.pyw", "/fixed/fixture.pyw")
    source += "os.chdir('/different')\nsubprocess.run(['python', '/fixed/fixture.pyw'])\n"
    assert detected(tmp_path, source)


@pytest.mark.parametrize(
    "tail",
    [
        "subprocess.run(['image-viewer', 'fixture.pyw'])\n",
        "subprocess.run(['python', 'safe.py', 'fixture.pyw'])\n",
        "subprocess.run(['python', '-m', 'viewer', 'fixture.pyw'])\n",
        "subprocess.run(['python', '-c', 'pass', 'fixture.pyw'])\n",
        "subprocess.run(['python', 'elsewhere/fixture.pyw'])\n",
        "subprocess.run(['python', 'fixture.pyw'], cwd='elsewhere')\n",
        "subprocess.run(['python', 'fixture.pyw'], executable='viewer')\n",
        "subprocess.run(['python', 'fixture.pyw'], shell=True)\n",
        "os.chdir('elsewhere')\nsubprocess.run(['python', 'fixture.pyw'])\n",
        "with open('fixture.pyw', 'w') as f:\n"
        "    f.write('pass')\n"
        "subprocess.run(['python', 'fixture.pyw'])\n",
        "os.unlink('fixture.pyw')\nsubprocess.run(['python', 'fixture.pyw'])\n",
        "from pathlib import Path\n"
        "Path('fixture.pyw').write_text('pass')\n"
        "subprocess.run(['python', 'fixture.pyw'])\n",
    ],
)
def test_data_other_paths_and_invalidated_writes_do_not_escalate(tmp_path, tail):
    assert not detected(tmp_path, HEADER + WRITE + tail)


def test_uninvoked_writer_and_launcher_do_not_escalate(tmp_path):
    body = WRITE + "subprocess.Popen('pythonw fixture.pyw')\n"
    source = (
        HEADER
        + "def launch():\n"
        + "".join("    " + line for line in body.splitlines(keepends=True))
    )
    assert not detected(tmp_path, source)


def test_helper_cwd_mutation_invalidates_pending_file_evidence(tmp_path):
    source = HEADER + "def change():\n    os.chdir('elsewhere')\n" + WRITE
    source += "change()\nsubprocess.run(['python', 'fixture.pyw'])\n"
    assert not detected(tmp_path, source)


def test_mutually_exclusive_write_and_launch_do_not_join(tmp_path):
    source = (
        HEADER + "if flag:\n" + "".join("    " + line for line in WRITE.splitlines(keepends=True))
    )
    source += "else:\n    subprocess.run(['python', 'fixture.pyw'])\n"
    assert not detected(tmp_path, source)


def test_dead_write_and_launch_do_not_escalate(tmp_path):
    body = WRITE + "subprocess.Popen('pythonw fixture.pyw')\n"
    source = (
        HEADER + "if False:\n" + "".join("    " + line for line in body.splitlines(keepends=True))
    )
    assert not detected(tmp_path, source)


def test_file_with_xor_reconstructed_source(tmp_path):
    source = HEADER + "data = bytes(x ^ 1 for x in [113, 96, 114, 114])\n"
    source += "with open('fixture.pyw', 'wb') as f:\n    f.write(data)\n"
    source += "subprocess.run(['python', 'fixture.pyw'])\n"
    assert detected(tmp_path, source)


def test_path_alias_rebound_before_execution(tmp_path):
    source = (
        HEADER + "target = 'fixture.pyw'\n" + WRITE.replace("open('fixture.pyw'", "open(target")
    )
    source += "target = 'different.pyw'\nsubprocess.run(['python', target])\n"
    assert not detected(tmp_path, source)


def test_fake_open_is_not_a_file_write(tmp_path):
    source = HEADER + "def open(*args):\n    return unknown_handle\n" + WRITE
    source += "subprocess.run(['python', 'fixture.pyw'])\n"
    assert not detected(tmp_path, source)


def test_replaced_process_api_is_not_an_execution_sink(tmp_path):
    source = HEADER + "subprocess.Popen = lambda *args: None\n" + WRITE
    source += "subprocess.Popen('pythonw fixture.pyw')\n"
    assert not detected(tmp_path, source)


def test_decoder_parameter_shadowing_does_not_escalate(tmp_path):
    body = WRITE + "subprocess.run(['python', 'fixture.pyw'])\n"
    source = (
        HEADER
        + "def launch(base64):\n"
        + "".join("    " + line for line in body.splitlines(keepends=True))
    )
    source += "launch(unknown_decoder)\n"
    assert not detected(tmp_path, source)


def test_branch_local_path_cannot_leak_into_other_branch(tmp_path):
    source = (
        HEADER
        + "if flag:\n    target = 'fixture.pyw'\n"
        + "".join("    " + line for line in WRITE.splitlines(keepends=True))
    )
    source += "else:\n    target = 'elsewhere.pyw'\nsubprocess.run(['python', target])\n"
    assert not detected(tmp_path, source)
