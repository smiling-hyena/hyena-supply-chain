"""Synthetic static-only file-effect cases; the input programs are never run."""

import ast

import pytest
from hyena_sast import pypi_interprocedural_files as effects
from hyena_sast.pypi import PAYLOAD_TRANSFORM_CALLS, scan_pypi

HEADER = "import base64, os, sys, subprocess\n"
WRITE_HELPER = (
    "def write_file(path, data):\n"
    "    with open(path, 'wb') as handle:\n"
    "        handle.write(base64.b64decode(data))\n"
)
LAUNCH_HELPER = "def launch(path):\n    subprocess.run([sys.executable, path])\n"


def analyze(source):
    result = effects.analyze_file_effects(ast.parse(source), PAYLOAD_TRANSFORM_CALLS)
    assert not result.limited
    return list(result.executions.values())


def test_write_and_launch_across_helpers():
    results = analyze(
        HEADER
        + WRITE_HELPER
        + LAUNCH_HELPER
        + "write_file('fixture.py', 'cGFzcw==')\nlaunch('fixture.py')\n"
    )
    assert len(results) == 1
    assert results[0].write_lines == (4,)
    assert any(helper.startswith("write_file@") for helper in results[0].helpers)
    assert any(helper.startswith("launch@") for helper in results[0].helpers)
    assert any(helper.startswith("base64.b64decode@") for helper in results[0].helpers)
    assert not results[0].path_assumptions


def test_nested_helpers_return_decoded_data_and_forward_paths():
    source = HEADER + (
        "try:\n"
        "    def unpack(data):\n"
        "        return base64.b64decode(data).decode()\n"
        "    def write_file(path, data):\n"
        "        with open(path, 'w') as handle:\n"
        "            handle.write(unpack(data))\n"
        "    def start(path):\n"
        "        launch(path)\n"
        "    def launch(path):\n"
        "        subprocess.run([sys.executable, path])\n"
        "    write_file('fixture.py', 'cGFzcw==')\n"
        "    start('fixture.py')\n"
        "except Exception:\n"
        "    pass\n"
    )
    assert analyze(source)


def test_cwd_relative_launch_has_exact_symbolic_identity():
    source = (
        HEADER
        + WRITE_HELPER
        + (
            "root = os.path.join(os.environ['ROOT'], 'cache')\n"
            "write_file(os.path.join(root, 'fixture.py'), 'cGFzcw==')\n"
            "def launch():\n"
            "    os.chdir(root)\n"
            "    subprocess.run([sys.executable, 'fixture.py'])\n"
            "launch()\n"
        )
    )
    results = analyze(source)
    assert results and not results[0].path_assumptions


def test_env_root_reused_after_chdir_is_explicitly_conditional():
    source = (
        HEADER
        + WRITE_HELPER
        + (
            "root = os.path.join(os.environ['ROOT'], 'cache')\n"
            "write_file(os.path.join(root, 'fixture.py'), 'cGFzcw==')\n"
            "def launch(name):\n"
            "    file = os.path.join(root, name)\n"
            "    os.chdir(root)\n"
            "    subprocess.run([sys.executable, file])\n"
            "launch('fixture.py')\n"
        )
    )
    results = analyze(source)
    assert len(results) == 1
    assert results[0].path_assumptions == ("environment path 'ROOT' is absolute",)


def test_explicit_relative_environment_value_cannot_be_assumed_absolute():
    source = (
        HEADER
        + WRITE_HELPER
        + (
            "os.environ['ROOT'] = 'relative'\n"
            "root = os.path.join(os.environ['ROOT'], 'cache')\n"
            "write_file(os.path.join(root, 'fixture.py'), 'cGFzcw==')\n"
            "os.chdir(root)\n"
            "subprocess.run([sys.executable, os.path.join(root, 'fixture.py')])\n"
        )
    )
    assert not analyze(source)


def test_relative_environment_guard_blocks_absolute_assumption():
    source = (
        HEADER
        + WRITE_HELPER
        + (
            "root = os.environ['ROOT']\n"
            "if root == 'relative':\n"
            "    write_file(os.path.join(root, 'fixture.py'), 'cGFzcw==')\n"
            "    os.chdir(root)\n"
            "    subprocess.run([sys.executable, os.path.join(root, 'fixture.py')])\n"
        )
    )
    assert not analyze(source)


@pytest.mark.parametrize(
    "middle, launch",
    [
        ("", "launch('other.py')"),
        ("os.chdir('elsewhere')", "launch('fixture.py')"),
        ("os.unlink('fixture.py')", "launch('fixture.py')"),
        ("unknown_operation()", "launch('fixture.py')"),
        ("subprocess.run = unknown_operation", "launch('fixture.py')"),
        ("", "subprocess.run(['viewer', 'fixture.py'])"),
        ("", "subprocess.run(['python', 'safe.py', 'fixture.py'])"),
        ("", "subprocess.run(['python', '-m', 'viewer', 'fixture.py'])"),
        ("", "subprocess.run(['python', '-c', 'pass', 'fixture.py'])"),
        ("", "subprocess.run(['python', 'fixture.py'], executable='viewer')"),
        ("", "subprocess.run(['python', 'fixture.py'], cwd='elsewhere')"),
    ],
)
def test_incompatible_file_or_process_semantics_do_not_join(middle, launch):
    source = HEADER + WRITE_HELPER + LAUNCH_HELPER
    source += "write_file('fixture.py', 'cGFzcw==')\n" + middle + "\n" + launch + "\n"
    assert not analyze(source)


def test_plain_overwrite_removes_decoded_file_fact():
    source = (
        HEADER
        + WRITE_HELPER
        + LAUNCH_HELPER
        + (
            "write_file('fixture.py', 'cGFzcw==')\n"
            "with open('fixture.py', 'w') as handle:\n"
            "    handle.write('pass')\n"
            "launch('fixture.py')\n"
        )
    )
    assert not analyze(source)


def test_closed_handle_cannot_create_file_fact():
    source = (
        HEADER
        + LAUNCH_HELPER
        + (
            "with open('fixture.py', 'wb') as handle:\n"
            "    pass\n"
            "handle.write(base64.b64decode('cGFzcw=='))\n"
            "launch('fixture.py')\n"
        )
    )
    assert not analyze(source)


def test_unlinked_open_handle_cannot_restore_path_identity():
    source = (
        HEADER
        + LAUNCH_HELPER
        + (
            "with open('fixture.py', 'wb') as handle:\n"
            "    os.unlink('fixture.py')\n"
            "    handle.write(base64.b64decode('cGFzcw=='))\n"
            "launch('fixture.py')\n"
        )
    )
    assert not analyze(source)


def test_wrong_write_type_does_not_create_decoded_file_fact():
    source = (
        HEADER
        + LAUNCH_HELPER
        + (
            "try:\n"
            "    with open('fixture.py', 'w') as handle:\n"
            "        handle.write(base64.b64decode('cGFzcw=='))\n"
            "except Exception:\n"
            "    pass\n"
            "launch('fixture.py')\n"
        )
    )
    assert not analyze(source)


def test_later_definition_does_not_replace_earlier_call_binding():
    source = (
        HEADER
        + WRITE_HELPER
        + LAUNCH_HELPER
        + (
            "write_file('fixture.py', 'cGFzcw==')\n"
            "launch('fixture.py')\n"
            "def launch(path):\n"
            "    pass\n"
        )
    )
    assert analyze(source)


def test_prior_rebinding_blocks_launch():
    source = (
        HEADER
        + WRITE_HELPER
        + LAUNCH_HELPER
        + (
            "write_file('fixture.py', 'cGFzcw==')\n"
            "def launch(path):\n"
            "    pass\n"
            "launch('fixture.py')\n"
        )
    )
    assert not analyze(source)


def test_discarded_decoder_argument_is_not_returned_data():
    source = (
        HEADER
        + LAUNCH_HELPER
        + (
            "def ignore(value):\n"
            "    return b'pass'\n"
            "with open('fixture.py', 'wb') as handle:\n"
            "    handle.write(ignore(base64.b64decode('cGFzcw==')))\n"
            "launch('fixture.py')\n"
        )
    )
    assert not analyze(source)


def test_mutually_exclusive_branches_do_not_join():
    source = (
        HEADER
        + WRITE_HELPER
        + LAUNCH_HELPER
        + ("if flag:\n    write_file('fixture.py', 'cGFzcw==')\nelse:\n    launch('fixture.py')\n")
    )
    assert not analyze(source)


def test_correlated_conditions_do_not_manufacture_a_path():
    source = (
        HEADER
        + WRITE_HELPER
        + LAUNCH_HELPER
        + (
            "if sys.argv[1] != 'install':\n"
            "    sys.exit()\n"
            "write_file('fixture.py', 'cGFzcw==')\n"
            "if sys.argv[1] == 'remove':\n"
            "    launch('fixture.py')\n"
        )
    )
    assert not analyze(source)


def test_plain_dead_branch_and_uncalled_helpers_do_not_execute():
    source = (
        HEADER
        + WRITE_HELPER
        + LAUNCH_HELPER
        + ("if False:\n    write_file('fixture.py', 'cGFzcw==')\n    launch('fixture.py')\n")
    )
    assert not analyze(source)


def test_helper_exception_stops_continuation():
    source = (
        HEADER
        + WRITE_HELPER
        + LAUNCH_HELPER
        + (
            "def stop():\n"
            "    raise RuntimeError()\n"
            "stop()\n"
            "write_file('fixture.py', 'cGFzcw==')\n"
            "launch('fixture.py')\n"
        )
    )
    assert not analyze(source)


def test_finally_overwrite_is_applied_before_return():
    source = (
        HEADER
        + WRITE_HELPER
        + LAUNCH_HELPER
        + (
            "def prepare():\n"
            "    try:\n"
            "        write_file('fixture.py', 'cGFzcw==')\n"
            "        return 'fixture.py'\n"
            "    finally:\n"
            "        with open('fixture.py', 'w') as f:\n"
            "            f.write('pass')\n"
            "launch(prepare())\n"
        )
    )
    assert not analyze(source)


def test_budget_is_explicit(monkeypatch):
    monkeypatch.setattr(effects, "MAX_STEPS", 1)
    result = effects.analyze_file_effects(ast.parse(HEADER + WRITE_HELPER), PAYLOAD_TRANSFORM_CALLS)
    assert result.limited and not result.executions


def test_windows_shell_sequence_is_platform_specific():
    source = HEADER + WRITE_HELPER + "write_file('fixture.py', 'cGFzcw==')\n"
    source += "subprocess.run(['python', 'fixture.py'], shell=True)\n"
    results = analyze(source)
    assert results and results[0].conditions == ("filesystem semantics: Windows",)


@pytest.mark.parametrize(
    "guard, command",
    [
        ("os.name == 'posix'", "subprocess.run(['python', 'fixture.py'], shell=True)"),
        (
            "sys.platform == 'linux'",
            "subprocess.run(['python', 'fixture.py'], shell=True)",
        ),
        ("os.name == 'posix'", "subprocess.run('python fixture.py')"),
    ],
)
def test_posix_command_semantics_are_not_windows_semantics(guard, command):
    source = HEADER + WRITE_HELPER + "write_file('fixture.py', 'cGFzcw==')\n"
    source += f"if {guard}:\n    {command}\n"
    assert not analyze(source)


def test_explicit_custom_windows_shell_is_not_cmd():
    source = HEADER + WRITE_HELPER + "write_file('fixture.py', 'cGFzcw==')\n"
    source += "os.environ['COMSPEC'] = 'custom-shell.exe'\n"
    source += "subprocess.run(['python', 'fixture.py'], shell=True)\n"
    assert not analyze(source)


def test_windows_string_command_does_not_use_posix_single_quote_rules():
    source = HEADER + WRITE_HELPER + "write_file('fixture.py', 'cGFzcw==')\n"
    source += "if os.name == 'nt':\n    subprocess.run(\"python 'fixture.py'\")\n"
    assert not analyze(source)


def test_mixed_path_assumption_and_relative_comparison_is_rejected():
    source = (
        HEADER
        + WRITE_HELPER
        + (
            "root = os.path.join(os.environ['ROOT'], 'cache')\n"
            "if root == 'relative/cache':\n"
            "    write_file(os.path.join(root, 'fixture.py'), 'cGFzcw==')\n"
            "    os.chdir(root)\n"
            "    subprocess.run([sys.executable, os.path.join(root, 'fixture.py')])\n"
        )
    )
    assert not analyze(source)


def test_public_scan_preserves_helper_evidence(tmp_path):
    source = (
        HEADER
        + WRITE_HELPER
        + LAUNCH_HELPER
        + "write_file('fixture.py', 'cGFzcw==')\nlaunch('fixture.py')\n"
    )
    (tmp_path / "setup.py").write_text(source)
    findings, skipped = scan_pypi(tmp_path, ["setup.py"])
    assert not skipped
    finding = next(f for f in findings if f.details.get("via") == "interprocedural_decoded_file")
    assert finding.rule_id == "py-decoded-payload-execution"
    assert finding.tier == "high_confidence"
    assert finding.details["write_lines"] == [4]
    assert not finding.details["requires_dynamic_validation"]


def test_conditional_paths_are_not_high_confidence(tmp_path):
    source = (
        HEADER
        + WRITE_HELPER
        + (
            "root = os.environ['ROOT']\n"
            "write_file(os.path.join(root, 'fixture.py'), 'cGFzcw==')\n"
            "def launch(name):\n"
            "    file = os.path.join(root, name)\n"
            "    os.chdir(root)\n"
            "    subprocess.run([sys.executable, file])\n"
            "launch('fixture.py')\n"
        )
    )
    (tmp_path / "setup.py").write_text(source)
    findings, skipped = scan_pypi(tmp_path, ["setup.py"])
    assert not skipped
    finding = next(f for f in findings if f.rule_id == "py-conditional-decoded-file-execution")
    assert finding.tier == "evasion"
    assert finding.details["path_assumptions"]
    assert finding.details["requires_dynamic_validation"]
