"""Inert regression cases for metadata diagnostics and recovery context."""

import hashlib
import inspect
from uuid import uuid4

import pytest
from hyena_contracts import (
    ArtifactManifest,
    ArtifactReference,
    ArtifactStatus,
    Ecosystem,
    FileEntry,
    PackageRef,
    PreparedArtifact,
    StageOutcome,
)
from hyena_sast import pypi, pypi_file_payloads
from hyena_sast.analyzer import analyze
from hyena_sast.pypi_function_bindings import FunctionBindings


def test_recovery_preserves_every_analysis_option(monkeypatch):
    original = pypi._ast_findings
    options = {
        "import_source": False,
        "build_functions": frozenset({"build"}),
        "build_classes": frozenset({"Builder"}),
        "build_import": True,
        "build_script": True,
        "local_script_downloads": frozenset({(1, 2)}),
        "native_payload_loads": {},
        "startup_functions": frozenset({"start"}),
        "native_payloads": {},
        "parse_errors": [],
        "console_functions": frozenset({"main"}),
        "dangerous_models": {"fixture.pt": ("fixture.noop",)},
        "build_cwd_anchor": True,
    }
    calls = []

    def record(*args, **kwargs):
        calls.append(inspect.signature(original).bind(*args, **kwargs).arguments)
        return []

    monkeypatch.setattr(pypi, "_decoded_builtin_recovery_sources", lambda text: ("pass\n",))
    monkeypatch.setattr(pypi, "_ast_findings", record)
    original("fixture.py", "def\n", "build", **options)
    assert len(calls) == 1
    for name, value in options.items():
        assert calls[0][name] is value
    assert len(options["parse_errors"]) == 1


def test_incomplete_function_binding_analysis_is_reported(tmp_path, monkeypatch):
    (tmp_path / "module.py").write_text(
        'import os\ndef configured():\n    return os.getenv("AWS_SECRET_ACCESS_KEY")\n'
    )
    incomplete = FunctionBindings(frozenset(), {}, {}, frozenset(), False)
    monkeypatch.setattr(pypi, "guarded_function_bindings", lambda tree: incomplete)
    findings, skipped = pypi.scan_pypi(tmp_path, ["module.py"])
    assert any(f.rule_id == "py-reads-secret-env" for f in findings)
    assert {item["reason"] for item in skipped} == {"function binding analysis budget exceeded"}


def test_incomplete_decoded_file_analysis_is_reported(tmp_path, monkeypatch):
    (tmp_path / "setup.py").write_text(
        "from setuptools import setup\n"
        'text = "fixture ^ value"\n'
        'with open("payload.py", "w") as stream:\n'
        "    stream.write(text)\n"
        'setup(name="fixture")\n'
    )
    incomplete = FunctionBindings(frozenset(), {}, {}, frozenset(), False)
    monkeypatch.setattr(
        pypi_file_payloads, "guarded_function_bindings", lambda tree, force=True: incomplete
    )
    _, skipped = pypi.scan_pypi(tmp_path, ["setup.py"])
    assert {item["reason"] for item in skipped} == {"decoded file analysis budget exceeded"}


def test_analysis_options_are_keyword_only():
    parameters = list(inspect.signature(pypi._ast_findings).parameters.values())
    assert all(p.kind == inspect.Parameter.KEYWORD_ONLY for p in parameters[3:])


def test_real_recovery_path_keeps_diagnostics_and_nondefault_context():
    text = (
        "def\ngetattr(__builtins__, b'print'.decode())('inert fixture'); "
        "import torch, os; "
        "torch.load(os.path.join(os.getcwd(), 'fixture.pt'), weights_only=False)\n"
    )
    assert pypi._decoded_builtin_recovery_sources(text)
    errors = []
    result = pypi._ast_findings(
        "fixture.py",
        text,
        "build",
        parse_errors=errors,
        console_functions=frozenset({"fixture_console"}),
        dangerous_models={"fixture.pt": ("fixture.noop",)},
        build_cwd_anchor=True,
    )
    assert isinstance(result, list)
    model = next(f for f in result if f.rule_id == "py-unsafe-bundled-model-load")
    assert model.details["model"] == "fixture.pt"
    assert model.details["reducers"] == ["fixture.noop"]
    assert len(errors) == 1
    assert errors[0]["path"] == "fixture.py"


def test_additional_recovery_parse_failure_preserves_first_error(monkeypatch):
    recovered = iter([("def\n",), ()])
    monkeypatch.setattr(pypi, "_decoded_builtin_recovery_sources", lambda text: next(recovered))
    errors = []
    assert pypi._ast_findings("fixture.py", "def\n", "build", parse_errors=errors) == []
    assert len(errors) == 2


def test_public_scan_preserves_recovery_diagnostic_and_other_source(tmp_path):
    (tmp_path / "broken.py").write_text(
        "def\ngetattr(__builtins__, b'print'.decode())('fixture')\n"
    )
    (tmp_path / "setup.py").write_text("import subprocess\nsubprocess.run(['echo', 'fixture'])\n")
    findings, skipped = pypi.scan_pypi(tmp_path, ["broken.py", "setup.py"])
    assert any(f.rule_id == "py-build-command-execution" for f in findings)
    assert len(skipped) == 1
    assert skipped[0]["path"] == "broken.py"


@pytest.mark.parametrize(
    "source",
    [
        "[build-system",
        'build-system = "invalid"',
        "build-system = []",
        '[build-system]\nrequires = "not-an-array"',
        "[build-system]\nrequires = [1]",
        "[build-system]\nbuild-backend = 1",
        '[build-system]\nbackend-path = "local"',
        'project = "invalid"',
        "tool = []",
    ],
)
def test_invalid_pyproject_is_reported_without_losing_other_files(tmp_path, source):
    (tmp_path / "pyproject.toml").write_text(source)
    (tmp_path / "setup.py").write_text("import subprocess\nsubprocess.run(['echo', 'fixture'])\n")
    findings, skipped = pypi.scan_pypi(tmp_path, ["pyproject.toml", "setup.py"])
    assert any(f.rule_id == "py-build-command-execution" for f in findings)
    assert len(skipped) == 1
    assert skipped[0]["path"] == "pyproject.toml"
    assert "metadata analysis failed" in skipped[0]["reason"]


@pytest.mark.parametrize(
    "source", ["", "[tool.fixture]\noption = true", '[project]\nname = "fixture"']
)
def test_absent_build_system_is_not_an_error(tmp_path, source):
    (tmp_path / "pyproject.toml").write_text(source)
    _, skipped = pypi.scan_pypi(tmp_path, ["pyproject.toml"])
    assert skipped == []


def test_bad_setup_cfg_is_reported(tmp_path):
    (tmp_path / "setup.cfg").write_text("[broken")
    _, skipped = pypi.scan_pypi(tmp_path, ["setup.cfg"])
    assert len(skipped) == 1
    assert "metadata analysis failed" in skipped[0]["reason"]


def test_invalid_metadata_encoding_is_not_silently_replaced(tmp_path):
    (tmp_path / "pyproject.toml").write_bytes(b'[tool.fixture]\nmessage = "\xff"\n')
    _, skipped = pypi.scan_pypi(tmp_path, ["pyproject.toml"])
    assert len(skipped) == 1
    assert "metadata decoding failed" in skipped[0]["reason"]


def metadata_bundle(root, text, filename="pyproject.toml"):
    root.mkdir(parents=True, exist_ok=True)
    payload = text.encode()
    target = root / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(payload)
    # The manifest is built with the current contract (`artifact_reference`).
    artifact_id = uuid4()
    package = PackageRef(ecosystem=Ecosystem.PYPI, name="fixture", version="1.0.0")
    sha256 = "0" * 64
    artifact = ArtifactManifest(
        artifact_id=artifact_id,
        source_event_id="fixture:metadata",
        package=package,
        filename="fixture-1.0.0.tar.gz",
        distribution_type="sdist",
        download_url="https://example.invalid/fixture.tar.gz",
        sha256=sha256,
        artifact_reference=ArtifactReference(
            artifact_id=f"sha256:{sha256}",
            analysis_id=artifact_id,
            package=package,
            filename="fixture-1.0.0.tar.gz",
            media_type="application/gzip",
            size_bytes=0,
            sha256=sha256,
            artifact_uri=f"artifact://quarantine/sha256:{sha256}",
        ),
        status=ArtifactStatus.AVAILABLE,
    )
    prepared = PreparedArtifact(
        artifact=artifact,
        outcome=StageOutcome.SUCCEEDED,
        extracted_root=root.resolve().as_uri(),
        files=[
            FileEntry(
                path=filename,
                size_bytes=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
            )
        ],
    )
    return analyze(prepared)


# The scan scope is always recorded as `sast-summary`. Only the remaining signals, without the
# summary, are compared.
def _without_summary(bundle):
    return [signal for signal in bundle.signals if signal.signal_type != "sast-summary"]


def test_metadata_diagnostic_survives_public_signal_bundle(tmp_path):
    bundle = metadata_bundle(tmp_path, 'build-system = "invalid"')
    assert bundle.outcome == StageOutcome.SUCCEEDED
    [signal] = _without_summary(bundle)
    assert signal.signal_type == "sast-scan-skipped"
    assert signal.payload == {
        "ecosystem": "pypi",
        "tier": "context",
        "count": 1,
        "analysis_complete": False,
        "evidence_kind": "analysis_limitation",
    }
    assert signal.evidence[0].location == "pyproject.toml"


def test_valid_metadata_keeps_public_bundle_empty(tmp_path):
    bundle = metadata_bundle(tmp_path, "[tool.fixture]\noption = true")
    assert bundle.outcome == StageOutcome.SUCCEEDED
    assert _without_summary(bundle) == []


@pytest.mark.parametrize("filename", ["notpyproject.toml", "notsetup.cfg"])
def test_lookalike_metadata_does_not_emit_public_diagnostics(tmp_path, filename):
    bundle = metadata_bundle(tmp_path, "ordinary inert text", filename)
    assert bundle.outcome == StageOutcome.SUCCEEDED
    assert _without_summary(bundle) == []


@pytest.mark.parametrize("filename", ["nested/notpyproject.toml", "nested/notsetup.cfg"])
def test_lookalike_metadata_is_not_decoded_or_charged_to_read_budget(
    tmp_path, filename, monkeypatch
):
    target = tmp_path / filename
    target.parent.mkdir(parents=True)
    target.write_bytes(b"\xff")
    assert pypi.scan_pypi(tmp_path, [filename]) == ([], [])
    monkeypatch.setattr(pypi, "MAX_FILE_BYTES", 0)
    assert pypi.scan_pypi(tmp_path, [filename]) == ([], [])


@pytest.mark.parametrize(
    "filename",
    [
        "subproject/pyproject.toml",
        "tests/fixtures/invalid/pyproject.toml",
        "examples/invalid/setup.cfg",
    ],
)
def test_exact_nested_metadata_keeps_diagnostics(tmp_path, filename):
    bundle = metadata_bundle(tmp_path, "[broken", filename)
    [signal] = _without_summary(bundle)
    assert signal.signal_type == "sast-scan-skipped"
    assert signal.evidence[0].location == filename
    (tmp_path / "pyproject.toml").write_text("[tool.fixture]\noption = true")
    _, skipped = pypi.scan_pypi(tmp_path, ["pyproject.toml", filename])
    assert len(skipped) == 1
    assert skipped[0]["path"] == filename


def test_lookalike_pyproject_cannot_select_a_build_backend(tmp_path):
    source = '[build-system]\nrequires=[]\nbuild-backend="backend"\nbackend-path=["local"]\n'
    (tmp_path / "notpyproject.toml").write_text(source)
    (tmp_path / "local").mkdir()
    (tmp_path / "local/backend.py").write_text("pass\n")
    paths = ["notpyproject.toml", "local/backend.py"]
    assert pypi._backend_file_sets(tmp_path, paths) == (frozenset(), frozenset())
    assert pypi._config_findings("notpyproject.toml", source) == []
    assert pypi._entry_point("notpyproject.toml", frozenset()) == "runtime"


def test_lookalike_setup_cfg_does_not_generate_config_findings():
    assert pypi._config_findings("notsetup.cfg", "[options]\nsetup_requires=fixture") == []


@pytest.mark.parametrize(
    "filename", ["pyproject.toml", "setup.cfg", "top_level.txt", "entry_points.txt"]
)
def test_metadata_classifier_uses_exact_basename(filename):
    assert pypi._metadata_filename("nested/" + filename) == filename
    assert pypi._metadata_filename("nested/not" + filename) is None
    assert pypi._metadata_filename(filename + ".bak") is None
    assert pypi._metadata_filename(filename.upper()) is None
