import importlib.util
from pathlib import Path


SCRIPT = Path(__file__).with_name("compare-relay-runs.py")
spec = importlib.util.spec_from_file_location("compare_relay_runs", SCRIPT)
module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(module)


def test_only_identical_versions_contribute_to_relay_comparison():
    before = {
        "@scope/target@1.0.0": {"install_succeeded": False, "require_probe_gaps": [
            {"failure_kind": "dependency_unavailable"}], "counts": {"function_ctor_calls": 0},
            "stages": [{"stage": "install", "status": "failed"}]},
        "target@2.0.0": {"install_succeeded": True, "counts": {"function_ctor_calls": 9}},
    }
    after = {
        "@scope/target@1.0.0": {"install_succeeded": True, "require_probe_gaps": [],
                                "counts": {"function_ctor_calls": 2},
                                "stages": [{"stage": "install", "status": "succeeded"},
                                           {"stage": "require_probe", "status": "succeeded"}]},
        "target@3.0.0": {"install_succeeded": True, "counts": {"function_ctor_calls": 3}},
    }
    result = module.compare(before, after)
    assert result["matched_packages"] == 1
    assert result["before"]["install_failed"] == 1
    assert result["after"]["install_failed"] == 0
    assert result["before"]["probe_gap"] == 1
    assert result["after"]["probe_gap"] == 0
    assert result["after"]["behavior_counts"]["function_ctor_calls"] == 2
    assert result["after"]["signal_occurrence_rates"]["function_ctor_calls"] == 1.0
    assert result["before"]["executed_stages"]["@scope/target@1.0.0"] == ["install"]
    assert result["after"]["executed_stages"]["@scope/target@1.0.0"] == ["install", "require_probe"]
