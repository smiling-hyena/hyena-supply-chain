"""Bounded DAST detail snapshots are public contracts with explicit incompleteness."""

import json
from typing import Any
from uuid import UUID

from hyena_contracts import (
    DAST_DETAIL_SECTIONS,
    DAST_DETAILS_KEY,
    DastDetailsSnapshot,
    Ecosystem,
    bounded_dast_snapshot,
)

ARTIFACT_ID = UUID("00000000-0000-4000-8000-000000000001")
BUNDLE_RUN_ID = UUID("00000000-0000-4000-8000-000000000002")


def test_snapshot_contract_keeps_native_and_bundle_run_identities_separate():
    snapshot = bounded_dast_snapshot(
        artifact_id=ARTIFACT_ID,
        ecosystem=Ecosystem.PYPI,
        source_run_id="native-pypi-analysis-id",
        bundle_run_id=BUNDLE_RUN_ID,
        sections={"process": {"commands": [{"pid": 0}]}},
        unavailable={"network": "pcap detail unavailable"},
    )

    assert isinstance(snapshot, DastDetailsSnapshot)
    assert snapshot.artifact_id == ARTIFACT_ID
    assert snapshot.ecosystem is Ecosystem.PYPI
    assert snapshot.source_run_id == "native-pypi-analysis-id"
    assert snapshot.bundle_run_id == BUNDLE_RUN_ID
    assert set(snapshot.sections) == set(DAST_DETAIL_SECTIONS)
    assert snapshot.sections["process"].status == "available"
    assert snapshot.sections["process"].totals == {"commands": 1}
    assert snapshot.sections["network"].status == "unavailable"
    assert snapshot.sections["network"].reason == "pcap detail unavailable"
    assert snapshot.sections["filesystem"].reason == "section not recorded"
    assert DAST_DETAILS_KEY == "dast_details_snapshot"


def test_item_limits_keep_original_totals_and_identify_truncation_without_mutation():
    source = {
        "commands": [{"argv": ["python", "-c", "x" * 5000]} for _ in range(4)],
        "process_tree": {str(i): {"pid": i} for i in range(2005)},
    }
    before = json.dumps(source, sort_keys=True)

    snapshot = bounded_dast_snapshot(
        artifact_id=ARTIFACT_ID,
        ecosystem=Ecosystem.NPM,
        source_run_id="npm-run-1",
        bundle_run_id=BUNDLE_RUN_ID,
        sections={"process": source},
    )
    section = snapshot.sections["process"]

    assert json.dumps(source, sort_keys=True) == before
    assert section.status == "partial"
    assert section.totals == {"commands": 4, "process_tree": 2005}
    assert section.data is not None
    assert len(section.data["process_tree"]) == 2000
    assert len(section.data["commands"][0]["argv"][2]) <= 4000
    assert "/process/process_tree" in section.truncated_paths
    assert "/process/commands/0/argv/2" in section.truncated_paths


def test_depth_and_whole_snapshot_budgets_bound_the_json_output():
    deep: dict[str, object] = {"value": "leaf"}
    for index in range(10):
        deep = {f"level-{index}": deep}
    huge = {"records": ["x" * 4000 for _ in range(300)]}
    source: dict[str, Any] = {name: huge for name in DAST_DETAIL_SECTIONS}
    source["process"] = {"deep": deep, **huge}
    before = json.dumps(source, sort_keys=True)

    snapshot = bounded_dast_snapshot(
        artifact_id=ARTIFACT_ID,
        ecosystem=Ecosystem.NPM,
        source_run_id="run-2",
        bundle_run_id=BUNDLE_RUN_ID,
        sections=source,
    )
    encoded = json.dumps(snapshot.model_dump(mode="json"), ensure_ascii=False).encode("utf-8")

    assert len(encoded) <= 1024 * 1024
    assert json.dumps(source, sort_keys=True) == before
    assert snapshot.sections["process"].status == "partial"
    assert snapshot.sections["process"].totals["records"] == 300
    assert snapshot.sections["process"].truncated_paths


def test_extreme_payload_keeps_lookup_keys_and_original_counts_within_strict_budget():
    source = {
        "commands": [{"pid": index, "argv": ["x" * 20_000]} for index in range(2_100)],
        "error": "permission denied while reading " + ("details/" * 100_000),
    }

    snapshot = bounded_dast_snapshot(
        artifact_id=ARTIFACT_ID,
        ecosystem=Ecosystem.NPM,
        source_run_id="synthetic-run",
        bundle_run_id=BUNDLE_RUN_ID,
        sections={"process": source},
        unavailable={"network": "permission denied " + ("path/" * 100_000)},
    )
    section = snapshot.sections["process"]
    encoded = json.dumps(snapshot.model_dump(mode="json"), ensure_ascii=False).encode("utf-8")

    assert len(encoded) <= 1024 * 1024
    assert section.data is not None
    assert "commands" in section.data
    assert section.totals["commands"] == 2_100
    assert section.status == "partial"
    assert section.truncated_paths
    network_reason = snapshot.sections["network"].reason
    assert network_reason is not None
    assert "permission denied" in network_reason


def test_oversized_section_shortens_lists_before_lookup_keys():
    # A PyPI run whose file list alone passes the budget: the section's own
    # keys must survive, or the viewer loses every list behind them.
    source = {
        "created": [
            f"/usr/lib/python3/site-packages/pkg/{index:05d}/" + "x" * 90 for index in range(2_000)
        ],
        "outside_package_dir": ["/home/dev/.ssh/id_rsa"],
        "sensitive_path_hits": ["/home/dev/.aws/credentials"],
    }
    network = {"dns_queries": [], "raw_connect_targets": [{"ip": "192.0.2.1"}]}
    snapshot = bounded_dast_snapshot(
        artifact_id=ARTIFACT_ID,
        ecosystem=Ecosystem.PYPI,
        source_run_id="synthetic-run",
        bundle_run_id=BUNDLE_RUN_ID,
        sections={
            "filesystem": source,
            "process": {"commands": [{"argv": ["x" * 100] * 50} for _ in range(2_000)]},
            "network": network,
        },
    )
    encoded = json.dumps(snapshot.model_dump(mode="json"), ensure_ascii=False).encode("utf-8")

    assert len(encoded) <= 1024 * 1024
    filesystem = snapshot.sections["filesystem"].data
    assert filesystem is not None
    assert set(filesystem) == {"created", "outside_package_dir", "sensitive_path_hits"}
    assert snapshot.sections["filesystem"].totals["created"] == 2_000
    assert snapshot.sections["network"].data == network
