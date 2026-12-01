import base64
import gzip
import hashlib
import json
from uuid import uuid4

import pytest
from hyena_contracts import ProducerInfo, SignalBundle, StageOutcome
from hyena_sast.rule_source import (
    attach_rule_source,
    capture_rule_source,
    export_rule_source,
)

from tests.sast.test_code_context import make_signal


def test_snapshot_preserves_source_and_is_shared_once(tmp_path):
    source = 'def check(value):\n    return value == "windows"\n'
    (tmp_path / "rules.py").write_text(source)
    snapshot = capture_rule_source(tmp_path)
    assert snapshot is not None
    raw = gzip.decompress(base64.b64decode(snapshot["data"]))
    assert hashlib.sha256(raw).hexdigest() == snapshot["sha256"]
    assert json.loads(raw) == {"rules.py": source}
    artifact_id, run_id = uuid4(), uuid4()
    bundle = SignalBundle(
        artifact_id=artifact_id,
        run_id=run_id,
        producer=ProducerInfo(name="test", version="1"),
        outcome=StageOutcome.SUCCEEDED,
        signals=[
            make_signal(signal_type=kind, artifact_id=artifact_id, run_id=run_id)
            for kind in ("fixture", "fixture", "sast-summary")
        ],
    )
    assert attach_rule_source(bundle, snapshot) is bundle
    assert bundle.signals[2].payload["rule_source_snapshot"] == {
        k: v for k, v in snapshot.items() if k != "data"
    }
    assert bundle.signals[0].payload == bundle.signals[1].payload == {}
    attach_rule_source(bundle, snapshot, include_data=True)
    assert bundle.signals[2].payload["rule_source_snapshot"] == snapshot
    exported = export_rule_source(tmp_path / "snapshots", snapshot)
    assert exported.name == snapshot["sha256"] + ".json.gz"
    assert gzip.decompress(exported.read_bytes()) == raw
    first_mtime = exported.stat().st_mtime_ns
    assert export_rule_source(exported.parent, snapshot).stat().st_mtime_ns == first_mtime
    (tmp_path / "rules.py").write_text("changed on disk")
    assert json.loads(raw)["rules.py"] == source


def test_no_source_or_no_findings_does_not_invent_a_signal(tmp_path):
    assert capture_rule_source(tmp_path) is None
    bundle = SignalBundle(
        artifact_id=uuid4(),
        producer=ProducerInfo(name="test", version="1"),
        outcome=StageOutcome.SUCCEEDED,
    )
    assert attach_rule_source(bundle, {"data": "unused"}).signals == []


def test_export_rejects_content_digest_mismatch(tmp_path):
    snapshot = {
        "data": base64.b64encode(gzip.compress(b"{}", mtime=0)).decode(),
        "sha256": "wrong",
    }
    with pytest.raises(ValueError, match="digest"):
        export_rule_source(tmp_path, snapshot)
