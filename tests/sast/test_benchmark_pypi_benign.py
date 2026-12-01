from __future__ import annotations

from uuid import UUID

from hyena_contracts import ProducerInfo, SignalBundle, StageOutcome

from scripts.benchmark_pypi_benign import bundle_verdict, select_distribution


def test_select_distribution_prefers_sdist() -> None:
    metadata = {
        "info": {"version": "1.2.3"},
        "urls": [
            {
                "filename": "demo-1.2.3-py3-none-any.whl",
                "packagetype": "bdist_wheel",
                "size": 10,
                "url": "https://files.pythonhosted.org/demo.whl",
                "digests": {"sha256": "a" * 64},
                "yanked": False,
            },
            {
                "filename": "demo-1.2.3.tar.gz",
                "packagetype": "sdist",
                "size": 20,
                "url": "https://files.pythonhosted.org/demo.tar.gz",
                "digests": {"sha256": "b" * 64},
                "yanked": False,
            },
        ],
    }

    selected = select_distribution("demo", metadata)

    assert selected is not None
    assert selected.filename == "demo-1.2.3.tar.gz"


def test_empty_signal_bundle_is_benign() -> None:
    bundle = SignalBundle(
        artifact_id=UUID("00000000-0000-0000-0000-000000000001"),
        producer=ProducerInfo(name="test", version="1"),
        outcome=StageOutcome.SUCCEEDED,
    )

    assert bundle_verdict(bundle) == "benign"
