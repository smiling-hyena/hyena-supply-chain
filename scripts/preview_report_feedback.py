"""Build labelled synthetic reports for reviewing the report UI; never execute packages."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import NAMESPACE_URL, uuid5

from hyena_contracts import (
    AnalysisReport,
    ArtifactManifest,
    Ecosystem,
    FileEntry,
    PackageRef,
    PreparedArtifact,
    ProducerInfo,
    SignalBundle,
    StageOutcome,
    Verdict,
    VerdictLabel,
)
from hyena_contracts.io import dump_model
from hyena_dashboard_api.registry import package_context
from hyena_sast import analyze


def build_preview(output: Path) -> list[str]:
    output.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    ids = []
    for ecosystem, version in (
        (Ecosystem.NPM, "1.0.3"),
        (Ecosystem.NPM, "1.0.2"),
        (Ecosystem.PYPI, "1.0.3"),
    ):
        name = "@hyena-preview/report-demo" if ecosystem is Ecosystem.NPM else "hyena-preview-demo"
        source = output.parent / "report-feedback-sources" / ecosystem.value / version
        source.mkdir(parents=True, exist_ok=True)
        if ecosystem is Ecosystem.NPM:
            files = {
                "package.json": json.dumps(
                    {
                        "name": name,
                        "version": version,
                        "scripts": {"postinstall": "node index.js"},
                    },
                    indent=2,
                ),
                "index.js": (
                    "function configure() {\n  const mode = process.env.NODE_ENV;\n"
                    "  return mode || 'development';\n}\n"
                ),
            }
        else:
            files = {
                "setup.py": (
                    "from setuptools import setup\n"
                    "setup(name='hyena-preview-demo', version='1.0.3')\n"
                ),
                "preview.py": (
                    "import os\n\ndef configure():\n    token = os.getenv('PYPI_API_TOKEN')\n"
                    "    if token is None:\n        return None\n    return token\n"
                ),
            }
        entries = []
        for filename, code in files.items():
            raw = code.encode()
            (source / filename).write_bytes(raw)
            entries.append(
                FileEntry(
                    path=filename, size_bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()
                )
            )
        published = now - timedelta(days=3 if version == "1.0.3" else 36)
        dates = {
            v: (now - timedelta(days=days)).isoformat()
            for v, days in (("1.0.1", 67), ("1.0.2", 36), ("1.0.3", 3))
        }
        npm = {
            "versions": {
                v: {
                    "author": {"name": "Hyena Preview Team"},
                    "_npmUser": {
                        "name": "new-maintainer" if v == "1.0.3" else "original-maintainer"
                    },
                }
                for v in dates
            },
            "time": dates,
            "maintainers": [{"name": "original-maintainer"}, {"name": "new-maintainer"}],
            "_hyena_fetched_at": now.isoformat(),
        }
        pypi = {
            "info": {"version": version, "author": "Hyena Preview Team"},
            "ownership": {"roles": [{"role": "Owner", "user": "original-maintainer"}]},
            "releases": {v: [{"upload_time_iso_8601": date}] for v, date in dates.items()},
            "_hyena_fetched_at": now.isoformat(),
        }

        def response(url, npm=npm, pypi=pypi):
            if url.startswith("https://registry.npmjs.org/"):
                return npm
            if url.startswith("https://api.npmjs.org/"):
                return {
                    "downloads": 12840,
                    "start": (now - timedelta(days=7)).date().isoformat(),
                    "end": (now - timedelta(days=1)).date().isoformat(),
                    "_hyena_fetched_at": now.isoformat(),
                }
            if url.startswith("https://pypi.org/"):
                return pypi
            if url.startswith("https://pypistats.org/"):
                return {"data": {"last_week": 3260}, "_hyena_fetched_at": now.isoformat()}
            raise ValueError("unexpected fixture endpoint")

        # The preview fixes external inputs, then runs the real comparison,
        # date-gap and download interpretation code without network access.
        with patch("hyena_dashboard_api.registry._json", side_effect=response):
            context = package_context(ecosystem.value, name, version)
        artifact = ArtifactManifest(
            source_event_id="synthetic:report-feedback-preview",
            package=PackageRef(ecosystem=ecosystem, name=name, version=version),
            filename="preview.tgz",
            distribution_type="synthetic",
            download_url="https://example.invalid/preview.tgz",
            sha256=hashlib.sha256((name + version).encode()).hexdigest(),
            collected_at=now,
            published_at=published,
            metadata={"dashboard_sample": True, "package_context": context},
        )
        bundle = analyze(
            PreparedArtifact(
                artifact=artifact,
                outcome=StageOutcome.SUCCEEDED,
                extracted_root=source.resolve().as_uri(),
                files=entries,
            )
        )
        signals = [
            s for s in bundle.signals if s.signal_type not in {"sast-summary", "sast-scan-skipped"}
        ]
        verdict = Verdict(
            model_name="synthetic-preview",
            artifact_id=artifact.artifact_id,
            label=VerdictLabel.INCONCLUSIVE,
            risk_score=0.35,
            confidence=0.6,
            rationale="The model verdict was not run",
            evidence_signal_ids=[s.signal_id for s in signals[:2]],
            producer=ProducerInfo(name="preview", version="1"),
        )
        report_id = uuid5(NAMESPACE_URL, f"hyena-report-preview:{ecosystem.value}:{version}")
        report = AnalysisReport(
            report_id=report_id,
            artifact=artifact,
            sast_signals=bundle,
            dast_signals=SignalBundle(
                artifact_id=artifact.artifact_id,
                producer=ProducerInfo(name="preview", version="1"),
                outcome=StageOutcome.SKIPPED,
                error="The run was not requested",
            ),
            raw_llm_verdict=verdict,
            final_verdict=verdict,
        )
        dump_model(output / f"{report_id}.json", report)
        ids.append(str(report_id))
    return ids


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("data/report-feedback-preview"))
    args = parser.parse_args()
    for report_id in build_preview(args.output):
        print(f"/#/report/{report_id}")
