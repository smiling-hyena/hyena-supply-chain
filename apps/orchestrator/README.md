# Hyena Orchestrator

A composition layer that does not reference module internals directly. It takes an already collected `ArtifactManifest`,
runs Preparer → SAST → DAST → Local LLM raw verdict → verification-rule post-processing (verified adjudication) → Reporter
in that order, and returns an `AnalysisReport`. It does not call the Collector.

## Who uses it

- **Continuous operation**: the analyze worker in `apps/worker` calls this package as a library.
  It is split into `start_analysis` (preparation, SAST, DAST: the sandbox half) and `finish_analysis` (LLM call,
  post-processing, report: the model half), so one package's LLM call overlaps the next package's DAST. The two halves do not share
  mutable state.
- **Batch run**: `analyze_batch` applies the same overlap to multiple artifacts and returns reports
  in input order. If you pass `on_failure`, it tells the caller about an artifact whose preparation failed and skips it (it does not
  produce a report). `scripts/collect_and_analyze.py` uses it.
- **Single-item CLI**: `hyena-analyze`

```bash
uv run hyena-analyze run --manifest artifact.json --prepared-root data/prepared \
  --artifact-store data/quarantine --output report.json
```

The evaluation cycle tool (`scripts/run_cycle.py`) does not go through this package and combines the modules directly.

## Behavior

- DAST is delegated to `hyena_dast.analyze`. If there is no configuration or execution is not enabled, the result is `skipped`. If the execution attestation
  is not valid or does not pass the safety profile, the result is `blocked`. If the package is dropped at candidate selection
  (`dast-eligibility-v4`), it becomes a `skipped` signal bundle, and the report preserves this restriction.
  A DAST `blocked` result transitions explicitly to the `DAST_BLOCKED` stage.
- Stage transitions (`PipelineStage`) are an in-memory check of ordering at run time and are not stored in the DB.
- Per-stage times (`prepare`, `sast`, `dast`, `llm`, `adjudication`, `reporter`) are recorded in
  `AnalysisReport.stage_timings_seconds`, and the total in `total_processing_seconds`.
- The composition root injects an `ArtifactStore` and a logical `ArtifactReference`. Real file paths are not
  passed through contracts. For originals that cannot be opened here (password-protected research archives), the caller
  can swap in a different `preparer`.
