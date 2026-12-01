# Preparer

Takes the original of an `ArtifactManifest` out of `ArtifactStore`, validates and extracts it without executing it, and
produces a `PreparedArtifact`. It checks tar/zip archives for path escapes, links, duplicate paths, and limits on file
count and extracted size.

It also limits individual file size, path length, compression ratio, case collisions and nested archives. If the size or
SHA-256 of the archive and the manifest differ, it fails before extraction, and extracted files have their execute
permission removed. The default limits are in `PreparationLimits` (100,000 files, 1 GiB total extracted, 100 MiB per
file, 1,024-character paths, 200x compression ratio).

A rejection of the archive itself is distinguished as `ArchiveRejected` (a subclass of `PreparationError`). Reading the
same bytes again gives the same result, so the operational analyze worker does not retry. It leaves a "refused" report
and ends the job. If the store cannot be read, that environment problem stays a plain `PreparationError` and is retried.

A path that appears a second time is rejected, but if the two entries are regular files with identical bytes, the second
one is skipped (build tools sometimes add a file twice). A refusal report is `insufficient_evidence` by default and does not enter the human review
queue. However, duplicate paths with different bytes and paths that climb out of the package look like a way of hiding
content from scanners, so they are recorded as `suspicious` (risk 0.6) and sent to the review queue. Exceeding the size
limit is a matter of volume, so it stays `insufficient_evidence`.

A directory that was already extracted at a separate trusted boundary can be adopted through the public API
`adopt_extracted_artifact`. This path re-validates the size and SHA-256 of the source archive, the allowed `data/`
boundary, symlinks and reparse points, special files, and the actual paths and sizes against the trusted extraction
inventory, and then produces the common `PreparedArtifact`. In operation it is used for originals that cannot be opened
here, such as the password-protected research archives that come in through `ingest`. Package files are never imported
or executed.

In operation, the analyze worker of `apps/worker` and `apps/orchestrator` call this module as a library. Standalone CLI:

```bash
uv run hyena-preparer run --input artifact.json --output prepared.json \
  --extract-root data/prepared --artifact-store data/quarantine
```

In the CLI, `HYENA_PREPARE_MAX_FILES` and `HYENA_PREPARE_MAX_UNPACKED_BYTES` change the limits on file count and total
extracted size.
