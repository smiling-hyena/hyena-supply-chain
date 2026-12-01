# Benign reference dataset

This dataset contains 20 npm and 20 PyPI public-registry release archives used
as normal-reference candidates. Registry publication does not prove that a
release is harmless, so the label is explicitly scoped as a reference-candidate
label and should be reviewed if a surprising result appears.

Safety properties:

- No `npm`, `pip`, Node.js, package import, build, test, or lifecycle command is used.
- Metadata is fetched only from `registry.npmjs.org` and `pypi.org`.
- Archives are fetched only from `registry.npmjs.org` and `files.pythonhosted.org`.
- Registry digests are verified when supplied.
- Every archive entry is inspected before extraction.
- Absolute paths, traversal, links, reparse entries, devices, special files,
  case-colliding paths, oversized archives, excessive entries, and suspicious
  compression ratios are rejected.
- Regular files are copied as bytes; archive permissions are not applied.
- Model input and ground truth are stored separately.

Primary outputs:

- `data/llm/datasets/prepared/benign-inputs-v1.jsonl`: static model input only.
- `data/llm/datasets/prepared/benign-ground-truth-v1.jsonl`: labels and provenance.
- `data/llm/datasets/prepared/benign-preparation-manifest-v1.json`: run summary and hashes.
- `data/llm/datasets/benign-metadata/registry-snapshot-v1.json`: pinned versions, URLs,
  download hashes, accepted candidates, and rejections.
- `data/llm/datasets/benign-metadata/archive-reports-v1/`: per-archive entry reports.

The preparation script is dry-run by default. A new run requires an explicit
`--execute` flag and refuses to overwrite an existing completed dataset.
