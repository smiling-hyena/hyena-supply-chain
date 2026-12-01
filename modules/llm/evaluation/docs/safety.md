# Safety policy

This policy covers the offline evaluation tools under `modules/llm/evaluation`, which
perform static inspection only. (The analysis pipeline executes packages only inside the
attested DAST sandbox, and its model endpoint rules are in [`../../README.md`](../../README.md).) Package files are untrusted data and
must be read as bytes or text. They must never be imported, installed, executed,
built, tested, or used as shell input.

## Prohibited actions

- Never run npm, npx, yarn, pnpm, pip, setup.py, package entrypoints, or lifecycle scripts on samples.
- Never execute JavaScript, TypeScript, Python, shell, PowerShell, binaries, shortcuts, or macros from samples.
- Never contact URLs, IP addresses, or domains found in samples.
- Never deserialize sample data with pickle, marshal, or another execution-capable format.
- Never disable Defender, SmartScreen, antivirus, or firewall protections.
- Never add the sample directories to an antivirus exclusion list.
- Never assume a VM or container makes execution safe.

## Trust boundaries

- `data/llm/datasets/archives` and `data/llm/datasets/extracted` contain untrusted data.
- `data/llm/datasets/prepared` contains text derived from untrusted data.
- `modules/llm/evaluation/scripts` and `config` contain trusted tooling and must not be modified by samples.
- The evaluation model server must bind only to `127.0.0.1`; `run_eval.py` and `local_chat.py`
  refuse any non-loopback address.

## Archive handling

Archive validation is mandatory before extraction. Extraction is opt-in and must
reject path traversal, absolute paths, Windows device names, links/reparse points,
oversized paths, excessive entry counts, excessive uncompressed size, and suspicious
compression ratios. Actual DataDog samples must not be extracted without separate
approval.

## Incident response

If a sample is accidentally executed, disconnect networking without powering off,
stop analysis, record what ran and when, and use a separate trusted device to plan
credential rotation and forensic response. Do not continue experimenting on the host.
