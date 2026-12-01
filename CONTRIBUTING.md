# Contributing

Thanks for your interest in improving this project. It is a supply-chain attack detection pipeline for
npm and PyPI packages: a collector, static analysis (SAST), sandboxed dynamic analysis (DAST), an LLM
judgment step, deterministic verification rules, a reporter and a read-only dashboard.

## Safety rules (never break these)

- Never install, import, build or run a collected package on your own machine. Only the DAST sandbox
  executes packages.
- Keep package artifacts and analysis output under `data/`, never in Git.
- Use synthetic fixtures in tests. Never commit real malicious samples.
- Do not mount the host Docker socket or broad host paths into pipeline containers.
- Do not weaken the sandbox isolation to make a test pass.

## Development setup

1. Install Python 3.12 and [uv](https://docs.astral.sh/uv/).
2. `uv sync` installs the workspace.
3. Copy `.env.example` to `.env` for local settings.
4. `make check` runs formatting, linting, type checking, schema checks and tests.

On a machine without `make`, run the same steps listed in the `Makefile` (ruff format and check, pyright,
schema comparison, pytest).

## Code style

- Formatting and linting: `ruff` (settings in `pyproject.toml`).
- Types: `pyright`.
- Models shared between modules live in `packages/contracts`. Change them only together with the
  regenerated JSON schemas (`make schemas`).
- A module must not import another module's internals. Use the shared contracts or the public pipeline
  boundary.

## Branches and commits

- Branch names: `<type>/<short-english-name>`, for example `fix/quarantine-size-check`.
- Commit and pull request titles: `<type>: <short title>`, a noun phrase of about 30 characters or fewer.
  Put the reasons in the body.
- Types: `feat`, `fix`, `docs`, `test`, `refactor`, `chore`.
- Do not push to `main` directly and do not force-push shared branches.

## Pull requests

1. Open an issue or discussion first for larger changes.
2. Branch from `main`, keep one logical change per pull request, and add a regression test for behavior
   changes.
3. Make sure `make check` passes.
4. Describe what changed, why, and how you tested it. State what you did not test.
5. A pull request needs at least two approvals from maintainers other than its author.

## Reporting security issues

Do not open a public issue for a vulnerability in this project. Report it privately; see [SECURITY.md](SECURITY.md). Contact the maintainers through
the repository's security advisory feature.
