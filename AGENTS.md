# Hyena agent instructions

Team rules live in `CONTRIBUTING.md`. The rules below must never be violated.

## Safety

- Never install or execute a collected package. Only the DAST sandbox executes packages.
- Keep package artifacts and analysis output under `data/`, never in Git.
- Use synthetic fixtures in tests, never real malicious samples.
- Keep the host Docker socket and broad host paths out of pipeline containers.

## Boundaries

- Cross-module models live only in `packages/contracts`. Never create a second representation of
  an existing contract.
- Job state, leases, and database models live only in `packages/pipeline`.
- A module may import contracts and pipeline, never another module's internals.

## Workflow

- Run `make check` before finishing a change, and update tests with behavior changes.
- Re-run `make schemas` in the same commit as any contract change.
- Open a pull request with focused commits. CI must pass before merging to `main`.

## GitHub CLI safety

- Prefer an authenticated GitHub CLI over browser automation for pull request work.
- Never print or extract tokens with `gh auth token`, Git credential helpers, environment dumps, or
  verbose HTTP tracing. Authenticate interactively with `gh auth login --web` and minimum scopes.
- Treat `gh pr create/edit/comment/close/merge`, issue changes, releases, workflow dispatch/cancel,
  and repository settings as external state changes. Run them only when the user explicitly requests
  that action in the current task.
- Never use force push, push directly to `main`, bypass required reviews, or merge before CI passes
  and two approvals are present. Use squash merge only.
- Before a push or pull request, verify the staged files exclude `data/`, artifacts, results, models,
  binaries, credentials, and secrets.
