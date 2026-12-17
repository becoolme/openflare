# Agent notes

Repository-wide rules (English/ASCII only, documented `unsafe` blocks) are in
[CONTRIBUTING.md](CONTRIBUTING.md) and apply to agents as well.

## Clean up after local testing

As soon as a local test run finishes (pass or fail), remove the Docker
resources and temporary files it created, so the machine does not fill up.

- Docker: tear down compose projects with
  `docker compose -p <project> down -v --remove-orphans`, using the same
  project name and `-f` files the run used (the `deploy/standalone/e2e*.sh`
  scripts do this in their `EXIT` trap; do the same for anything started by
  hand). Remove containers, volumes, networks and locally built test images
  (for example from `deploy/docker/Dockerfile.cells`) the run left behind,
  delete kind clusters (`kind delete cluster --name ...`), then run
  `docker builder prune -f` for dangling build cache. Only remove what the run
  created; do not prune unrelated containers, volumes or images that someone
  else may still be using.
- Files: delete temporary directories and outputs (`mktemp` dirs, rendered
  configs, downloaded binaries such as fetched `workerd`, logs and reports that
  are not committed), extra git worktrees (`git worktree remove` then
  `git worktree prune`), and symlinks added only for the run.
- Large build output: drop throwaway `CARGO_TARGET_DIR`s or other build dirs
  created just for one check; reuse a shared target dir instead of creating a
  new one per worktree where possible.
- If something has to stay for debugging, say so in the PR or report and name
  what is left and where, rather than leaving it silently.

## Identity keys must outlive restarts

When a receiver deduplicates, orders or fences on a key the sender makes up
(for example `(bootId, seq)`, an idempotency key, a lease owner or a cursor),
that key must stay unique for as long as the receiver remembers it. The
receiver usually remembers far longer than the sender lives.

- Do not build "unique per process" ids from the PID, the hostname, the
  container name or config values alone. In a container the PID is the same
  (usually 1) on every start, and the hostname often is too. Use OS
  randomness, a persisted boot counter, or both together with a fine-grained
  start time.
- An in-memory counter (a `seq` that starts at 0 or 1) is only safe next to
  a component that changes on every start.
- A receiver that answers "duplicate, ignored" with a success status hides
  data loss. The sender must tell an expected duplicate (a retry of the same
  body) from an unexpected one (a fresh key that was already taken), and
  count and log the unexpected case.
- Test across a restart: run two sender instances against one receiver that
  keeps state, and assert that the second instance's data is stored. Unit
  tests that inject a fixed id never exercise the code that generates it.

## Pull requests

### Language

- Write the PR title and description in English, even when the change edits a
  Chinese document such as `*.zh-CN.md`. The document keeps its own language.
- The same applies to commit messages, review replies and PR comments.
- Write in plain technical English. Spell out what you mean, define
  abbreviations on first use, and avoid internal shorthand that a reviewer
  outside the conversation would not know.

### Title

- Use Conventional Commits: `type(scope): summary`, where `type` is one of
  `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `chore`, `ci` or
  `build`, and `scope` names the main area touched (for example `containers`,
  `of-host`, `of-sql`, `cli`).
- Write the summary as an imperative, lower-case phrase of about 70 characters
  or less, with no trailing period. Reference the issue it closes in the body,
  not the title, unless the title would be ambiguous without it.
- Mark a stacked PR in the title as `[stacked on #N]` and say in `Notes` what
  must merge first.

### Description

Use these sections, in this order. Leave out an optional section when it has
nothing to say. Do not write "N/A".

1. `## Summary`: required. Say in two to five sentences what changes and the
   effect a user or operator will see.
2. `## Why`: required. Give the problem, the root cause for a fix, or the
   motivation for a feature, and link the issue with `Closes #N` when there is
   one.
3. `## Changes`: required. Give a bullet list of the concrete changes grouped
   by area, and name files or modules where that helps review. Call out
   behaviour changes, new configuration, migrations and anything removed.
4. `## Test plan`: required. Use a checklist of what was actually run, with
   the exact command and its result (for example
   `cargo test -p of-host` with its pass and fail counts). Mark only checks
   that really ran as `[x]`. List checks left to CI or still to run as `[ ]`,
   and say why. Never claim a result that was not observed.
5. `## Notes`: optional. Cover merge order and dependencies, rollout or
   upgrade steps, known risks and limits, deliberate follow-ups (with issue
   links), and anything left on disk for debugging.

Further rules:

- Refer to work in the other repository as `owner/repo#N` (for example
  `becoolme/openflare#316`), so the link resolves from either repository.
- Keep the description current. When review or a rebase changes the scope,
  the section numbering or the merge order, update the title and description
  to match.
- Do not add AI attribution lines such as `Co-Authored-By` or "Generated with"
  to the description or to commits.

## Reviewing pull requests

Scheduled and agent-driven PR reviews (triage, fixing blocked PRs, local
checks and merging) follow [docs/pr-review.md](docs/pr-review.md).

## Branch protection on main

main is protected (becoolme/openflare-control#326). The settings are:

- Every PR must pass these GitHub Actions checks before it can merge:
  `Detect code changes`, `No CJK in tracked files`, `Rust tests`,
  `Contract matrix and binding inventory`, `Unsafe blocks are documented`,
  `Real-workerd tests`, `runtime-alerts`, `Persistence fuzz (repeated kill -9)`,
  `Facade and contract checks`, `Rust dependency scan`.
- PRs merge through the GitHub merge queue (ruleset "main merge queue").
  The branch does not need to be up to date with main: the queue tests each
  PR on top of main and the entries ahead of it. Once the PR's checks are
  green, enqueue it with `gh pr merge N`.
- Do not run `gh pr update-branch` or rebase only to catch up with main.
  Every update re-runs the full CI on the PR, and those runs compete with the
  merge queue's runs for the same runners. Update a branch only to resolve a
  conflict or to pick up a fix the PR needs.
- Admins are not enforced. The owner may still push small changes directly to
  main, and can override with `gh pr merge --admin`. Use the override only as
  a deliberate owner decision, never to get a red or pending PR in.
- Force pushes to main and deleting main are blocked.

When you add, rename or remove a CI job, update the required check list in the
same change. Read the current settings with
`gh api repos/<repo>/branches/main/protection` and write them with
`gh api -X PUT .../protection`. Otherwise PRs wait forever for a check that no
longer exists, or the new job is not enforced.

A required check must report on every PR. Do not add a `paths` filter to the
`pull_request` trigger of `ci.yml`, because a workflow skipped that way never
reports. Gate jobs with the `changes` job and an `if:` instead: a job skipped by
`if:` counts as passing.
