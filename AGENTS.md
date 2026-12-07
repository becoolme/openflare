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
