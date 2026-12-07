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
