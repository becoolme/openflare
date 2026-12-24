# Contributing

Code, comments, test data and config must be English/ASCII (CI runs `scripts/check-no-cjk.py`); write non-ASCII test input as escapes (`"\u{4e2d}"` in Rust, `"\u4e2d"` in JS/JSON).

Every `unsafe` block in production code (`--lib --bins`) must have a
`// SAFETY:` comment on the preceding line stating why the block's
preconditions hold. CI enforces it with
`cargo clippy --workspace --lib --bins -- -D clippy::undocumented_unsafe_blocks`;
run the same command locally before pushing.

Clippy warning counts are ratcheted shrink-only per `crate::lint` against
`scripts/clippy-baseline.json`: fix new warnings instead of growing the
baseline. CI pins the clippy toolchain and the baseline records the clippy
version that produced it; the check refuses to compare across versions. Bump
the pinned toolchain only in a dedicated change that also regenerates the
baseline with `node scripts/check-clippy-ratchet.mjs --write <clippy-json>`.
Regenerate the baseline in the same change after reducing counts as well: a
count that shrank below a stale baseline fails the check until it is refreshed.

CI enforces Rust formatting with `cargo fmt --all -- --check` in the lint job.
Run `cargo fmt` before pushing. Keep formatting-only changes free of semantic
changes. Pull requests land as squash commits, so record a formatting-only
change in `.git-blame-ignore-revs` after it reaches `main`, using the main
commit, not the pull request branch commit.

## File-size budget

Rust source files (`*.rs`) have a shrink-only line-count budget. Existing
files over 1,500 lines are recorded in `scripts/file-size-baseline.json`;
their counts may only go down, and new files may not exceed 1,500 lines.
Split oversized files rather than growing the baseline. The full-tree check
runs in CI (`node scripts/check-file-size.mjs`); `--write` regenerates the
baseline and is only for a deliberate, reviewed commit.

For fast local feedback, enable the checked-in pre-commit hook once per
clone:

```sh
git config core.hooksPath .githooks
```

The hook only checks staged `*.rs` files. It is a convenience, not the
enforcement of record: CI still checks the whole tree even when the hook is
not enabled. Vendored and generated Rust sources are excluded explicitly in
`scripts/check-file-size.mjs`; Cap'n Proto files and other source types are
outside this budget.
