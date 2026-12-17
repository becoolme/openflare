# Contributing

Code, comments, test data and config must be English/ASCII (CI runs `scripts/check-no-cjk.py`); write non-ASCII test input as escapes (`"\u{4e2d}"` in Rust, `"\u4e2d"` in JS/JSON).

Every `unsafe` block in production code (`--lib --bins`) must have a
`// SAFETY:` comment on the preceding line stating why the block's
preconditions hold. CI enforces it with
`cargo clippy --workspace --lib --bins -- -D clippy::undocumented_unsafe_blocks`;
run the same command locally before pushing.

Clippy warning counts are ratcheted shrink-only against
`scripts/clippy-baseline.json`: fix new warnings instead of growing the
baseline. Regenerate the baseline deliberately after reducing counts with
`node scripts/check-clippy-ratchet.mjs --write <clippy-json>`.

CI enforces Rust formatting with `cargo fmt --all -- --check` in the lint job.
Run `cargo fmt` before pushing. Keep formatting-only changes free of semantic
changes. Pull requests land as squash commits, so record a formatting-only
change in `.git-blame-ignore-revs` after it reaches `main`, using the main
commit, not the pull request branch commit.
