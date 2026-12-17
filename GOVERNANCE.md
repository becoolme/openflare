# Governance

This document describes how the OpenFlare runtime repository makes decisions,
reviews and releases changes, and handles security reports. The control-plane
repository has additional release and deployment rules of its own; this file
governs the runtime, CLI, cell components, contracts and documentation in
`becoolme/openflare`.

## Roles

- **Maintainers** have write access to the repository. They review and merge
  changes, cut releases, handle security reports and can revert a change that
  breaks the project. Their activity is visible in the repository's
  contributors, reviews and release history.
- **Reviewers** are contributors whose review is regularly requested for a
  subsystem. Review is advisory unless a maintainer delegates merge authority.
- **Contributors** open issues and pull requests. Anyone may propose a design,
  reproduce a bug or send a fix.
- **Security reporters** follow [SECURITY.md](SECURITY.md) and report
  privately. Do not open a public issue for a suspected vulnerability.

## Decisions

- Small changes use **lazy consensus**: a pull request with passing checks and
  no unresolved maintainer objection can merge.
- Larger changes start as an issue or a design document describing the
  problem, the alternatives, the trust-boundary impact and the migration path.
  A maintainer accepts the direction before implementation; the issue then
  carries the appropriate `priority/*` and `area/*` labels.
- `blocked` means the issue is not ready for implementation because a
  decision or dependency is missing. Do not claim a `blocked` issue.
- `claimed` means an agent or contributor is actively working on the issue.
  Claim by adding the label when you have permission; otherwise state that
  you are starting work in the issue. Maintainers may assign the issue, but
  the label is the signal. Skip issues that already have it.
- Maintainers may close an issue as `wontfix` or `invalid` with a reason. A
  disagreement about direction is resolved by a maintainer decision recorded
  in the issue, not by merging conflicting implementations.

## Pull requests

- Contributor changes land through a pull request. Required CI checks must
  pass before merge; a maintainer may not bypass a failing security or
  correctness gate without documenting why. A direct maintainer push is an
  exceptional owner decision for a small correction; it is not the
  contributor path and does not set a precedent for bypassing review.
- Pull requests normally merge through the merge queue. Do not update a
  branch merely to catch up with `main`; update it to resolve a conflict or
  to pick up a change the pull request needs.
- A pull request states the problem, the approach, the tests run and any
  trust-boundary, credential, API, wire-format or configuration change.
- Changes that add or widen a principal, credential, route, binding or secret
  path must update the relevant contract inventory or fixture and the
  affected security and compatibility documentation.
- Review is about correctness, security, operability and maintainability, not
  style preferences that the formatter already decides.
- AI-assisted changes follow [AI-DECLARATION.md](AI-DECLARATION.md) and
  remain the responsibility of the person who submits them.
- Agent-authored and agent-reviewed pull requests are normal project work,
  not a lower bar: they disclose significant AI authorship, carry tests,
  pass the same required checks and follow the review rules in
  [docs/pr-review.md](docs/pr-review.md). A maintainer remains accountable
  for review and merge decisions, including when an agent performs the
  mechanical review work. Agents never merge red or pending pull requests
  and never use administrative overrides.
- Maintainer triage and agent-driven review of open pull requests follow
  [docs/pr-review.md](docs/pr-review.md).

## Releases

- Runtime releases are cut from `main` by a maintainer. Tags matching `of-v*`
  run the release workflow, which builds the CLI and runtime packs for the
  supported Linux and macOS platforms, generates checksums, SBOMs, keyless
  signatures and build provenance, and publishes a GitHub release.
- Before tagging a release, update [CHANGELOG.md](CHANGELOG.md) with the new
  version, its user-visible changes and any migration notes. The release
  workflow checks that the newest release entry matches the release tag before
  it starts the build matrix, so a tag cannot silently omit the changelog.
- Every release evaluates the conformance gate before artifacts are built.
  A green exact or recent conformance run is required unless a maintainer
  uses the manual-dispatch override recorded in the release manifest and
  notes.
- Release notes describe installation, verification and conformance evidence.
  User-visible changes, upgrade steps and known limitations belong in the
  changelog. Security fixes may be described without reproducing an exploit.
- The supported upgrade paths are the installer and `of upgrade`; both verify
  artifact checksums. Operators who need supply-chain authentication should
  follow [docs/release-verification.md](docs/release-verification.md) before
  executing downloaded artifacts.

## Security advisories

- Reports arrive through GitHub Security Advisories; we aim to acknowledge
  a report within 72 hours.
- A maintainer triages severity, prepares a fix privately when needed and
  coordinates disclosure with the reporter. Reporters are credited unless
  they ask otherwise.
- Published fixes are noted in the release and changelog at a level that
  helps operators decide whether to upgrade without providing a working
  exploit.
- The runtime security regression suite in
  [docs/security-regression.md](docs/security-regression.md) replays public
  workerd and dependency vulnerability reproductions against the pinned
  runtime. A new public reproduction should be added there when it exercises
  a supported runtime path.

## Changing this document

Governance changes are proposed by pull request to this file and require
maintainer approval. [CONTRIBUTING.md](CONTRIBUTING.md) states the source,
test and formatting rules that apply to every contribution.
