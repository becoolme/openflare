# Security

OpenFlare runs untrusted Workers code next to your data, so please report
vulnerabilities privately instead of opening a public issue. Use GitHub's
"Report a vulnerability" button on the Security tab of this repository
(private vulnerability reporting is enabled).

Please include:

- the affected version or commit,
- a minimal reproduction (inputs, observed vs expected behaviour),
- the deployment mode (standalone or Kubernetes) and anything unusual about it.

Do not include real tenant data, tokens or signing keys in a report. We aim to
acknowledge a report within 72 hours.

Scope notes: standalone mode assumes one trusted owner; tenant isolation,
egress policy, signed snapshots and the `of` CLI's credential handling are in
scope. Findings that need an already-compromised host or a leaked master token
are generally out of scope.

The pinned runtime is also replayed against published workerd/V8/Brotli
vulnerability reproductions; see
[`docs/security-regression.md`](docs/security-regression.md) for the suite
and how to add a case.
