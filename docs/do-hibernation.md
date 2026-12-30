# Durable Object hibernation: staged design

Status: alarm index + alarm wake implemented (opt-in via the cell controller).
DO tenants without a fresh safe gate still stay resident.

## Default behavior

`of-host` scales idle tenants to zero, but a worker declaring DO classes is
blocked as `StructuralDurableObject` unless a fresh safe alarm gate is present,
and a worker declaring workflows is always blocked as `StructuralWorkflow`. An
open WebSocket also holds the in-flight guard. Keeping the tenant resident is
the fail-safe.

## Goal

Let idle DO tenants (including workflow engines) sleep without losing alarms,
SQLite state, or WebSocket sessions, and wake them from:
- HTTP ingress,
- cron/queue dispatch,
- DO alarms,
- WebSocket frames.

## Required primitives

1. **Persistent alarm index — implemented** in the cell-controller: the
   earliest alarm per tenant/actor, refreshed from the host's read-only
   `_cf_METADATA` alarm scan and stored in `do-alarm-index.json` in the cell
   state directory. Classes whose scan failed are recorded as unknown and are
   never considered sleepable. The index is capped globally and per tenant, so
   a tenant that schedules alarms for many objects is truncated itself and
   cannot fill the budget or deny scale-to-zero to other tenants. See
   `cell-controller/src/alarm_index.rs` and the host
   `POST /v1/introspect/alarms` endpoint.
2. **Wake RPC — implemented** as `POST /v1/do-alarm/wake`. The pod starts the
   tenant through the shared `WakeFlight`; workerd itself loads
   `metadata.sqlite:_cf_ALARM` and fires overdue alarms. The controller
   consumes `AlarmIndex::due` every 5s and re-scans the class after a wake.
3. **DO storage quiescence — partially implemented**: the waitUntil probe now
   also counts active `alarm()` handlers (`pending + alarms`), so a handler that
   already cleared its alarm but is still running blocks sleep. Open sockets and
   storage transactions still keep the tenant resident.
4. **WebSocket and sleep**: reject sleep with open sockets — an open
   socket holds the in-flight guard, so the tenant never hibernates while
   a session is live. Ingress-level detach/reattach was implemented as an
   experiment and removed (stage 3 below); Cloudflare-semantics
   hibernation is workerd's native DO mechanism, not a host feature.
5. **Workflow engine special case**: workflow DOs must wake on alarms/ops, and
   terminal retention alarms must survive sleep.

## Stages

1. **Sleep eligibility — implemented behind the gate**: the controller pushes
   `POST /v1/do-alarm/gate` (`safe` + TTL) from the alarm index. A class must
   have been scanned since the controller started, be free of unknown/truncated
   reads and have no alarm inside the 60s lead window. A missing/expired gate
   keeps the tenant resident.
2. **Alarm wake**: persist earliest alarm, wake via cell-controller, re-arm.
3. **WebSocket hibernation — REMOVED (decision: the experimental
   detach/reattach path is gone).** The ingress-level mechanism held the
   client socket across tenant sleep and reattached through a replayed
   upstream handshake. It was excised because a transparent byte tunnel
   cannot meet the platform's correctness bar for a proxied WebSocket:
   frames in flight in EITHER direction at the commit point are silently
   lost (the pump stops forwarding the instant hibernation commits, so
   server frames already written are dropped, and client frames already
   written into the dying upstream may never be consumed), while the
   client connection stays open — the loss is invisible to both peers,
   breaking the reliable-ordered-transport contract a WebSocket client is
   entitled to assume. WebSocket has no acknowledgement layer a tunnel
   could use to checkpoint the stream, so the defect is architectural,
   not implementational; the resurrected upstream was also a brand-new
   connection with none of the application's state (non-Cloudflare
   semantics by design), and a client ping/pong keepalive forced a full
   cold-start wake every interval. Cloudflare semantics (same logical
   connection, attachments, runtime-answered ping/pong) are available
   today through workerd's NATIVE Durable-Object hibernation
   (`ctx.acceptWebSocket`), which needs no host configuration — that is
   the product direction. The `ingress.websocket.hibernation` and
   `hibernationReplayBytes` config keys no longer exist; a config that
   still carries them fails to load (unknown key) rather than silently
   downgrading to resident sessions. An open WebSocket now always pins
   the tenant resident for the session's lifetime (the in-flight guard
   is held), and `of-host/tests/hibernate_ws.rs` pins exactly that.
4. **Automatic policy — implemented, opt-in** via `[scaleToZero.auto]`
   (`of-host/src/config.rs`, mechanisms in `of-host/src/hibernate.rs`):
   - **Adaptive idle window**: `AutoState` doubles the window after a
     sleep shorter than `prematureWakeMs` (the wake cost outran the
     residency saving) and halves it after a sleep at least
     `soundSleepMs` (deeply idle — could have slept sooner), bounded by
     `idleMs` (floor — the policy never sleeps a tenant sooner than
     declared) and `ceilingMs`.
   - **Wake budget**: `wakeBudget` successful wakes inside
     `wakeBudgetWindowMs` exhaust the tenant's hibernation budget — the
     policy then DEFERS sleep until enough counted wakes age out. The
     budget denies sleep, never traffic: a thrashing tenant simply
     stays resident.
   - **Max sleep**: `maxSleepMs` bounds how long a tenant may stay
     hibernated; at expiry the actor joins a `MaxSleep` wake flight
     through the normal coordinator path so spec/alarm-index state
     refreshes.
   - **Metrics**: `of_host_tenant_idle_window_seconds` (adapted
     window), `of_host_tenant_wake_budget` (remaining tokens, Inf =
     unlimited), `of_host_s2z_budget_deferred_total` (budget-denied
     evaluations); max-sleep wakes surface as
     `of_host_wake_total{source="max-sleep"}`.

   All knobs are bounds-checked at startup (fail closed); absent
   `[scaleToZero.auto]` keeps the fixed `idleMs` policy byte-identical.

## Invariants

- Never sleep with an unacknowledged alarm or an open storage transaction.
- Wake is idempotent; a failed wake leaves the tenant asleep/retryable, never
  half-serving.
- State lives in the existing DO SQLite layout; no second storage path.

## Tests

- Alarm during sleep fires after wake exactly once.
- HTTP/cron/queue wake races with alarm wake (single generation).
- Open WebSocket prevents sleep (in-flight guard held for the session).
- Workflow retention alarm still deletes state after sleep/wake.
