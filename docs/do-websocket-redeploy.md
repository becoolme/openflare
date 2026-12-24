# Durable Object WebSocket handover on redeploy

**Status:** research note, 2026-12-20. This note recommends a direction only;
it does not change production behavior.

## Recommendation

**Do not build transparent WebSocket handover now.** Keep the current explicit
`1001` close for serialized Durable Object redeploys.

The current behavior is crude but correct: the client can observe the close,
reconnect, and re-establish application state. A transparent migration has to
preserve a live ordered byte stream, WebSocket frame and compression state,
the in-memory pipe and coupling machinery behind `ctx.acceptWebSocket`,
workerd's hibernation-manager state, event ordering, and single ownership of
the object. The pinned open-source workerd has no export/import interface for
that state. Its in-process hibernation works because all of those live objects
never leave the process, not because the state is serializable.

The cost of a correct implementation is a multi-month runtime and host
project with a large permanent compatibility surface. The cheapest options
either reimplement most of the WebSocket and Durable Object event machinery
outside workerd or repeat the already removed replayed-handshake tunnel. Both
are worse than an explicit close.

If seamless redeploys later become a strategic requirement, investigate
**in-process code-update handover** first, not fd passing and not a JavaScript
reimplementation. Upstream workerd already contains early building blocks for
that model (`onHibernate` reason `codeUpdated`, hibernation-manager ownership
tokens, and loopback handoff). It is still a large architectural project, but
it is the only direction that preserves the existing native endpoint without
serializing a live network stream.

As a smaller operational follow-up, measure the reconnect burst first. If it
is a real problem, consider a bounded, jittered close spread or reconnect
admission control as a separate production proposal. Do not couple that small
mitigation to transparent migration.

Deferring the whole switch until the tenant is idle is outside the scope of
this research. Even a Cloudflare-style deferred code-update window would only
reduce how often active objects reset; it would not answer the process-state
problem for objects still active at the deadline.

## Current behavior and hard constraint

This note covers only server-side sockets a Durable Object accepted with
`ctx.acceptWebSocket`. Sockets accepted with `ws.accept()`, sockets accepted
by a Worker without Durable Objects, and outbound WebSockets remain outside
the candidate set even if a future handover exists; their JavaScript or peer
state is not migratable by the mechanisms discussed here.

The ingress accepts the client connection, forwards the upgrade to the
tenant workerd process, and then relays bytes without parsing WebSocket frames
(`of-host/src/ingress.rs`, `pump_relay`). On a serialized Durable Object
switch, upgraded sessions are force-closed with `1001` and do not count as
ordinary in-flight requests. This is deliberate: the switch must not wait for
sockets, because doing so previously stretched drains past the switch budget
and caused request failures. The contract is documented in
`docs/ingress-websocket.md` and `docs/bindings/durable-objects.md`.

The removed ingress hibernation experiment must not come back. It kept the
client socket and replayed a new upstream handshake, but it could not know
which bytes either side had consumed or processed. Frames in flight were lost
silently in both directions while the client connection stayed open. See
stage 3 of `docs/do-hibernation.md`. Any new design must prove a message
boundary end to end or close the socket.

Native hibernation does work inside one resident workerd process:
`of-host/tests/do_native_ws_hibernation.rs` proves that the object can be
evicted, the same client connection survives, the constructor runs again on a
later application message, and the attachment is restored. That proves only
the in-process mechanism. It says nothing about process replacement.

## Source-level answer: can workerd export and import the state today?

No.

The fork pinned by `deploy/docker/workerd.lock` is
`of-20261216-ef19b0a`, based on upstream workerd `1.20261214.1`
(`a28e38fda113095d392f5441952fc9627bc81be6`). In the pinned tree, the
fork carries no delta in the WebSocket hibernation files; the observations
below are upstream behavior.

Relevant upstream facts:

1. `WebSocket::HibernationPackage` in `src/workerd/api/web-socket.h` is an
   in-memory C++ struct. It contains the URL, subprotocol, extensions string,
   serialized attachment, `closedOutgoingConnection` flag, half-open policy,
   and a forked promise for a pump that was active at hibernation. It is not a
   wire format, and the promise is not serializable.
2. `LegacyHibernationManagerImpl` keeps the live `kj::WebSocket` in each
   `HibernatableWebSocket`. In the normal Durable Object path that endpoint is
   usually the server end of an in-memory `kj::newWebSocketPipe()`, not the
   kernel connection. `Response::send()` couples the client end of that pipe
   to the network WebSocket endpoint for the incoming request with two pump
   tasks. The pipe carries complete `kj::WebSocket::Message` values; frame
   parsing, fragmentation, compression, and the network fd belong to the
   separate network endpoint owned by those pump/proxy tasks.
3. In-process hibernation preserves all of those process-local pieces at once:
   the manager's pipe end, the other pipe end, the network endpoint, and the
   coupling pumps. It captures per-socket API state in a package, but it does
   not serialize or move the connection. There is no single fd that
   represents the accepted Durable Object socket.
4. `ActorContainer::save_manager()` and `finish_eviction()` in
   `src/workerd/server/server/actor.rs` retain the manager object in the same
   process and pass it to a replacement actor after idle eviction. That is why
   the existing real-workerd test passes. Process exit drops the container,
   manager, pipes, network endpoint, sockets, and event-loop tasks together.
5. `HibernatableWebSocketEventMessage` in
   `src/workerd/io/worker-interface.capnp` serializes one message, close, or
   error event for delivery. It does not serialize the socket, its attachment,
   tags, negotiated extensions, pipe or coupling state, parser state, or
   ownership.
6. There are code-update building blocks: the `onHibernate` reason includes
   `codeUpdated`; `Worker::Actor::HibernationManager` has
   `beginLoopbackHandoff()`, ownership identity, and holder-token methods; and
   `HibernatableWebSocketCustomEvent` can let a replacement actor adopt the
   manager after ownership checks. In the pinned open-source server these are
   only building blocks. The production eviction path uses reason `inactive`;
   the loopback handoff entry point is exercised by tests, not wired into a
   stock server code-update lifecycle.
7. `workerd --watch` is not a hot actor reload. `src/workerd/server/server/entry.rs`
   tears down the server/factory and starts a fresh run when the config
   changes. It does not preserve actor or WebSocket state.
8. Upstream's experimental cluster mode is evidence that even workerd's own
   object-migration machinery does not solve this: `src/workerd/server/workerd.capnp`
   says that WebSockets accepted by an object close as the object is handed
   off. Cluster handoff migrates storage leadership, not live WebSockets.

Therefore workerd needs a patch for any cross-process handover. The question
is not only how large the patch is, but whether some of the required state is
even representable outside the process.

## 1. State that would have to move

A correct migration has to account for all of the following state, or prove
that the state is absent at the commit point.

### Object and manager identity

- Durable Object class name and namespace identity (`uniqueKey` in openflare).
- Object id and, where relevant, root/facet identity and the holder token that
  workerd now uses to distinguish sibling facets.
- The owning actor generation. A migration must have a single fenced owner at
  every instant; a rollback must never let two generations believe they own
  the same socket.
- Event timeout set by `ctx.setHibernatableWebSocketEventTimeout()`.
- Manager-wide auto-response pair set by `ctx.setWebSocketAutoResponse()`.
- Input/output gate quiescence: no running handler, no open transaction, no
  queued input event, and no unflushed storage write. These cannot be exported
  as arbitrary execution state. The object must reach a hibernated/quiescent
  state before migration, or its sockets must close.

### Per-socket API and manager state

- Tags. In the pinned workerd, at most 10 distinct tags per connection. The
  implementation rejects tags whose UTF-8 representation exceeds 256 bytes,
  although its error text describes the limit as characters.
- Serialized attachment bytes. The pinned implementation uses V8 value
  serializer version 15 and enforces `MAX_ATTACHMENT_SIZE = 16 KiB`. The bytes
  can be copied, but their application-level schema is not typechecked across
  versions.
- URL and negotiated subprotocol strings.
- Negotiated extensions string. This is not enough by itself: when the
  compatibility settings enable WebSocket compression and permessage-deflate
  was negotiated, the live compression state also matters.
- Close state: whether the local end queued a Close frame, whether a close or
  error event was already dispatched, close code/reason/cleanliness, and the
  half-open policy.
- Per-socket last auto-response timestamp.
- Auto-response write serialization state. workerd uses a write barrier so an
  auto-response cannot interleave incorrectly with ordinary sends.
- Per-socket tracing context (`userSpanContext`) if exact observability
  continuity is required.

### Network and protocol state

- The in-memory pipe endpoints. In the normal Durable Object path the object
  accepts one end of `kj::newWebSocketPipe()`. Each direction is process-local
  message handoff state with blocked send/receive waiters, close and
  disconnect state, byte counters, and pump registrations. Neither endpoint is
  a kernel fd, so there is no single accepted-socket fd to pass.
- The coupling state. Two pump tasks connect the pipe's client end to the
  network endpoint for the incoming request. Messages can be inside either
  pump, inside a pipe handoff, or inside the network endpoint. Detaching and
  reattaching one end without preserving ordering in both directions would
  reorder or drop messages.
- The external network endpoint. This object owns the upstream fd, frame
  parser, partial frames, fragmented messages, buffered bytes already read
  from the kernel but not yet consumed, control frames interleaved inside
  fragments, and close handshake state. fd passing can preserve kernel ordering
  and buffers for this endpoint only if all of that userland state is also
  accounted for.
- Compression state on the external endpoint. `HibernationPackage` stores only
  the extensions string seen by the API object. If permessage-deflate uses
  context takeover, the deflate/inflate dictionary and stream state are live
  zlib state, not a serialized property. Reconstructing that state across
  processes is not supported by the current workerd API and is not a portable
  zlib feature. If both directions negotiated no-context-takeover,
  cross-message dictionary state need not move, but a fragmented message in
  progress still has compressor/parser state. The plain `permessage-deflate`
  offer normally used by clients does not disable context takeover.
- Outgoing queue state. Messages passed to `ws.send()` may be in the pipe, in
  workerd pump tasks, in network userland buffers, in the kernel, or already
  transmitted but not yet processed by the client. A controlled migration does
  not need a client TCP acknowledgement if the same logical connection truly
  survives, but it does need to know that the old workerd no longer owns any
  unflushed userland bytes.

### In-flight event state

`LegacyHibernationManagerImpl::readLoop()` receives one complete message,
builds a hibernatable event, and awaits its delivery before reading the next
message. A socket can therefore have one message already consumed from the
network/pipe path but not yet delivered to `webSocketMessage`. Close and error
events have the same problem. Migrating the fd without migrating such an event
loses it; replaying it after delivery duplicates it. The migration state must
include the event payload, type, event id, timeout, and delivery outcome, or
the commit protocol must prove that no such event exists.

### Host state

The host session registry tracks the worker/session mapping, session permits,
byte counters, last activity, idle deadline, maximum-duration deadline, and
the generation's force-close signal. If the host keeps the client endpoint,
this state does not cross a process boundary, but it must be re-associated
with the new generation without changing the session age or accidentally
leaving the old generation's close signal attached.

## 2. Can a clean message boundary be proven?

Only with runtime cooperation, and even then not for every socket.

WebSocket has no application acknowledgement. A proxy can see that bytes were
written, but not that the object received or processed the corresponding
message. Frame parsing alone therefore cannot checkpoint the stream. The
boundary must be defined in terms of workerd events:

1. Stop admitting new work for the candidate object.
2. Wait, with a hard budget, for active handlers and input-gated events to
   finish. If the budget expires, close the socket with `1001`.
3. Suspend the network-to-pipe pump before it consumes the next wire frame,
   and suspend each hibernation-manager read loop after the previous event
   completed and before it consumes the next complete pipe message. If a
   complete message was already read but not delivered, either transfer it as
   an explicit event or close the socket. If the network endpoint has consumed
   part of a frame or fragmented message, close the socket unless that parser
   state can be exported exactly.
4. Run the object's hibernation path. `onHibernate` may flush application
   state, but it must finish inside the same bounded switch budget.
5. Flush storage and the output gate. Then drain queued WebSocket sends and
   closes. The pinned workerd already has a best-effort two-second drain after
   `onHibernate`; migration needs a deterministic success/failure result. If a
   peer stalls or a pump does not finish, close that socket.
6. Export or transfer ownership in a single fenced commit. Before the commit,
   the old owner remains responsible. After it, only the new owner may read,
   write, or deliver events. If the commit outcome is ambiguous, close the
   socket rather than risking two owners.
7. Resume reads and auto-response handling in the new owner.

This is a distributed-systems commit even when both processes are on one host.
The fd is only one input. The difficult part is proving that no userland byte,
frame, pipe message, event, or write exists outside the checkpoint.

Large messages make host-side buffering an unacceptable substitute. The
ordinary workerd WebSocket path allows received messages up to 32 MiB (with a
larger local-development compatibility option). The pinned capnproto
dependency also defaults `kj::WebSocket::receive()` to 32 MiB, which is the
call the hibernation manager uses. Buffering even one such message per socket
for 256 tenant sessions would be gigabytes per tenant. A host design must
primarily use TCP backpressure and must close sockets caught in the middle of
a large fragmented message; it cannot promise migration for every active
socket.

## 3. Who should own the client connection?

### Option A: host understands WebSocket frames and hands sockets over

In this option the ingress parses frames, terminates the client WebSocket at
least logically, and hands a representation to the new generation.

**Advantages**

- The host already owns the client-side HTTP connection endpoint, so the
  client-visible connection can survive process replacement.
- The host can control frame boundaries, apply byte accounting, enforce idle
  and maximum-duration deadlines, and answer protocol ping/pong while the
  backend is paused.
- No kernel fd has to move if the downstream protocol is message-oriented.
  workerd's own `kj::WebSocket` pipe abstraction is already message-oriented,
  so a custom in-workerd transport over such a channel is architecturally
  compatible in principle.

**Problems**

- Parsing is not enough. The host still cannot know when workerd delivered or
  processed a message. This option only works if the downstream path becomes
  an ordered, flow-controlled, explicitly acknowledged message channel, not a
  replayed WebSocket byte stream.
- The host must implement fragmentation, control-frame interleaving, close
  handshakes, protocol errors, and permessage-deflate. Compression is stateful
  and endpoint-specific. Passing `Sec-WebSocket-Extensions` through is no
  longer correct once the host terminates the stream.
- Terminating compression adds memory and CPU per connection. Refusing
  extensions is simpler but changes handshake behavior and can materially
  increase bandwidth for existing applications. Memory moved into the host
  must still be attributed to tenant quotas; otherwise compression state and
  frame buffers become a way to spend memory outside the tenant process limit.
- A full inbound message can be tens of MiB. The host cannot safely buffer
  unbounded messages during a switch; it must rely on backpressure and close
  sockets caught mid-message.
- The native `ctx.acceptWebSocket` transport still terminates inside workerd.
  This option therefore needs either a workerd patch that adapts the native
  hibernation manager to the host channel, or the facade reimplementation in
  option C. It is not a small ingress-only change.

**Verdict:** architecturally plausible, but only as a complete host-terminated
WebSocket product. It is a large runtime/data-plane rewrite, not a handover
patch.

### Option B: workerd hands over sockets and hibernation state, for example by fd passing

The host keeps both ends of its tunnel. The old workerd process passes the
external upstream fd, a hibernation checkpoint, and enough coupling state for
the new workerd process to reconstruct the pipe-to-network path.

**Advantages**

- No host frame parser or compression implementation is needed.
- If the transfer is exact, the same upstream connection and therefore the
  same client-visible connection survives. TCP ordering and kernel buffers are
  preserved with the fd.
- There is no per-frame data-plane cost after migration; the overhead is
  concentrated in the switch.

**Problems**

- The accepted server end is normally an in-memory pipe end, not the network
  fd. fd passing therefore cannot move the object-facing endpoint at all. The
  design must transfer or recreate the pipe, both coupling pumps, and the
  network endpoint as one ordered system.
- workerd does not expose the underlying network fd or a constructor that
  adopts one as an already-upgraded server WebSocket, much less an API that
  reattaches it to a migrated in-memory pipe.
- fd passing does not transfer bytes already read into userland, partial frame
  parser state, fragmented-message state, pipe handoff state, or zlib compression
  state. Those are the hard parts, not the fd.
- The hibernation manager's write barriers, pending events, read-loop tasks,
  and loopback ownership are process-local objects. A wire format and a
  two-phase ownership protocol must be designed.
- Compressed sockets may be impossible to migrate exactly without either
  serializing zlib state or changing extension negotiation for hibernatable
  sockets. Closing compressed sockets and migrating only uncompressed ones
  would make the feature unpredictable.
- The patch touches exactly the upstream files that are currently changing
  often (`web-socket`, the hibernation manager, actor lifecycle, and server
  actor machinery).

**Verdict:** the lowest steady-state overhead of the transparent cross-process
options, but not a small implementation and not viable as literally stated:
there is no accepted-object fd to pass. It is a high-risk workerd fork project
that first has to redesign the pipe/coupling topology. A prototype is only
meaningful after patching workerd enough to expose checkpoint state; at that
point much of the risky work has already been done. Do not choose this as the
first implementation.

### Option C: the JavaScript facade implements the hibernation API over a host channel, with no workerd patch

Openflare already has a platform-controlled injection point. The generated
entry module in `of-config/src/waituntil.rs` subclasses user Durable Object
classes, wraps lifecycle methods, and wraps `ctx.acceptWebSocket` for
metering. So intercepting the API is technically possible.

**Advantages**

- No workerd fork patch for the JavaScript-facing API.
- The host can own the client connection and use a purpose-built,
  acknowledged control protocol.
- Attachments, tags, and auto-response state could in principle live in the
  platform layer rather than workerd memory.

**Problems**

- The native transport still terminates in workerd when a real
  `WebSocketPair` end is returned in a `101` response. Avoiding that requires
  changing the ingress contract and synthesizing WebSocket objects in the
  facade. This is not just wrapping one method.
- The facade would have to reproduce hibernatable WebSocket object behavior,
  event ordering, close/error semantics, `readyState`, tag lookup,
  attachment behavior, auto-response behavior, and delivery failure behavior.
- It cannot faithfully reproduce workerd input/output gate interactions from
  JavaScript. Hidden RPC or fetch events can be serialized, but they do not
  provide the same ordering and output-gate relationship to storage writes as
  native hibernation events.
- Every semantic difference becomes permanent compatibility debt, and the
  host channel still needs the same byte/time bounds, failure fencing, and
  reconnect behavior as option A.
- The amount of work is large even though the workerd patch is zero: host
  termination, a control protocol, fake WebSocket objects, event routing,
  capability security, and an extensive conformance suite.

**Verdict:** not a low-cost way to avoid patching workerd. It moves the
hardest correctness problems into user-visible compatibility code and is the
least attractive implementation path.

### Option D: no handover; make reconnecting cheaper

Keep the explicit close and improve the operational behavior around it.

Possible small mitigations include:

- Spread `1001` closes over a bounded jitter window only while the old
  generation is still serving those sessions. Withholding the close after the
  backend is already dead would silently drop client messages and is ruled
  out for the same reason as the removed tunnel. The close schedule must
  finish before the old process is killed, or later sessions degrade to
  abrupt disconnects.
- Admit reconnecting handshakes at a bounded rate or with deterministic
  jitter after the new generation is ready.
- Document and test application-level reconnection with exponential backoff
  and jitter, plus application acknowledgements or a resume protocol for
  clients that need to know which messages were processed.

**Advantages**

- No silent loss, no ownership ambiguity, no workerd patch, and almost no
  per-connection steady-state cost.
- The correctness contract remains simple and observable.
- It works for crashes as well as planned redeploys. No transparent design can
  preserve state through an abrupt resource-limit kill anyway.

**Problems**

- It does not solve the user-visible disconnect.
- Close spreading only spreads the start of reconnects; it does not by itself
  prove the new generation can absorb them. Poorly behaved clients can still
  reconnect in a herd. If spreading starts before the serialized switch, a
  fast client can reconnect to the old generation and then be closed again.
- Closing some sessions earlier than necessary trades availability for a
  lower burst.

**Verdict:** the right answer now. Measure first; implement only the smallest
mitigation shown to matter.

### Option E: in-process code-update handover

This additional option is important because upstream workerd appears to be
building toward it. Instead of replacing the tenant workerd process, keep one
process alive across the redeploy, load the new code alongside the old, run
`onHibernate` with reason `codeUpdated`, hibernate the sockets, and let the
replacement actor adopt the same hibernation manager.

**Advantages**

- The live pipe endpoints, network endpoint, coupling pumps, frame parser,
  and compression state never cross a process boundary, so none of them need
  serialization.
- This is the model implied by upstream's ownership tokens, loopback handoff,
  manager adoption checks, and `codeUpdated` hibernation reason.
- It most closely matches the Cloudflare deployment semantics described in
  the issue: objects that hibernate can wake on the new code with their
  hibernatable sockets; objects that cannot become inactive eventually reset.

**Problems**

- Stock open-source workerd does not implement this lifecycle. Its `--watch`
  path starts a fresh run rather than preserving actors, and no production
  call site wires the loopback handoff.
- Openflare's process boundary is currently also the generation boundary for
  quotas, probes, metering, egress composition, startup failure isolation,
  and deterministic disposal of old isolates. Keeping generations in one
  process is a redesign of that boundary, not just a workerd patch.
- Actor namespaces would need multi-version class resolution while storage
  identity remains stable. Input gates, alarms, containers, facets, and
  service bindings all have to agree on ownership.
- Active objects still cannot migrate their JavaScript heap. The design can
  preserve sockets only for objects that successfully reach hibernation in
  the budget; all others still close.
- A workerd crash now kills both generations, but process crashes already kill
  sockets under every design.

**Verdict:** the best long-term research direction if seamless redeploys are
strategic. It is not justified as a near-term production project.

### Comparison summary

| Option | Correctness risk | workerd patch | Main implementation cost | Per-connection cost | Recommendation |
| --- | --- | --- | --- | --- | --- |
| Host frame-aware handover | High unless downstream events are acknowledged | Likely still required | Very large: host WS endpoint, compression, control protocol, worker integration | Parser/compression memory and CPU on every connection | Do not build as an ingress-only feature |
| workerd fd passing | Very high: parser/compression/userland state | Large and invasive | Large workerd plus host control-plane project | Low steady-state, high switch complexity | Do not start first; unknowns are foundational |
| JavaScript facade on host channel | Very high semantic-compatibility risk | None, but not really simpler | Very large host/protocol/facade/conformance project | Highest: host termination plus JS mediation | Reject |
| No handover | Low | None | Small if close spreading is later justified | None | Adopt now |
| In-process code update | Medium-high but best aligned with upstream | Large lifecycle/server patch | Very large runtime architecture project | Low steady-state | Best long-term research direction |

## 4. Code changes and rollback

Transparent migration cannot mean "deliver old sockets to whatever code was
deployed." Compatibility must be explicit:

- **Class removed without a migration:** there is no owner. Close the sockets
  with `1001` before or during the switch.
- **Class renamed through a declared migration:** in principle the storage
  identity can follow the migration, but socket ownership must use the same
  migration mapping. Without that mapping, fail closed. The new class must
  still be able to handle the old attachment shape.
- **`webSocketMessage` removed or renamed:** migration cannot silently drop
  messages. Treat the object as incompatible and close its sockets rather
  than queueing events that can never be handled correctly.
- **Attachment incompatibility:** the platform only carries serializer bytes;
  it cannot prove the new code interprets them correctly. Applications need
  versioned attachments. If construction or first use fails because an old
  attachment cannot be read, the correct externally visible result is a close,
  not silent reuse with corrupt state.
- **Rollback:** rollback is another forward migration with a new fencing
  epoch, never a resurrection of the previous in-memory owner. If the first
  migration did not commit, aborting may leave the old owner in place. If it
  did commit, the rollback must run the same quiesce/export/adopt protocol
  back to the old code. Any ambiguity closes the socket.
- **Repeated deploys:** generation/epoch fencing must be monotonic and must
  survive process restarts. An ABA rollback to identical bytes is still a new
  generation because its process and ownership state are new.

These rules mean some deploys will close sockets even in a system that
supports handover. Transparent migration is best-effort, not a guarantee.

## 5. Failure modes

Under the current no-handover behavior, clients see `1001` as soon as the
serialized switch starts. A failed new generation, abandoned switch, or hold
timeout affects the reconnect attempt, not the old socket: the old socket is
already closed. Held HTTP reconnect attempts either reach the new generation
or fail with the documented bounded `503` behavior.

For a hypothetical handover design, the required failure matrix is:

| Failure | Required client-visible behavior |
| --- | --- |
| New generation fails before ownership commit | Prefer aborting the handover. If quiescence can no longer be proven, close affected sockets with `1001`; never silently resume after a possible gap. |
| New generation fails after ownership commit | Close affected sockets. Rollback must not reuse the failed owner or create a second owner. |
| Switch abandoned before commit | Same rule: resume only if the checkpoint proves no bytes/events were consumed or held ambiguously; otherwise close. |
| Hold or handoff budget passes | Close unmigrated sockets with `1001`. The switch must not wait for sockets, preserving the #410 invariant. |
| Old process crashes or is killed for a resource limit | No transparent guarantee. The client sees an abnormal transport close or the host's synthesized close path. Crash recovery cannot reuse unexported state. |
| Host control plane loses the commit outcome | Close affected sockets. Duplicate ownership is worse than an explicit reconnect. |
| New handshake arrives while a switch is open | Treat it as a normal held request under the existing switch-hold byte/request/time limits. It must not bypass migration fencing. |

The important invariant is that failure always degrades to an observable close.
It never degrades to silent message loss, duplication, reordering, or two
owners.

## 6. Limits, ping/pong, and idle behavior during a switch

Current limits are documented in `docs/ingress-websocket.md`: 300 second idle
timeout, 4 hour maximum duration, 4096 sessions per ingress, and 256 sessions
per tenant by default. These limits must not reset when a logical session
migrates. In particular the 4 hour maximum remains measured from the original
handshake, not from the handover.

Under the recommended no-handover behavior, the answer for existing sockets is
simple: no client messages are accepted during the switch because every socket
closes when the switch starts. New WebSocket handshakes are ordinary held HTTP
requests. They are bounded per tenant by `ingress.switchHoldMaxReqs` (256 by
default) and wait for the serialized switch, whose old-generation drain is
itself bounded by `ingress.switchHoldMs` (10 seconds by default), up to the
`ingress.switchHoldMaxMs` ceiling (60 seconds by default). The 32 MiB
`ingress.switchHoldMaxBytes` body budget is not a WebSocket-message budget;
upgrade handshakes do not carry the message stream. There is no additional
hidden WebSocket message buffer.

A future handover design should use these rules:

- **Inbound bytes:** use TCP backpressure as the primary bound. Do not buffer
  unbounded messages in the host. Account every byte or frame that is read,
  with hard per-socket and per-tenant caps. A future design should start no
  higher than the existing 32 MiB per-tenant switch-hold aggregate unless
  measurements justify otherwise; one maximum-size message can consume most or
  all of that budget. Any socket that exceeds a cap or is caught mid-message
  at the handoff deadline closes with `1001`.
- **Messages:** preserve workerd's message-size enforcement. A handover must
  not create a second, larger effective limit by buffering fragments outside
  workerd.
- **Time:** reuse the existing serialized-switch budget. Migration is another
  stage inside that budget; it must not extend it. This necessarily means some
  busy sockets will close.
- **Protocol ping/pong:** if the connection remains open, protocol pings must
  continue to receive pongs within the implementation's normal expectations,
  or the connection should be closed. In an fd-passing or in-process design,
  the same workerd/kj endpoint can do this only if its event loop remains
  responsible. In a host-terminated design, the host becomes responsible.
- **Application auto-response:** the manager-wide request/response pair and
  each socket's last timestamp are part of migration state. A matching text
  message answered automatically must not wake the object and must update the
  same timestamp as native behavior. If this cannot be preserved, the socket
  is not a migration candidate.
- **Idle timeout:** do not pause it merely because a switch is open. A switch
  is already bounded far below the default 300 seconds. Counting rules should
  remain the same as the existing tunnel: bytes genuinely crossing the
  connection count as activity. Host-generated keepalives, if a future
  host-terminated design introduces them, must not hide a dead client.
- **Maximum duration:** unchanged across migration. Reconnecting is the only
  way to start a new duration budget.

## 7. Cost estimate

These are order-of-magnitude estimates for production-quality work including
tests, not just a proof of concept. They assume engineers already familiar
with the codebase.

| Work item | Rough size | Rough effort | Carry cost |
| --- | ---: | ---: | --- |
| Close-spread / reconnect mitigation measurement and implementation | 300-800 lines plus tests | 1-3 person-weeks | None in workerd |
| workerd fd-passing handover | 3k-6k lines in workerd plus 1.5k-3k in of-host if compressed or partial-frame sockets fail closed; exact compressed migration is a further unknown | 12-24 person-weeks after a successful feasibility spike | High; touches active upstream actor/WebSocket code |
| Host-terminated WebSocket plus acknowledged downstream channel | 6k-10k lines in of-host plus runtime integration and conformance tests | 16-30 person-weeks | Medium in workerd, high permanent data-plane surface |
| JavaScript facade implementation without workerd patch | 8k-15k lines across host, generated facade, protocol, and tests | 16-32 person-weeks | No fork patch, but very high compatibility maintenance |
| In-process multi-version code-update handover | 3k-6k in workerd plus 4k-8k in of-host lifecycle/routing/accounting | 20-40 person-weeks | High initially, potentially lower if aligned with upstream direction |

The workerd carry cost is not hypothetical. The fork currently has no delta in
the WebSocket hibernation files, but upstream made multiple substantive actor,
WebSocket, hibernation, and Rust server lifecycle changes in the first half
of December 2026 alone. A fork patch in this area would conflict often and
would have to be revalidated against upstream behavior changes, not merely
rebased textually.

The steady-state cost differs sharply by design:

- fd passing or in-process handover adds little per-frame cost, but stores
  migration metadata and adds switch-time latency.
- host termination adds parser state, compression context, frame copying, and
  control-plane bookkeeping to every connection all the time, even when no
  deploy is happening.
- the facade adds the same host cost plus JavaScript object mediation and a
  larger conformance burden.

These memory and latency figures are order-of-magnitude estimates, not
benchmarks:

- A cross-process snapshot is dominated by user-visible metadata. Tags can add
  up to about 2.5 KiB per socket and the attachment up to 16 KiB, so roughly
  19 KiB per socket before event payloads and framing. At the default 256
  tenant sessions that is about 4.7 MiB of transient migration data per
  tenant. fd passing adds no per-frame forwarding cost after commit.
- A host-terminated uncompressed connection needs parser/control state and
  read/write buffers on the order of single-digit to low tens of KiB per
  socket, depending on implementation. With permessage-deflate context
  takeover, zlib state is much larger: at the default maximum window and
  memory level, the deflate side alone is on the order of 256 KiB and the
  inflate side adds further state and window memory. Use several hundred KiB
  per compressed socket as the conservative upper-end planning figure; 300 KiB
  is a useful round number. At 256 compressed sessions that is roughly 75 MiB
  of compression state per tenant before frame buffers. Compression memory
  moves out of workerd when the host becomes the compression endpoint, but the
  host then carries it for every compressed connection, even when no deploy is
  happening. Parsing, copying and reframing adds CPU work and plausibly small
  tens of microseconds per frame on a modern host, but that must be measured.
- The facade pays the host cost and then adds another IPC/queue hop plus
  JavaScript object mediation. Its added latency is plausibly tens to hundreds
  of microseconds per message on a same-host channel, again workload-dependent
  and in need of measurement.

That steady-state tax is one reason transparent migration is poor value for a
redeploy-time optimization.

## Why this note is not backed by a new throwaway prototype

A meaningful prototype of the unresolved question is not possible at
throwaway cost with the pinned workerd.

The only cross-process experiment possible with unpatched workerd is the
negative one: connect to generation A, kill or replace the process, and
observe that the upstream connection dies. Re-creating a fresh upstream
handshake to generation B is the already removed transparent tunnel; measuring
it again would only re-prove known loss and would not test a candidate
solution. An in-process loopback prototype is possible, but it would only
reproduce the eviction/adoption mechanism already covered by workerd tests and
`of-host/tests/do_native_ws_hibernation.rs`; it would not answer the process
boundary. The actual unknowns are inside workerd: how to stop the network pump
before it consumes a partial frame, how to export pipe handoff state and buffered
parser/compression state, how to drain or transfer coupling pumps, pending
events and writes, and how to fence ownership. There is no API surface on
which a small external harness can exercise those steps.

A prototype that answers those questions would first require a substantial
workerd patch or a host-terminated protocol implementation. At that point it
is no longer a small prototype; it is the first phase of the rejected
implementation itself. The source-level evidence above is therefore the
useful result: upstream has in-process adoption primitives but no serialized
cross-process socket state, and upstream cluster handoff deliberately closes
accepted WebSockets.

The existing `of-host/tests/do_native_ws_hibernation.rs` remains the positive
baseline for the part that does work: native hibernation inside one process.

## Follow-up issues to propose

1. **Measure serialized-switch WebSocket reconnect bursts.** Add a
   real-workerd/soak measurement that reports reconnect rate, handshake
   latency, worker CPU, failed handshakes, and per-tenant connection counts
   after a `1001` deploy close. Decide whether close spreading is needed from
   data rather than intuition.
2. **Evaluate bounded close spreading and reconnect admission.** If the
   measurement shows a harmful herd, prototype jittered `1001` close
   scheduling and/or bounded post-switch handshake admission. This must not
   delay the serialized switch or weaken the existing caps.
3. **Document client recovery expectations for WebSocket applications.**
   Provide an example using exponential backoff with jitter, application-level
   acknowledgements, and an explicit resume/replay protocol for applications
   that need to know which messages were processed.
4. **Long-term spike: in-process code-update handover.** Time-box a source
   and prototype exploration of upstream's `codeUpdated` building blocks in a
   persistent tenant workerd process. The spike must answer multi-version
   actor ownership, quota accounting, startup failure isolation, and behavior
   of compressed/fragmented sockets before any production commitment.
5. **Track upstream workerd cluster/code-update evolution.** Revisit this
   decision if upstream implements a supported code-update lifecycle or a
   documented socket migration interface. Do not build a local fork feature
   ahead of that without a maintainer decision.

## Bottom line

Transparent migration is not impossible in principle, but it is not a small
missing feature in the ingress. It is a runtime ownership migration problem.
With the current process-per-generation architecture and stock workerd API,
there is no correct low-cost implementation. Keep the explicit `1001` close,
measure and mitigate reconnect cost independently, and revisit only if the
project is willing to fund a much larger in-process code-update architecture.
