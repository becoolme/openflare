//! `ctx.waitUntil` accounting (MIG-12) — the platform-trusted pending
//! counter that lets the supervisor defer SIGTERM on a draining
//! generation until its post-response work settles (bounded by
//! `waitUntilGrace`).
//!
//! Stock workerd drops unresolved `waitUntil` promises instantly on
//! SIGTERM, and there is no native "pending waitUntil" query on the
//! process — so the count must come from inside the isolate, from code
//! the tenant cannot touch:
//!
//! * `of-wu-prelude.mjs` + `of-wu-entry.mjs` are emitted as
//!   `modules[0]`/`modules[1]` of every tenant worker. The entry
//!   module wraps the tenant default export (object → handler Proxy, class →
//!   subclass) so every `fetch`/`scheduled`/`queue` handler runs with
//!   the real ctx whose `waitUntil` is replaced in place and increments a module-scope counter
//!   (decremented when the promise settles). Service-worker-syntax
//!   `addEventListener` registrations are captured by the prelude and
//!   dispatched by the fallback default export with a synthesized
//!   event whose `waitUntil` counts + forwards to the real ctx.
//! * `export class OfWaituntilProbe extends WorkerEntrypoint` is
//!   added to the same wrapper — a named-entrypoint service binding
//!   (the proven facade-binding mechanism) reaches it. It answers
//!   `{pending, wrapped}` where `wrapped=false` marks a default export
//!   the wrapper could not wrap (fail closed → probe failure → the
//!   supervisor does not trust the count).
//! * `of-wu-probe` is a per-generation service worker bound to a
//!   private unix socket (`of-wu`) inside `socket_dir` — the
//!   same private-socket model as the heartbeat (F1: socket_dir is
//!   0700, never registered in `worker_endpoints`, unreachable from
//!   tenant ingress). It fans the supervisor's single GET out to every
//!   worker's `OfWaituntilProbe` and aggregates `{pending, failed}`.
//!   Its `globalOutbound` is deny-all; it carries no tenant bindings,
//!   so tenant code can neither read nor forge another worker's count.
//!
//! Isolation properties (platform-trusted, fail closed):
//! * the counter lives in platform module scope — tenant code cannot
//!   name, import, or shadow it;
//! * a tenant `export class OfWaituntilProbe` or a bundle module
//!   named `of-wu-entry.mjs`/`of-wu-prelude.mjs` is a render-time
//!   `ConfigError`, never a silent shadow; a tenant module that
//!   literally references either reserved module name is rejected
//!   the same way (#462);
//! * the probe socket is a host-private unix path; tenants get no
//!   binding to `of-wu-probe` and no route onto its socket.
//!
//! DO metering (#462): the entry module carries per-class
//! cumulative counters as module-private code (no exports at all,
//! so tenant code importing the entry or the prelude by a computed
//! specifier still cannot read, reset, or inflate them; snapshot
//! copies only, no reset). SQL rows are exact cursor
//! `rowsRead`/`rowsWritten` deltas, KV storage rows are per-key
//! estimates, each `setAlarm` counts one row written, and requests
//! are counted by kind (`http`/`rpc`/`alarm`/`wsUpgrade`/
//! `wsMessagesIn`). The counters are keyed by DO class name only --
//! never by DO instance. The aggregate probe serves them at
//! `GET /of/do-usage` as `{workerId: {className: counters}}` for
//! the current generation. No secret is baked into tenant-reachable
//! module source: the per-tenant token (`do_usage_token`, derived
//! from the host pepper) is rendered only into the aggregate
//! probe's service-binding `props`, and each per-worker probe
//! entrypoint carries only the token's SHA-256 hex
//! (`do_usage_token_hash`) to authorize the binding call, so a
//! tenant-constructed probe instance (whose `ctx.props` cannot
//! carry the token preimage) still reads nothing.
//!
//! DO active seconds (#463): the same entry-private metering keeps
//! a per-instance
//! busy counter (fetch/RPC/alarm/webSocketMessage/Close/Error and
//! `ctx.waitUntil` registrations) and accumulates the union of
//! busy wall-clock intervals into a per-class `activeSeconds`. Only
//! instances that are busy right now are held in the per-class set
//! (an idle or re-created instance costs nothing); at most 256 may
//! be busy at once per class, and a busy span past that is not
//! counted and reports `complete=false`. Known divergences from
//! Cloudflare billing (also in `docs/metering.md`): workerd's clock
//! only advances on I/O, timers/I/O outside a tracked handler are
//! missed, and a non-hibernatable `ws.accept()` socket billed for
//! its whole lifetime by Cloudflare is not counted here beyond its
//! handlers (follow-up).

/// Service name of the per-generation aggregate probe worker.
pub const PROBE_SERVICE: &str = "of-wu-probe";
/// Socket name of the per-generation probe endpoint (in `socket_dir`).
pub const PROBE_SOCKET_NAME: &str = "of-wu";
/// Named entrypoint exported by every wrapped tenant worker.
pub const PROBE_ENTRYPOINT: &str = "OfWaituntilProbe";
/// Wrapper entry module name (modules[0] of every tenant worker).
pub const ENTRY_MODULE: &str = "of-wu-entry.mjs";
/// Shared prelude module name (modules[1]).
pub const PRELUDE_MODULE: &str = "of-wu-prelude.mjs";
/// Inline probe worker module name.
pub const PROBE_MODULE: &str = "of-wu-probe.mjs";
/// Request path the supervisor probes (`GET` on the probe socket).
pub const PROBE_PATH: &str = "/of/waituntil";
/// Request path for per-worker DO usage counters (#462), served by
/// the aggregate probe on the same private socket.
pub const DO_USAGE_PATH: &str = "/of/do-usage";
/// Props key carrying the per-tenant DO-usage token from the
/// aggregate probe's service-binding designator to each worker's
/// `OfWaituntilProbe` entrypoint invocation (`ctx.props`) (#462).
/// The token value itself is rendered only into the platform-owned
/// probe worker's bindings -- never into tenant-reachable module
/// source, which carries only its SHA-256 hex. Tenant code cannot
/// reach the probe socket and cannot construct a probe instance
/// whose props carry the token, so it cannot read the counters.
pub const DO_USAGE_PROPS_KEY: &str = "ofDoUsageToken";
/// Service-binding names on the probe worker, one per wrapped worker.
pub const PROBE_BINDING_PREFIX: &str = "OF_WU_";

/// Module-scope counter + ctx/event wrapping + SW-syntax listener
/// capture. Imported by `of-wu-entry.mjs` BEFORE the tenant entry so
/// `addEventListener` is already patched when tenant top-level code
/// runs. Shared by every entrypoint class the isolate serves
/// (default, `OfWaituntilProbe`, DO classes, workflow classes).
pub const PRELUDE_JS: &str = r#"// of platform waitUntil accounting (MIG-12). Platform-owned module —
// tenants cannot reach this scope; DO NOT rename bindings.
let __n = 0;
let __alarms = 0;
export function __track(p) {
  __n += 1;
  const d = () => { __n -= 1; };
  try { Promise.resolve(p).then(d, d); } catch { d(); }
}
export function __pending() { return __n; }
// An alarm handler is not an HTTP request and is not necessarily in
// ctx.waitUntil: track it separately so a handler that cleared its own
// alarm cannot be slept through.
export function __alarmStart() { __alarms += 1; }
export function __alarmEnd() { __alarms -= 1; }
export function __alarmsPending() { return __alarms; }
// In-place wrap: workerd's native base classes (DurableObject,
// WorkerEntrypoint, WorkflowEntrypoint) type-check constructor
// parameter 1, so the REAL ctx object must be passed down — a Proxy
// is rejected. `waitUntil` is replaced on the real object instead.
const __WRAPPED = Symbol("of.wu.wrapped");
let __failed = false;
export function __wrapFailed() { return __failed; }
// Workers Cache: attach the platform `ctx.cache` façade when the worker
// carries the OF_CACHE_CTL service binding. The shim injects the
// platform-resolved tenant/worker scope; the token never reaches tenant code.
export function __makeCache(env) {
  const b = env && env.OF_CACHE_CTL;
  return Object.freeze({
    async purge(opts) {
      if (!b || typeof b.fetch !== "function") throw new Error("ctx.cache is unavailable");
      const r = await b.fetch("http://of-cachectl/purge", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(opts === undefined ? {} : opts),
      });
      if (!r.ok) {
        let t = "";
        try { t = (await r.text()).slice(0, 200); } catch (e) {}
        throw new Error("ctx.cache.purge failed (" + r.status + ")" + (t ? " " + t : ""));
      }
      return await r.json();
    },
  });
}
export function __wrapCtx(ctx, env) {
  if (ctx === null || ctx === undefined) {
    return ctx;
  }
  if (env && env.OF_CACHE_CTL && (ctx.cache === undefined || ctx.cache === null)) {
    try {
      Object.defineProperty(ctx, "cache", {
        value: __makeCache(env),
        configurable: true,
        writable: false,
      });
    } catch (e) {}
  }
  if (typeof ctx.waitUntil !== "function") {
    return ctx;
  }
  if (ctx.waitUntil[__WRAPPED] === true) return ctx;
  const orig = ctx.waitUntil;
  const w = function (p) {
    __track(p);
    return orig.call(ctx, p);
  };
  w[__WRAPPED] = true;
  try {
    Object.defineProperty(ctx, "waitUntil", {
      value: w,
      configurable: true,
      writable: true,
    });
  } catch {
    __failed = true;
    return ctx;
  }
  // Fail closed: frozen/non-extensible/exotic objects may swallow the
  // write — if the read-back is not ours, accounting is not trusted.
  if (ctx.waitUntil !== w) __failed = true;
  return ctx;
}
// SW-syntax interpose: record fetch/scheduled/queue listener
// registrations so the fallback default export can dispatch to them
// (a module-mode default export shadows addEventListener listeners,
// so the wrapper must invoke them itself).
const __listeners = {};
const __origAdd = globalThis.addEventListener;
if (typeof __origAdd === "function") {
  globalThis.addEventListener = function (type, handler, ...rest) {
    if (type === "fetch" || type === "scheduled" || type === "queue") {
      const orig = typeof handler === "function"
        ? handler
        : (handler !== null && typeof handler === "object" && typeof handler.handleEvent === "function")
          ? (ev) => handler.handleEvent(ev)
          : undefined;
      if (orig !== undefined) (__listeners[type] ??= []).push(orig);
    }
    return __origAdd.call(this, type, handler, ...rest);
  };
}
export function __listenersOf(t) { return __listeners[t] ?? []; }
"#;

/// DO metering code emitted at the top of the entry module
/// (`of-wu-entry.mjs`) as module-private code (see the block
/// header). It is not exported from any module, so tenant code
/// cannot call it; the entry wrappers and probe invoke it with
/// platform-fixed arguments. `__OF_DO_USAGE_TOKEN_HASH__` is
/// replaced with the quoted SHA-256 hex of the per-tenant
/// DO-usage token when the entry is rendered (see
/// [`do_usage_token_hash`]).
pub const DO_METERING_JS: &str = r#"
// DO metering (#462/#463): per-class cumulative counters and
// per-instance busy tracking. Emitted at the top of the entry
// module as module-private code: nothing here is exported, so
// tenant code (which reaches this module only through its
// exported classes and default export) cannot import these
// helpers, read the counters, or inflate them. Entry wrappers
// call them with platform-fixed arguments. No secret is baked
// into tenant-reachable source: the per-tenant DO-usage token
// lives only in the aggregate probe's service-binding props
// (rendered by capnp.rs), and this block carries only its
// SHA-256 hex (__DO_USAGE_TOKEN_HASH) to authorize the probe
// (`__doUsageAuthorized` below; the props key is
// `ofDoUsageToken`, see DO_USAGE_PROPS_KEY in waituntil.rs).
const __DO_USAGE_TOKEN_HASH = "__OF_DO_USAGE_TOKEN_HASH__";
const __doCounters = new Map();
const __doStorageSeen = new WeakSet();
const __doSqlSeen = new WeakSet();
const __doCursorSeen = new WeakSet();
const __doCursorLast = new WeakMap();
const __doIterSeen = new WeakSet();
const __doAcceptSeen = new WeakSet();
function __doFor(name) {
  let c = __doCounters.get(name);
  if (!c) {
    c = {
      sqlRowsRead: 0,
      sqlRowsWritten: 0,
      kvRowsReadEstimated: 0,
      kvRowsWrittenEstimated: 0,
      deleteAllCalls: 0,
      alarmRowsWritten: 0,
      activeSeconds: 0,
      complete: true,
      requests: { http: 0, rpc: 0, alarm: 0, wsUpgrade: 0, wsMessagesIn: 0 },
    };
    __doCounters.set(name, c);
  }
  return c;
}
function __doEnsure(name) {
  if (typeof name !== "string" || !name) return;
  __doFor(name);
}
function __doRequest(name, kind) {
  if (typeof name !== "string" || !name) return;
  const c = __doFor(name);
  if (kind === "http") c.requests.http += 1;
  else if (kind === "rpc") c.requests.rpc += 1;
  else if (kind === "alarm") c.requests.alarm += 1;
  else if (kind === "wsUpgrade") c.requests.wsUpgrade += 1;
  else if (kind === "wsMessagesIn") c.requests.wsMessagesIn += 1;
}
function __doWsUpgrades(name) {
  if (typeof name !== "string") return 0;
  return __doFor(name).requests.wsUpgrade;
}
function __doUsage() {
  const out = Object.create(null);
  for (const [name, c] of __doCounters) {
    out[name] = {
      sqlRowsRead: c.sqlRowsRead,
      sqlRowsWritten: c.sqlRowsWritten,
      kvRowsReadEstimated: c.kvRowsReadEstimated,
      kvRowsWrittenEstimated: c.kvRowsWrittenEstimated,
      deleteAllCalls: c.deleteAllCalls,
      alarmRowsWritten: c.alarmRowsWritten,
      activeSeconds: c.activeSeconds + __doLiveActiveSeconds(name),
      complete: c.complete !== false,
      requests: {
        http: c.requests.http,
        rpc: c.requests.rpc,
        alarm: c.requests.alarm,
        wsUpgrade: c.requests.wsUpgrade,
        wsMessagesIn: c.requests.wsMessagesIn,
      },
    };
  }
  return out;
}
async function __doUsageAuthorized(inst) {
  try {
    if (!__DO_USAGE_TOKEN_HASH) return false;
    const props = inst && inst.ctx ? inst.ctx.props : null;
    const tok = props && typeof props.ofDoUsageToken === "string" ? props.ofDoUsageToken : "";
    if (!tok) return false;
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(tok));
    let hex = "";
    for (const b of new Uint8Array(digest)) hex += b.toString(16).padStart(2, "0");
    return hex === __DO_USAGE_TOKEN_HASH;
  } catch (e) { return false; }
}
// DO active seconds (#463): approximate billable active duration.
// Per instance a busy counter is incremented when fetch, an RPC
// method, alarm, webSocketMessage/Close/Error starts or a
// ctx.waitUntil promise is registered, and decremented when each
// settles. Wall-clock time while the counter is > 0 is accumulated
// into the per-class activeSeconds (union of intervals per
// instance, never double-counted). Only currently busy instances
// sit in the per-class set (added on 0->1, removed on 1->0), so an
// idle instance, or a ctx workerd re-creates on every wake or for
// every new id, costs nothing and never exhausts a budget. At most
// 256 instances per class may be busy at once; a busy span that
// starts past that is not counted and marks the class
// complete=false.
// Known divergences from Cloudflare billing: workerd's clock only
// advances on I/O, so CPU-bound spans without I/O can under-report;
// timers/I/O outside a tracked handler are missed; and a
// non-hibernatable ws.accept() socket is billed by Cloudflare for
// its whole lifetime but here only its message/close/error handlers
// count (follow-up). Keys are the per-instance ctx / instance
// objects in a WeakMap; only per-class aggregates leave the prelude.
const __DO_MAX_BUSY_INSTANCES = 256;
const __doBusyByKey = new WeakMap();
const __doBusyStates = new Map();
function __doNowMs() { try { return Date.now(); } catch (e) { return 0; } }
function __doBusyInc(st) {
  if (!st) return;
  if (st.busy === 0) {
    let set = __doBusyStates.get(st.cls);
    if (!set) { set = new Set(); __doBusyStates.set(st.cls, set); }
    if (set.size >= __DO_MAX_BUSY_INSTANCES) {
      st.counted = false;
      __doFor(st.cls).complete = false;
    } else {
      st.counted = true;
      st.since = __doNowMs();
      set.add(st);
    }
  }
  st.busy += 1;
}
function __doBusyDec(st) {
  if (!st) return;
  if (st.busy <= 0) return;
  st.busy -= 1;
  if (st.busy === 0) {
    if (st.counted) {
      const d = __doNowMs() - st.since;
      if (d > 0) __doFor(st.cls).activeSeconds += d / 1000;
      const set = __doBusyStates.get(st.cls);
      if (set) set.delete(st);
    }
    st.counted = false;
    st.since = 0;
  }
}
function __doStateForKey(key, cls) {
  if (!key || (typeof key !== "object" && typeof key !== "function")) return null;
  let st = null;
  try { st = __doBusyByKey.get(key); } catch (e) {}
  if (st) return st;
  __doFor(cls);
  st = { cls: cls, busy: 0, since: 0, counted: false };
  try { __doBusyByKey.set(key, st); } catch (e) { return null; }
  return st;
}
function __doKeyOf(self) {
  try {
    if (self && (typeof self === "object" || typeof self === "function")) {
      const c = self.ctx;
      if (c && (typeof c === "object" || typeof c === "function")) return c;
    }
  } catch (e) {}
  return self;
}
function __doLookupState(self) {
  if (!self || (typeof self !== "object" && typeof self !== "function")) return null;
  let st = null;
  try { st = __doBusyByKey.get(self); } catch (e) {}
  if (st) return st;
  const k = __doKeyOf(self);
  if (k !== self) {
    try { st = __doBusyByKey.get(k); } catch (e) {}
    if (st) { try { __doBusyByKey.set(self, st); } catch (e) {} return st; }
  }
  return null;
}
function __doStateForSelf(cls, self) {
  const found = __doLookupState(self);
  if (found) return found;
  return __doStateForKey(__doKeyOf(self), cls);
}
function __doLiveActiveSeconds(cls) {
  const set = __doBusyStates.get(cls);
  if (!set || set.size === 0) return 0;
  const now = __doNowMs();
  let extra = 0;
  for (const st of set) {
    if (st.busy > 0) {
      const d = now - st.since;
      if (d > 0) extra += d / 1000;
    }
  }
  return extra;
}
function __doBind(cls, self, ctx) {
  if (typeof cls !== "string" || !cls) return;
  let st = null;
  try { st = __doBusyByKey.get(ctx); } catch (e) {}
  if (!st) st = __doStateForKey(ctx, cls);
  if (st && self && (typeof self === "object" || typeof self === "function")) {
    try { __doBusyByKey.set(self, st); } catch (e) {}
  }
}
function __doActiveStart(cls, self) {
  if (typeof cls !== "string" || !cls) return;
  __doBusyInc(__doStateForSelf(cls, self));
}
function __doActiveEnd(cls, self) {
  if (typeof cls !== "string" || !cls) return;
  const st = __doLookupState(self);
  if (st) __doBusyDec(st);
}
function __doActiveCall(cls, self, fn) {
  const st = __doStateForSelf(cls, self);
  __doBusyInc(st);
  let r;
  try { r = fn(); } catch (e) { __doBusyDec(st); throw e; }
  if (r && (typeof r === "object" || typeof r === "function") && typeof r.then === "function") {
    return Promise.resolve(r).then(
      (v) => { __doBusyDec(st); return v; },
      (e) => { __doBusyDec(st); throw e; }
    );
  }
  __doBusyDec(st);
  return r;
}
function __doReplace(obj, name, wrapped) {
  try {
    obj[name] = wrapped;
    if (obj[name] === wrapped) return true;
  } catch (e) {}
  try {
    Object.defineProperty(obj, name, { value: wrapped, configurable: true, writable: true });
    return obj[name] === wrapped;
  } catch (e) {
    return false;
  }
}
function __doPutCount(a0, a1) {
  if (Array.isArray(a0)) return a0.length || 1;
  if (a0 && typeof a0 === "object" && a1 === undefined) {
    try { return Object.keys(a0).length; } catch (e) { return 1; }
  }
  return 1;
}
function __doListCount(v) {
  try {
    if (!v) return 0;
    if (typeof v.size === "number") return v.size;
    if (Array.isArray(v)) return v.length;
    if (typeof v.keys === "function") {
      let n = 0;
      for (const _k of v.keys()) n += 1;
      return n;
    }
  } catch (e) {}
  return 0;
}
function __doSampleCursor(c, cursor) {
  try {
    const last = __doCursorLast.get(cursor) || { r: 0, w: 0 };
    const r = Number(cursor.rowsRead) || 0;
    const w = Number(cursor.rowsWritten) || 0;
    if (r > last.r) c.sqlRowsRead += r - last.r;
    if (w > last.w) c.sqlRowsWritten += w - last.w;
    __doCursorLast.set(cursor, { r: Math.max(last.r, r), w: Math.max(last.w, w) });
  } catch (e) {}
}
function __doWrapIter(c, cursor, iter) {
  if (!iter || (typeof iter !== "object" && typeof iter !== "function") || iter === cursor) return iter;
  if (__doIterSeen.has(iter)) return iter;
  __doIterSeen.add(iter);
  const origNext = iter.next;
  if (typeof origNext === "function") {
    __doReplace(iter, "next", function (...a) {
      try { return origNext.apply(iter, a); } finally { __doSampleCursor(c, cursor); }
    });
  }
  return iter;
}
function __doWrapCursor(c, cursor) {
  if (!cursor || (typeof cursor !== "object" && typeof cursor !== "function")) return cursor;
  if (__doCursorSeen.has(cursor)) return cursor;
  __doCursorSeen.add(cursor);
  __doSampleCursor(c, cursor);
  let ok = true;
  for (const name of ["next", "one", "toArray", "raw"]) {
    let orig;
    try { orig = cursor[name]; } catch (e) { continue; }
    if (typeof orig !== "function") continue;
    const wrapped = function (...a) {
      try {
        const r = orig.apply(cursor, a);
        if (name === "raw") __doWrapIter(c, cursor, r);
        return r;
      } finally { __doSampleCursor(c, cursor); }
    };
    if (!__doReplace(cursor, name, wrapped)) ok = false;
  }
  try {
    const origIt = cursor[Symbol.iterator];
    if (typeof origIt === "function") {
      const wrappedIt = function (...a) {
        const it = origIt.apply(cursor, a);
        if (it !== cursor) __doWrapIter(c, cursor, it);
        return it;
      };
      if (!__doReplace(cursor, Symbol.iterator, wrappedIt)) ok = false;
    }
  } catch (e) { ok = false; }
  if (!ok) {
    const proxy = new Proxy(cursor, {
      get(t, prop) {
        if (prop === Symbol.iterator) {
          return function (...a) {
            const it = t[Symbol.iterator](...a);
            if (it === t) return proxy;
            __doWrapIter(c, t, it);
            return it;
          };
        }
        const v = Reflect.get(t, prop, t);
        if (typeof v === "function" && (prop === "next" || prop === "one" || prop === "toArray" || prop === "raw")) {
          return function (...a) {
            try {
              const r = v.apply(t, a);
              if (prop === "raw") __doWrapIter(c, t, r);
              return r;
            } finally { __doSampleCursor(c, t); }
          };
        }
        return v;
      },
    });
    return proxy;
  }
  return cursor;
}
function __doWrapSql(sql, c) {
  if (!sql || __doSqlSeen.has(sql)) return sql;
  __doSqlSeen.add(sql);
  const origExec = sql.exec;
  if (typeof origExec !== "function") return sql;
  __doReplace(sql, "exec", function (...a) {
    const cur = origExec.apply(sql, a);
    return __doWrapCursor(c, cur);
  });
  return sql;
}
function __doWrapStorage(storage, c) {
  if (!storage || (typeof storage !== "object" && typeof storage !== "function")) return;
  if (__doStorageSeen.has(storage)) return;
  __doStorageSeen.add(storage);
  const origGet = storage.get;
  if (typeof origGet === "function") {
    __doReplace(storage, "get", function (...a) {
      c.kvRowsReadEstimated += Array.isArray(a[0]) ? a[0].length : 1;
      return origGet.apply(storage, a);
    });
  }
  const origPut = storage.put;
  if (typeof origPut === "function") {
    __doReplace(storage, "put", function (...a) {
      c.kvRowsWrittenEstimated += __doPutCount(a[0], a[1]);
      return origPut.apply(storage, a);
    });
  }
  const origDelete = storage.delete;
  if (typeof origDelete === "function") {
    __doReplace(storage, "delete", function (...a) {
      c.kvRowsWrittenEstimated += Array.isArray(a[0]) ? a[0].length : 1;
      return origDelete.apply(storage, a);
    });
  }
  const origList = storage.list;
  if (typeof origList === "function") {
    __doReplace(storage, "list", function (...a) {
      const r = origList.apply(storage, a);
      return Promise.resolve(r).then((v) => {
        c.kvRowsReadEstimated += __doListCount(v);
        return v;
      });
    });
  }
  const origDeleteAll = storage.deleteAll;
  if (typeof origDeleteAll === "function") {
    __doReplace(storage, "deleteAll", function (...a) {
      c.deleteAllCalls += 1;
      return origDeleteAll.apply(storage, a);
    });
  }
  const origSetAlarm = storage.setAlarm;
  if (typeof origSetAlarm === "function") {
    __doReplace(storage, "setAlarm", function (...a) {
      c.alarmRowsWritten += 1;
      return origSetAlarm.apply(storage, a);
    });
  }
  for (const txnName of ["transaction", "transactionSync"]) {
    const origTxn = storage[txnName];
    if (typeof origTxn !== "function") continue;
    __doReplace(storage, txnName, function (...a) {
      const fn = a[0];
      if (typeof fn === "function") {
        a[0] = (tx) => { __doWrapStorage(tx, c); return fn(tx); };
      }
      return origTxn.apply(storage, a);
    });
  }
  try {
    const sqlObj = storage.sql;
    if (sqlObj) {
      __doWrapSql(sqlObj, c);
      __doReplace(storage, "sql", sqlObj);
    }
  } catch (e) {}
}
const __DO_LIFECYCLE = new Set(["constructor", "fetch", "alarm", "webSocketMessage", "webSocketClose", "webSocketError"]);
// RPC method names of a tenant DO class: own + intermediate custom
// prototype methods, stopping at the DurableObject base prototype
// (passed by the entry module) and excluding lifecycle handlers
// counted separately (fetch/alarm/webSocket*).
function __doRpcNames(Cls, baseProto) {
  const out = [];
  const seen = new Set();
  const skip = __DO_LIFECYCLE;
  let p = Cls && Cls.prototype;
  while (p && p !== Object.prototype && p !== baseProto) {
    for (const name of Object.getOwnPropertyNames(p)) {
      if (seen.has(name) || skip.has(name)) continue;
      seen.add(name);
      let d;
      try { d = Object.getOwnPropertyDescriptor(p, name); } catch (e) { continue; }
      if (d && typeof d.value === "function") out.push(name);
    }
    p = Object.getPrototypeOf(p);
  }
  return out;
}
const __doCtxSeen = new WeakSet();
// Entry-side ctx wrapping for a DO class: the prelude wrapper
// (waitUntil counting + cache facade) runs first, then storage
// and acceptWebSocket wrapping and busy tracking install here,
// all before the tenant DO constructor body sees ctx (the entry
// subclass passes this result to super()).
function __doWrapCtx(ctx, env, className) {
  const __wrappedCtx = __wrapCtx(ctx, env);
  if (__wrappedCtx === null || __wrappedCtx === undefined) return __wrappedCtx;
  if (typeof __wrappedCtx !== "object" && typeof __wrappedCtx !== "function") return __wrappedCtx;
  if (typeof className !== "string" || !className) return __wrappedCtx;
  const __c = __doFor(className);
  const __st = __doStateForKey(__wrappedCtx, className);
  try {
    const __storage = __wrappedCtx.storage;
    if (__storage) __doWrapStorage(__storage, __c);
  } catch (e) {}
  try {
    if (!__doAcceptSeen.has(__wrappedCtx)) {
      __doAcceptSeen.add(__wrappedCtx);
      const __origAccept = __wrappedCtx.acceptWebSocket;
      if (typeof __origAccept === "function") {
        __doReplace(__wrappedCtx, "acceptWebSocket", function (...a) {
          __c.requests.wsUpgrade += Array.isArray(a[0]) ? (a[0].length || 1) : 1;
          return __origAccept.apply(__wrappedCtx, a);
        });
      }
    }
  } catch (e) {}
  try {
    if (!__doCtxSeen.has(__wrappedCtx) && typeof __wrappedCtx.waitUntil === "function") {
      __doCtxSeen.add(__wrappedCtx);
      const __origWU = __wrappedCtx.waitUntil;
      const __wu = function (p) {
        __doBusyInc(__st);
        try {
          Promise.resolve(p).then(
            () => __doBusyDec(__st),
            () => __doBusyDec(__st)
          );
        } catch (e) { __doBusyDec(__st); }
        return __origWU.call(__wrappedCtx, p);
      };
      __doReplace(__wrappedCtx, "waitUntil", __wu);
    }
  } catch (e) {}
  return __wrappedCtx;
}
"#;

fn js_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

/// Per-tenant DO-usage capability token (#462): hex SHA-256 of the
/// host pepper and tenant id. The pepper is host-process secret
/// material (never handed to tenant code), so a tenant cannot
/// derive the token. Deterministic for a given pepper + tenant, so
/// renders stay reproducible. The token is rendered only into the
/// aggregate probe worker's service-binding `props`
/// ([`DO_USAGE_PROPS_KEY`]); it is never baked into tenant-reachable
/// module source, where `Function.prototype.toString()` on any
/// exported wrapper could otherwise extract it.
pub fn do_usage_token(pepper: &str, tenant_id: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(
        format!("of-do-usage-v1:{pepper}:{tenant_id}").as_bytes(),
    ))
}

/// Hex SHA-256 of a DO-usage token: the only token-derived value
/// rendered into tenant-reachable source (the per-worker probe
/// entrypoint, via [`DO_METERING_JS`]). The hash lets the probe
/// authorize the aggregate binding call (whose `ctx.props` carry
/// the token) without exposing a usable preimage: knowing the hash
/// does not let tenant code present the token.
pub fn do_usage_token_hash(token: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// The prelude module source. It carries no per-tenant secret and
/// no DO counters (those live module-privately in the entry, see
/// [`DO_METERING_JS`]), so it is identical for every render.
pub fn prelude_js() -> String {
    PRELUDE_JS.to_string()
}

/// The per-worker wrapper entry module. `main` is the tenant's
/// mainModule name (module specifier `./<main>`); `classes` are the
/// locally-defined DO + workflow entrypoint class names that need a
/// ctx-wrapping subclass re-exported under the same name. Every
/// listed class is treated as a DO class for #462 metering and the
/// DO-usage token hash is empty (the probe then refuses every
/// usage read, fail closed) -- production renders use
/// [`entry_js_do`] with [`do_usage_token_hash`] of the per-tenant
/// token.
pub fn entry_js(main: &str, classes: &[String]) -> String {
    entry_js_do(main, classes, &[], "")
}

/// [`entry_js`] split by class kind: `do_classes` get DO metering
/// (storage wrapping in `__doWrapCtx`, fetch/alarm/webSocketMessage
/// and RPC counting on the subclass prototype); `other_classes`
/// (workflow entrypoints defined on this worker) keep the legacy
/// ctx/alarm wrapping only, so workflow-engine storage traffic is
/// not attributed to a DO class. `do_usage_hash` is
/// [`do_usage_token_hash`] of the per-tenant token from
/// [`do_usage_token`] -- the hash only, never the token itself.
pub fn entry_js_do(
    main: &str,
    do_classes: &[String],
    other_classes: &[String],
    do_usage_hash: &str,
) -> String {
    entry_js_do_body(main, do_classes, other_classes, do_usage_hash, false)
}

/// [`entry_js_do`] with opt-in request body capture (#478): when
/// `reqbody` is true the generated entry imports the platform
/// capture module and captures (from `request.clone()`) before the
/// tenant fetch handler runs, for every default-export shape
/// (object, WorkerEntrypoint class, service-worker fallback). The
/// masked record is emitted as one token-carrying structured console
/// log that the platform tail worker attaches to the outcome record.
/// When false the output is byte-identical to [`entry_js_do`].
pub fn entry_js_do_body(
    main: &str,
    do_classes: &[String],
    other_classes: &[String],
    do_usage_hash: &str,
    reqbody: bool,
) -> String {
    let hash_js = js_str(do_usage_hash);
    let spec = format!("./{main}");
    let mut out = String::with_capacity(DO_METERING_JS.len() + 1024);
    out.push_str("// of platform waitUntil wrapper (MIG-12) — modules[0] entry.\n");
    out.push_str(&format!(
        "import {{ __track, __pending, __alarmStart, __alarmEnd, __alarmsPending, __wrapCtx, __wrapFailed, __listenersOf }} from {};\n",
        js_str(&format!("./{PRELUDE_MODULE}"))
    ));
    out.push_str("import { WorkerEntrypoint, DurableObject } from \"cloudflare:workers\";\n");
    if reqbody {
        out.push_str(&format!(
            "import {{ __ofCaptureRequestBody, __ofEmitRequestBody }} from {};\n",
            js_str(&format!("./{}", crate::request_body::REQUEST_BODY_MODULE))
        ));
    }
    out.push_str(&format!("import * as __user from {};\n", js_str(&spec)));
    // DO counters/busy tracking live here, module-privately in the
    // entry (not exported, not in the prelude): tenant code reaches
    // this module only through its exports, whose platform wrappers
    // call the metering helpers with fixed arguments.
    out.push_str(&DO_METERING_JS.replace("\"__OF_DO_USAGE_TOKEN_HASH__\"", &hash_js));
    let capture_helpers = if reqbody {
        "async function __captureFetch(a) {\n  try { __ofEmitRequestBody(await __ofCaptureRequestBody(a[0])); } catch (_) {}\n}\n"
    } else {
        ""
    };
    let capture_fetch_call = if reqbody {
        "    await __captureFetch(a);\n"
    } else {
        ""
    };
    let capture_fb = if reqbody {
        "      if (evName === \"fetch\") { try { const __rq = a[0] && a[0].request ? a[0].request : a[0]; __ofEmitRequestBody(await __ofCaptureRequestBody(__rq)); } catch (_) {} }\n"
    } else {
        ""
    };
    let capture_class_fetch = if reqbody {
        "        try { __ofEmitRequestBody(await __ofCaptureRequestBody(a[0])); } catch (_) {}\n"
    } else {
        ""
    };
    let class_fetch_override = format!(
        "      async fetch(...a) {{\n{capture_class_fetch}        try {{ return await super.fetch(...a); }}\n        catch (e) {{\n          if (__doUnavailable(e)) return __doUnavailableResponse(e);\n          throw e;\n        }}\n      }}\n"
    );
    out.push_str(
        &r#"let __wrapped = true;
function __doUnavailable(e) {
  return !!(e && typeof e === "object" && e.code === "do_class_unavailable");
}
function __doUnavailableResponse(e) {
  const message = e && typeof e.message === "string" && e.message
    ? e.message
    : "Durable Object class is temporarily unavailable; retry later";
  return new Response(JSON.stringify({ error: { code: "do_class_unavailable", message } }), {
    status: 503,
    headers: { "content-type": "application/json", "retry-after": "1" },
  });
}
function __wrapHandler(fn, t) {
  return function (...a) {
    if (a.length >= 3) a[2] = __wrapCtx(a[2], a[1]);
    return fn.apply(t, a);
  };
}
function __wrapFetchHandler(fn, t) {
  return async function (...a) {
    if (a.length >= 3) a[2] = __wrapCtx(a[2], a[1]);
__CAPTURE_FETCH_CALL__    try {
      return await fn.apply(t, a);
    } catch (e) {
      if (__doUnavailable(e)) return __doUnavailableResponse(e);
      throw e;
    }
  };
}
__CAPTURE_HELPERS__"#
            .replace("__CAPTURE_FETCH_CALL__", capture_fetch_call)
            .replace("__CAPTURE_HELPERS__", capture_helpers),
    );
    out.push_str(
        &r#"function __fallback() {
  // The tenant registered no default export — dispatch to its
  // recorded addEventListener handlers with a synthesized event.
  const fb = {};
  for (const evName of ["fetch", "scheduled", "queue"]) {
    fb[evName] = async function (...a) {
      const ctx = __wrapCtx(a[a.length - 1], a[1]);
__CAPTURE_FB__      const hs = __listenersOf(evName);
      if (!hs.length) {
        return evName === "fetch" ? new Response("no handler", { status: 503 }) : undefined;
      }
      const fake = {
        ...(typeof a[0] === "object" && a[0] !== null ? a[0] : {}),
        waitUntil(p) { __track(p); return ctx.waitUntil(p); },
        passThroughOnException() {
          if (ctx && typeof ctx.passThroughOnException === "function") ctx.passThroughOnException();
        },
      };
      let rp;
      fake.respondWith = (r) => { rp = r; };
      try {
        for (const h of hs) h(fake);
        return await Promise.resolve(rp);
      } catch (e) {
        if (evName === "fetch" && __doUnavailable(e)) return __doUnavailableResponse(e);
        throw e;
      }
    };
  }
  return fb;
}
function __wrapDefault(d) {
  if (d === undefined || d === null) return __fallback();
  // class-style default export (WorkerEntrypoint): ctx arrives via
  // the constructor — subclass wraps it.
  if (typeof d === "function") {
    if (typeof d.prototype.fetch === "function") {
      return class extends d {
        constructor(ctx, env, ...rest) { super(__wrapCtx(ctx, env), env, ...rest); }
__CLASS_FETCH_OVERRIDE__      };
    }
    return class extends d {
      constructor(ctx, env, ...rest) { super(__wrapCtx(ctx, env), env, ...rest); }
    };
  }
  if (typeof d === "object") {
    return new Proxy(d, {
      get(t, k) {
        const v = t[k];
        return typeof v === "function"
          ? (k === "fetch" ? __wrapFetchHandler(v, t) : __wrapHandler(v, t))
          : v;
      },
    });
  }
  __wrapped = false;
  return d;
}
export default __wrapDefault(__user.default);
"#
        .replace("__CAPTURE_FB__", capture_fb)
        .replace("__CLASS_FETCH_OVERRIDE__", &class_fetch_override),
    );
    out.push_str(&format!("export * from {};\n", js_str(&spec)));
    // The DO-usage path is authorized by __doUsageAuthorized,
    // which checks the token carried in this invocation's
    // service-binding props against its SHA-256 hash (baked into
    // DO_METERING_JS above). No token literal appears here, so
    // Function.prototype.toString() on this fetch reveals only
    // the hash constant in the metering block.
    out.push_str(&format!(
        "export class {PROBE_ENTRYPOINT} extends WorkerEntrypoint {{\n  async fetch(req) {{\n    let __path = \"\";\n    try {{ __path = new URL(req && req.url || \"\").pathname; }} catch (e) {{}}\n    if (__path === \"{DO_USAGE_PATH}\") {{\n      if (!await __doUsageAuthorized(this)) return Response.json({{ usage: {{}} }});\n      return Response.json({{ usage: __doUsage() }});\n    }}\n    return Response.json({{ pending: __pending(), alarms: __alarmsPending(), wrapped: __wrapped && !__wrapFailed() }});\n  }}\n}}\n"
    ));
    let mut idx = 0usize;
    for class in do_classes {
        let i = idx;
        idx += 1;
        out.push_str(&do_class_js(i, class));
    }
    for class in other_classes {
        let i = idx;
        idx += 1;
        let key = js_str(class);
        out.push_str(&format!(
            "const __WU{i} = typeof __user[{key}] === \"function\"\n  ? (typeof __user[{key}].prototype.alarm === \"function\"\n    ? class extends __user[{key}] {{\n        constructor(ctx, env, ...rest) {{ super(__wrapCtx(ctx, env), env, ...rest); }}\n        async alarm(...a) {{\n          __alarmStart();\n          try {{ return await super.alarm(...a); }} finally {{ __alarmEnd(); }}\n        }}\n      }}\n    : class extends __user[{key}] {{\n        constructor(ctx, env, ...rest) {{ super(__wrapCtx(ctx, env), env, ...rest); }}\n      }})\n  : __user[{key}];\nexport {{ __WU{i} as {class} }};\n"
        ));
    }
    out
}

/// Generated subclass + prototype metering installs for one DO
/// class (#462). The metering helpers are module-private in the
/// entry (see [`DO_METERING_JS`]) and take only the class key --
/// no token literal appears in this generated code, so
/// `Function.prototype.toString()` on any wrapper reveals no
/// secret. Lifecycle/RPC wrappers are assigned on the subclass
/// prototype before the export, so workerd's
/// RPC/alarm/WebSocket dispatch (which resolves methods on the
/// exported class) hits them.
fn do_class_js(i: usize, class: &str) -> String {
    let key = js_str(class);
    const TMPL: &str = r#"const __WU__IDX__ = typeof __user[__KEY__] === "function"
  ? class extends __user[__KEY__] {
      constructor(ctx, env, ...rest) {
        super(__doWrapCtx(ctx, env, __KEY__), env, ...rest);
        __doBind(__KEY__, this, ctx);
      }
    }
  : __user[__KEY__];
if (typeof __WU__IDX__ === "function" && __WU__IDX__ !== __user[__KEY__]) {
  __doEnsure(__KEY__);
  const __t__IDX__ = __user[__KEY__].prototype;
  if (typeof __t__IDX__.fetch === "function") {
    const __origFetch__IDX__ = __t__IDX__.fetch;
    __WU__IDX__.prototype.fetch = async function (...a) {
      __doRequest(__KEY__, "http");
      __doActiveStart(__KEY__, this);
      try {
        const __wsBefore__IDX__ = __doWsUpgrades(__KEY__);
        const __r__IDX__ = await __origFetch__IDX__.apply(this, a);
        if (__r__IDX__ && __r__IDX__.status === 101 && __doWsUpgrades(__KEY__) === __wsBefore__IDX__) __doRequest(__KEY__, "wsUpgrade");
        return __r__IDX__;
      } finally { __doActiveEnd(__KEY__, this); }
    };
  }
  if (typeof __t__IDX__.alarm === "function") {
    const __origAlarm__IDX__ = __t__IDX__.alarm;
    __WU__IDX__.prototype.alarm = async function (...a) {
      __doRequest(__KEY__, "alarm");
      __doActiveStart(__KEY__, this);
      __alarmStart();
      try { return await __origAlarm__IDX__.apply(this, a); } finally { __alarmEnd(); __doActiveEnd(__KEY__, this); }
    };
  }
  if (typeof __t__IDX__.webSocketMessage === "function") {
    const __origWsMsg__IDX__ = __t__IDX__.webSocketMessage;
    __WU__IDX__.prototype.webSocketMessage = function (...a) {
      __doRequest(__KEY__, "wsMessagesIn");
      return __doActiveCall(__KEY__, this, () => __origWsMsg__IDX__.apply(this, a));
    };
  }
  if (typeof __t__IDX__.webSocketClose === "function") {
    const __origWsClose__IDX__ = __t__IDX__.webSocketClose;
    __WU__IDX__.prototype.webSocketClose = function (...a) {
      return __doActiveCall(__KEY__, this, () => __origWsClose__IDX__.apply(this, a));
    };
  }
  if (typeof __t__IDX__.webSocketError === "function") {
    const __origWsError__IDX__ = __t__IDX__.webSocketError;
    __WU__IDX__.prototype.webSocketError = function (...a) {
      return __doActiveCall(__KEY__, this, () => __origWsError__IDX__.apply(this, a));
    };
  }
  for (const __m__IDX__ of __doRpcNames(__user[__KEY__], DurableObject.prototype)) {
    const __orig__IDX__ = __t__IDX__[__m__IDX__];
    __WU__IDX__.prototype[__m__IDX__] = function (...a) {
      __doRequest(__KEY__, "rpc");
      return __doActiveCall(__KEY__, this, () => __orig__IDX__.apply(this, a));
    };
  }
}
export { __WU__IDX__ as __CLASSNAME__ };
"#;
    TMPL.replace("__IDX__", &i.to_string())
        .replace("__KEY__", &key)
        .replace("__CLASSNAME__", class)
}

/// The `of-wu-probe` service worker — aggregates one bounded fan-out
/// across every wrapped worker's `OfWaituntilProbe` entrypoint. Any
/// worker whose entrypoint is unreachable or reports `wrapped:false`
/// counts as `failed` (the supervisor treats that as probe_failed and
/// stops waiting — fail closed, never a hang).
pub fn probe_js(binding_names: &[String]) -> String {
    let pairs: Vec<(String, String)> = binding_names
        .iter()
        .map(|b| (b.clone(), b.clone()))
        .collect();
    probe_js_for(&pairs)
}

/// [`probe_js`] with real worker ids: `bindings` are
/// `(service-binding name, workerId)` pairs in fan-out order. The
/// `/of/do-usage` path (#462) merges each worker's counters keyed
/// by workerId; the waitUntil path is unchanged. This probe module
/// carries no token: authorization rides the service-binding
/// `props` rendered into each binding designator by capnp.rs, so
/// the token never appears in any worker module source.
pub fn probe_js_for(bindings: &[(String, String)]) -> String {
    let mut targets = String::from("[");
    let mut workers = String::from("[");
    for (i, (b, w)) in bindings.iter().enumerate() {
        if i > 0 {
            targets.push_str(", ");
            workers.push_str(", ");
        }
        targets.push_str(&js_str(b));
        workers.push_str(&js_str(w));
    }
    targets.push(']');
    workers.push(']');
    let usage_init = "signal: AbortSignal.timeout(1500)";
    format!(
        "// of platform waitUntil aggregate probe (MIG-12). No tenant\n// bindings, deny-all globalOutbound — platform-only by construction.\nconst __TARGETS = {targets};\nconst __WORKERS = {workers};\nexport default {{\n  async fetch(req, env) {{\n    let __path = \"\";\n    try {{ __path = new URL(req.url).pathname; }} catch (e) {{}}\n    if (__path === \"{DO_USAGE_PATH}\") {{\n      const uout = Object.create(null);\n      await Promise.all(__TARGETS.map(async (k, i) => {{\n        const worker = __WORKERS[i] || k;\n        try {{\n          const r = await env[k].fetch(\"http://of-wu{DO_USAGE_PATH}\", {{ {usage_init} }});\n          const j = await r.json();\n          if (!r.ok || j === null || typeof j !== \"object\" || j.usage === null || typeof j.usage !== \"object\") {{ uout[worker] = {{}}; return; }}\n          uout[worker] = j.usage;\n        }} catch (e) {{ uout[worker] = {{}}; }}\n      }}));\n      return Response.json(uout);\n    }}\n    const out = {{ pending: 0, alarms: 0, failed: 0 }};\n    await Promise.all(__TARGETS.map(async (k) => {{\n      try {{\n        const r = await env[k].fetch(\"http://of-wu{PROBE_PATH}\", {{\n          signal: AbortSignal.timeout(1500),\n        }});\n        const j = await r.json();\n        if (!r.ok || typeof j.pending !== \"number\" || j.wrapped === false) {{\n          out.failed += 1;\n          return;\n        }}\n        out.pending += j.pending;\n        out.alarms += typeof j.alarms === \"number\" ? j.alarms : 0;\n      }} catch {{\n        out.failed += 1;\n      }}\n    }}));\n    return Response.json(out);\n  }},\n}};\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_js_exports_probe_and_shadows_class_names() {
        let js = entry_js(
            "index.js",
            &["Counter".to_string(), "OrderFlow".to_string()],
        );
        assert!(js.contains("export class OfWaituntilProbe extends WorkerEntrypoint"));
        assert!(js.contains("export * from \"./index.js\""));
        assert!(js.contains("export { __WU0 as Counter };"));
        assert!(js.contains("export { __WU1 as OrderFlow };"));
        assert!(js.contains("typeof __user[\"Counter\"] === \"function\""));
        assert!(js.contains("__alarmStart()"));
        assert!(js.contains("typeof __t0.alarm === \"function\""));
    }

    #[test]
    fn entry_js_no_classes() {
        let js = entry_js("src/main.mjs", &[]);
        assert!(js.contains("import * as __user from \"./src/main.mjs\";"));
        assert!(!js.contains("__WU0"));
    }

    #[test]
    fn probe_js_aggregates_alarm_handlers() {
        let js = probe_js(&["OF_WU_0".into()]);
        assert!(js.contains("out.alarms += typeof j.alarms"));
    }

    #[test]
    fn probe_js_lists_every_binding() {
        let js = probe_js(&["OF_WU_0".into(), "OF_WU_2".into()]);
        assert!(js.contains("\"OF_WU_0\", \"OF_WU_2\""));
        assert!(js.contains(PROBE_PATH));
        assert!(js.contains("j.wrapped === false"));
    }

    #[test]
    fn prelude_is_syntax_valid_and_tracks() {
        // Not a JS parser — a structural check that the counting
        // contract pieces exist and the exported names line up with
        // what entry_js imports.
        for name in [
            "__track",
            "__pending",
            "__wrapCtx",
            "__wrapFailed",
            "__listenersOf",
        ] {
            assert!(PRELUDE_JS.contains(&format!("export function {name}")));
        }
        assert!(PRELUDE_JS.contains("globalThis.addEventListener"));
    }

    #[test]
    fn wrap_ctx_is_in_place_not_proxy() {
        // workerd base classes reject a Proxy ctx — the real object
        // must be passed down with `waitUntil` replaced in place.
        assert!(!PRELUDE_JS.contains("new Proxy(ctx"));
        assert!(PRELUDE_JS.contains("Object.defineProperty(ctx, \"waitUntil\""));
        assert!(PRELUDE_JS.contains("const __WRAPPED = Symbol("));
        assert!(PRELUDE_JS.contains("ctx.waitUntil[__WRAPPED] === true"));
        assert!(PRELUDE_JS.contains("__failed = true"));
        let js = entry_js("index.js", &["Counter".to_string()]);
        assert!(!js.contains("new Proxy(ctx"));
        assert!(js.contains("wrapped: __wrapped && !__wrapFailed()"));
        assert!(js.contains("super(__doWrapCtx(ctx, env, \"Counter\"), env, ...rest)"));
        // Workers Cache façade: attached in place when the worker carries
        // the platform cache-control binding.
        assert!(PRELUDE_JS.contains("export function __makeCache"));
        assert!(PRELUDE_JS.contains("env.OF_CACHE_CTL"));
        assert!(PRELUDE_JS.contains("Object.defineProperty(ctx, \"cache\""));
        assert!(js.contains("__wrapCtx(a[2], a[1])"));
    }

    #[test]
    fn metering_contains_do_usage_hooks() {
        // SQL exactness: cursor rowsRead/rowsWritten sampling with a
        // WeakMap of last-seen values (delta-only accounting).
        for needle in [
            "rowsRead",
            "rowsWritten",
            "WeakMap",
            "__doWrapCursor",
            "__doSampleCursor",
            "sqlRowsRead",
            "sqlRowsWritten",
            "kvRowsReadEstimated",
            "kvRowsWrittenEstimated",
            "deleteAllCalls",
            "alarmRowsWritten",
            "\"wsMessagesIn\"",
            "function __doUsage",
            "function __doRequest",
            "function __doEnsure",
        ] {
            assert!(DO_METERING_JS.contains(needle), "metering missing {needle}");
        }
        // Storage API estimates are counted per key in the wrappers.
        for needle in [
            "storage.get",
            "\"get\"",
            "\"put\"",
            "\"delete\"",
            "\"list\"",
        ] {
            assert!(
                DO_METERING_JS.contains(needle),
                "metering storage hook {needle}"
            );
        }
        assert!(DO_METERING_JS.contains("setAlarm"));
        assert!(DO_METERING_JS.contains("acceptWebSocket"));
        // The metering code is entry-private: the prelude (importable
        // by computed specifier) carries none of it.
        for needle in [
            "__doCounters",
            "__doUsage",
            "__doRequest",
            "__doWrapStorage",
        ] {
            assert!(
                !PRELUDE_JS.contains(needle),
                "prelude must not carry metering hook {needle}"
            );
        }
    }

    #[test]
    fn entry_js_wraps_do_class_lifecycle_and_rpc() {
        let js = entry_js("index.js", &["Counter".to_string()]);
        // DO subclass ctx carries the class name so storage metering
        // is attributed per class.
        assert!(js.contains("__doWrapCtx(ctx, env, \"Counter\")"), "{js}");
        // Request counting by kind is wired in the generated subclass.
        for needle in [
            "__doRequest(",
            "\"http\"",
            "\"rpc\"",
            "\"alarm\"",
            "\"wsUpgrade\"",
            "\"wsMessagesIn\"",
            "__doRpcNames",
            "DurableObject.prototype",
            "status === 101",
        ] {
            assert!(js.contains(needle), "entry missing {needle}:\n{js}");
        }
        // The per-worker probe entrypoint serves the DO usage path.
        assert!(js.contains(DO_USAGE_PATH), "{js}");
        assert!(js.contains("__doUsage("), "{js}");
    }

    #[test]
    fn metering_contains_do_active_seconds_hooks() {
        // #463: per-instance busy counter feeding a per-class union
        // `activeSeconds`, capped at 256 concurrently busy instances
        // per class with `complete=false` on overflow.
        for needle in [
            "activeSeconds",
            "complete",
            "__doActiveStart",
            "__doActiveEnd",
            "__doActiveCall",
            "256",
            "webSocketClose",
            "webSocketError",
        ] {
            assert!(DO_METERING_JS.contains(needle), "metering missing {needle}");
        }
    }

    #[test]
    fn entry_js_wraps_do_active_lifecycle() {
        let js = entry_js("index.js", &["Counter".to_string()]);
        for needle in [
            "__doActiveStart(",
            "__doActiveEnd(",
            "__doActiveCall(",
            ".prototype.webSocketClose",
            ".prototype.webSocketError",
        ] {
            assert!(js.contains(needle), "entry missing {needle}:\n{js}");
        }
    }

    #[test]
    fn entry_js_reqbody_wraps_fetch_handlers_only_when_enabled() {
        let plain = entry_js("index.js", &[]);
        assert!(!plain.contains("__ofCaptureRequestBody"), "{plain}");
        let js = entry_js_do_body("index.js", &[], &[], "", true);
        // The capture module is imported and every default-export
        // shape captures before the tenant handler runs.
        assert!(js.contains("from \"./of-reqbody.mjs\""), "{js}");
        assert!(js.contains("__wrapFetchHandler"), "{js}");
        assert!(js.contains("k === \"fetch\""), "{js}");
        assert!(js.contains("__captureFetch(a)"), "{js}");
        assert!(js.contains("super.fetch(...a)"), "{js}");
        assert!(js.contains("a[0].request ? a[0].request : a[0]"), "{js}");
        // Scheduled/queue handlers keep the synchronous wrapper.
        assert!(js.contains("__wrapHandler(v, t)"), "{js}");
    }

    #[test]
    fn entry_js_maps_unavailable_do_errors_to_503() {
        for reqbody in [false, true] {
            let js = entry_js_do_body("index.js", &[], &[], "", reqbody);
            assert!(js.contains("e.code === \"do_class_unavailable\""), "{js}");
            assert!(js.contains("status: 503"), "{js}");
            assert!(js.contains("\"retry-after\": \"1\""), "{js}");
            assert!(js.contains("__doUnavailableResponse(e)"), "{js}");
            assert!(js.contains("super.fetch(...a)"), "{js}");
            assert!(!js.contains("__CAPTURE_FETCH_CALL__"), "{js}");
            assert!(!js.contains("__CLASS_FETCH_OVERRIDE__"), "{js}");
            assert!(!js.contains("__CAPTURE_HELPERS__"), "{js}");
        }
        let cap = entry_js_do_body("index.js", &[], &[], "", true);
        assert!(cap.contains("await __captureFetch(a);"), "{cap}");
        assert!(cap.contains("await __ofCaptureRequestBody(a[0])"), "{cap}");
    }

    #[test]
    fn probe_js_serves_do_usage_path() {
        let js = probe_js(&["OF_WU_0".into()]);
        assert!(js.contains(DO_USAGE_PATH), "{js}");
        // The aggregate merges per-worker usage keyed by worker.
        assert!(js.contains("__WORKERS"), "{js}");
        assert!(js.contains("usage"), "{js}");
    }

    #[test]
    fn do_usage_snapshots_use_null_prototype_objects() {
        assert!(DO_METERING_JS.contains("const out = Object.create(null);"));
        let js = probe_js(&["OF_WU_0".into()]);
        assert!(js.contains("const uout = Object.create(null);"), "{js}");
    }

    #[test]
    fn do_usage_token_stays_out_of_tenant_modules() {
        // Regression (#592): the per-tenant DO-usage token must not
        // appear as a literal in tenant-reachable module source
        // (entry or prelude), where Function.prototype.toString()
        // on an exported wrapper could extract it. Only its
        // SHA-256 hex may appear (probe authorization), and the
        // metering helpers must stay unexported module-private
        // entry code.
        let token = do_usage_token("test-pepper", "tenant-1");
        let hash = do_usage_token_hash(&token);
        assert_ne!(token, hash);
        assert_eq!(hash.len(), 64);
        let js = entry_js_do("index.js", &["Counter".to_string()], &[], &hash);
        let prelude = prelude_js();
        assert!(!js.contains(&token), "entry embeds the DO-usage token");
        assert!(
            !prelude.contains(&token),
            "prelude embeds the DO-usage token"
        );
        assert!(
            js.contains(&format!("const __DO_USAGE_TOKEN_HASH = \"{hash}\";")),
            "{js}"
        );
        assert!(
            !js.contains("__OF_DO_USAGE_TOKEN_HASH__"),
            "hash placeholder survived: {js}"
        );
        assert!(
            js.contains(&format!("props.{DO_USAGE_PROPS_KEY}")),
            "probe must read the binding props token: {js}"
        );
        assert!(
            DO_METERING_JS.contains(&format!("props.{DO_USAGE_PROPS_KEY}")),
            "props key drift between DO_USAGE_PROPS_KEY and metering JS"
        );
        assert!(
            !js.contains("x-of-do-usage"),
            "stale token-header gate in entry: {js}"
        );
        for needle in [
            "export function __doUsage",
            "export function __doRequest",
            "export function __doEnsure",
        ] {
            assert!(!js.contains(needle), "entry exports metering {needle}");
            assert!(
                !prelude.contains(needle),
                "prelude exports metering {needle}"
            );
        }
        // The aggregate probe module carries no token either: the
        // token rides its service-binding props (rendered in
        // capnp.rs), not any module source.
        let probe = probe_js(&["OF_WU_0".into()]);
        assert!(!probe.contains(&token), "aggregate probe embeds the token");
        assert!(
            !probe.contains("x-of-do-usage"),
            "aggregate probe sends a token header"
        );
    }
}
