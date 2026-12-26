// facade-kv system worker entry: vendored KVNamespace entrypoint plus the
// of props → identity-header adapter (see props.ts). This OF subclass also
// adds a bounded process-local read cache for explicit `cacheTtl` reads; it is
// not the distributed Cloudflare edge cache.
import type { KvEntry, KvReadOptions, SingleReadOperation } from "../third_party/open-compute/facade/kv/transport.js";
import { KVNamespace as VendoredKVNamespace, readSingle } from "../third_party/open-compute/facade/kv/transport.js";
import { envWithBackend } from "./props.js";

interface CacheEntry {
  deadline: number;
  entry: KvEntry<unknown>;
}

interface PendingReadState {
  generation: number;
  pending: number;
}

const MAX_CACHE_ENTRIES = 4096;
const cache = new Map<string, CacheEntry>();
const pendingReads = new Map<string, PendingReadState>();
const CACHED_OPERATIONS: readonly SingleReadOperation[] = [
  "get",
  "get-with-metadata",
];
const CACHED_TYPES = ["text", "json", "arrayBuffer"] as const;

function cacheKey(
  scope: string,
  operation: SingleReadOperation,
  type: string,
  key: string,
): string {
  return `${scope}\u0001${operation}\u0001${type}\u0001${key}`;
}

export class KVNamespace extends VendoredKVNamespace {
  readonly #scope: string;

  constructor(ctx: { props?: unknown }, env: unknown) {
    super(ctx, envWithBackend(env, ctx?.props));
    const p = (ctx?.props ?? {}) as { instanceId?: unknown; namespaceResourceId?: unknown };
    this.#scope = `${String(p.instanceId ?? "")}\u0000${String(p.namespaceResourceId ?? "")}`;
  }

  protected override async [readSingle](
    operation: SingleReadOperation,
    key: string,
    options: KvReadOptions,
  ): Promise<KvEntry<unknown>> {
    const { type, cacheTtl } = options;
    if (cacheTtl === undefined || type === "stream" || !this.ctx.props.permissions.read) {
      return super[readSingle](operation, key, options);
    }

    const keyCacheKey = cacheKey(this.#scope, operation, type, key);
    const cached = cache.get(keyCacheKey);
    if (cached !== undefined) {
      cache.delete(keyCacheKey);
      if (Date.now() < cached.deadline) {
        cache.set(keyCacheKey, cached);
        return structuredClone(cached.entry);
      }
    }

    // Remember which write generation this read started under so a delayed
    // response cannot repopulate the cache after a successful write. The
    // entry exists only while at least one read is in flight for the key.
    const stateKey = `${this.#scope}\u0001${key}`;
    let state = pendingReads.get(stateKey);
    if (state === undefined) {
      state = { generation: 0, pending: 0 };
      pendingReads.set(stateKey, state);
    }
    state.pending++;
    const generation = state.generation;
    try {
      const entry = await super[readSingle](operation, key, options);
      const now = Date.now();
      if (entry.expiration !== null && entry.expiration <= now) {
        return { value: null, metadata: null, expiration: null };
      }
      if (entry.value !== null && state.generation === generation) {
        const deadline = Math.min(now + cacheTtl * 1000, entry.expiration ?? Infinity);
        if (cache.size >= MAX_CACHE_ENTRIES) {
          const oldest = cache.keys().next();
          if (!oldest.done) cache.delete(oldest.value);
        }
        cache.set(keyCacheKey, { deadline, entry: structuredClone(entry) });
      }
      return entry;
    } finally {
      state.pending--;
      if (state.pending === 0) pendingReads.delete(stateKey);
    }
  }

  async put(key: string, value: unknown, options?: unknown): Promise<void> {
    await super.put(key, value, options as never);
    this.#invalidate(key);
  }

  async delete(key: string): Promise<void> {
    await super.delete(key);
    this.#invalidate(key);
  }

  #invalidate(key: string): void {
    for (const operation of CACHED_OPERATIONS) {
      for (const type of CACHED_TYPES) {
        cache.delete(cacheKey(this.#scope, operation, type, key));
      }
    }
    const state = pendingReads.get(`${this.#scope}\u0001${key}`);
    if (state !== undefined) state.generation++;
  }
}
export default KVNamespace;
