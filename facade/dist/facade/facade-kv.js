import { KVNamespace as VendoredKVNamespace, readSingle } from "../third_party/open-compute/facade/kv/transport.js";
import { envWithBackend } from "./props.js";
const MAX_CACHE_ENTRIES = 4096;
const cache = new Map();
const pendingReads = new Map();
const CACHED_OPERATIONS = [
    "get",
    "get-with-metadata"
];
const CACHED_TYPES = [
    "text",
    "json",
    "arrayBuffer"
];
function cacheKey(scope, operation, type, key) {
    return `${scope}\u0001${operation}\u0001${type}\u0001${key}`;
}
export class KVNamespace extends VendoredKVNamespace {
    #scope;
    constructor(ctx, env){
        super(ctx, envWithBackend(env, ctx?.props));
        const p = ctx?.props ?? {};
        this.#scope = `${String(p.instanceId ?? "")}\u0000${String(p.namespaceResourceId ?? "")}`;
    }
    async [readSingle](operation, key, options) {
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
        const stateKey = `${this.#scope}\u0001${key}`;
        let state = pendingReads.get(stateKey);
        if (state === undefined) {
            state = {
                generation: 0,
                pending: 0
            };
            pendingReads.set(stateKey, state);
        }
        state.pending++;
        const generation = state.generation;
        try {
            const entry = await super[readSingle](operation, key, options);
            const now = Date.now();
            if (entry.expiration !== null && entry.expiration <= now) {
                return {
                    value: null,
                    metadata: null,
                    expiration: null
                };
            }
            if (entry.value !== null && state.generation === generation) {
                const deadline = Math.min(now + cacheTtl * 1000, entry.expiration ?? Infinity);
                if (cache.size >= MAX_CACHE_ENTRIES) {
                    const oldest = cache.keys().next();
                    if (!oldest.done) cache.delete(oldest.value);
                }
                cache.set(keyCacheKey, {
                    deadline,
                    entry: structuredClone(entry)
                });
            }
            return entry;
        } finally{
            state.pending--;
            if (state.pending === 0) pendingReads.delete(stateKey);
        }
    }
    async put(key, value, options) {
        await super.put(key, value, options);
        this.#invalidate(key);
    }
    async delete(key) {
        await super.delete(key);
        this.#invalidate(key);
    }
    #invalidate(key) {
        for (const operation of CACHED_OPERATIONS){
            for (const type of CACHED_TYPES){
                cache.delete(cacheKey(this.#scope, operation, type, key));
            }
        }
        const state = pendingReads.get(`${this.#scope}\u0001${key}`);
        if (state !== undefined) state.generation++;
    }
}
export default KVNamespace;
