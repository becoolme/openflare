import { KVNamespace as VendoredKVNamespace, readSingle } from "../third_party/open-compute/facade/kv/transport.js";
import { envWithBackend } from "./props.js";
const MAX_CACHE_ENTRIES = 4096;
const cache = new Map();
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
        const cacheKey = `${this.#scope}\u0001${operation}\u0001${type}\u0001${key}`;
        const cached = cache.get(cacheKey);
        if (cached !== undefined) {
            cache.delete(cacheKey);
            if (Date.now() < cached.deadline) {
                cache.set(cacheKey, cached);
                return structuredClone(cached.entry);
            }
        }
        const entry = await super[readSingle](operation, key, options);
        const now = Date.now();
        if (entry.expiration !== null && entry.expiration <= now) {
            return {
                value: null,
                metadata: null,
                expiration: null
            };
        }
        if (entry.value !== null) {
            const deadline = Math.min(now + cacheTtl * 1000, entry.expiration ?? Infinity);
            if (cache.size >= MAX_CACHE_ENTRIES) {
                const oldest = cache.keys().next();
                if (!oldest.done) cache.delete(oldest.value);
            }
            cache.set(cacheKey, {
                deadline,
                entry: structuredClone(entry)
            });
        }
        return entry;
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
        const prefix = `${this.#scope}\u0001`;
        for (const cacheKey of cache.keys()){
            if (cacheKey.startsWith(prefix) && cacheKey.endsWith(`\u0001${key}`)) cache.delete(cacheKey);
        }
    }
}
export default KVNamespace;
