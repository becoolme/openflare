import { WorkerEntrypoint } from "cloudflare:workers";
import { bindingError } from "../third_party/open-compute/facade/loader/shared.js";
import { backendCallWithTimeout, BACKEND_TIMEOUT } from "./deadline.js";
import { resourceProps, wrapBindingBackend } from "./props.js";
import { evaluateTarget, hostKey, parseEgressPolicy } from "./egress/policy.js";
import { POLICY_BINDING } from "./egress/shared.js";
const MTLS_PROVIDER_PREFIX = "/internal/bindings/v1/mtls/";
const HOP_BY_HOP = new Set([
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length"
]);
const INTERNAL_PREFIXES = [
    "x-of-",
    "x-open-compute-"
];
const MAX_HEADERS_BYTES = 16 * 1024;
const MAX_HEADER_COUNT = 128;
const BACKEND_SLACK_MS = 5_000;
const MIN_TIMEOUT_MS = 1;
const MAX_TIMEOUT_MS = 120_000;
const FORBIDDEN_METHODS = new Set([
    "CONNECT",
    "TRACE",
    "TRACK"
]);
const METHOD_TOKEN_CHARS = new Set("!#$%&'*+-.^_`|~0123456789");
for(let i = 0; i < 26; i++){
    METHOD_TOKEN_CHARS.add(String.fromCharCode(97 + i));
    METHOD_TOKEN_CHARS.add(String.fromCharCode(65 + i));
}
function isMethodToken(method) {
    if (method.length === 0 || method.length > 64) return false;
    for (const c of method){
        if (!METHOD_TOKEN_CHARS.has(c)) return false;
    }
    return true;
}
function denied(code, detail) {
    return new Response(JSON.stringify({
        error: "EGRESS_DENIED",
        code,
        ...detail === undefined ? {} : {
            detail
        }
    }), {
        status: 403,
        headers: {
            "content-type": "application/json",
            "cache-control": "no-store"
        }
    });
}
function connectionTokens(headers) {
    const tokens = new Set();
    headers.forEach((value, key)=>{
        if (key.toLowerCase() !== "connection") return;
        for (const part of value.split(",")){
            const token = part.trim().toLowerCase();
            if (token.length > 0) tokens.add(token);
        }
    });
    return tokens;
}
function upstreamHeaders(headers) {
    const nominated = connectionTokens(headers);
    const out = new Headers();
    let count = 0;
    let bytes = 0;
    headers.forEach((value, key)=>{
        const lower = key.toLowerCase();
        if (HOP_BY_HOP.has(lower) || nominated.has(lower)) return;
        if (INTERNAL_PREFIXES.some((p)=>lower.startsWith(p))) return;
        count += 1;
        bytes += key.length + value.length;
        out.append(key, value);
    });
    if (count > MAX_HEADER_COUNT || bytes > MAX_HEADERS_BYTES) {
        throw bindingError("BINDING_LIMIT_EXCEEDED");
    }
    return out;
}
function downstreamHeaders(headers) {
    const nominated = connectionTokens(headers);
    const out = new Headers();
    headers.forEach((value, key)=>{
        const lower = key.toLowerCase();
        if (HOP_BY_HOP.has(lower) || nominated.has(lower)) return;
        if (INTERNAL_PREFIXES.some((p)=>lower.startsWith(p))) return;
        out.append(key, value);
    });
    return out;
}
export class MtlsCertificate extends WorkerEntrypoint {
    #props;
    #backend;
    #policy;
    constructor(ctx, env){
        super(ctx, env);
        this.#props = resourceProps(ctx?.props);
        this.#backend = wrapBindingBackend(env?.BINDING_BACKEND, ctx?.props);
        const raw = env?.[POLICY_BINDING];
        this.#policy = parseEgressPolicy(raw);
    }
    async fetch(input, init) {
        const source = input instanceof Request ? input : null;
        let rawUrl;
        try {
            rawUrl = source !== null ? source.url : new URL(String(input)).href;
        } catch  {
            throw bindingError("MTLS_URL_INVALID");
        }
        const method = String(init?.method ?? source?.method ?? "GET").toUpperCase();
        if (!isMethodToken(method) || FORBIDDEN_METHODS.has(method)) {
            throw bindingError("MTLS_METHOD_INVALID");
        }
        const headers = new Headers(source?.headers);
        if (init?.headers !== undefined) {
            const override = new Headers(init.headers);
            override.forEach((value, key)=>headers.set(key, value));
        }
        const body = init?.body !== undefined ? init.body : source?.body ?? null;
        if ((method === "GET" || method === "HEAD") && body !== null && body !== undefined) {
            throw bindingError("MTLS_BODY_NOT_ALLOWED");
        }
        const decision = evaluateTarget(rawUrl, this.#policy);
        if (!decision.allow) return denied(decision.code, decision.detail);
        let allowNonPublic = false;
        if (this.#policy !== null && this.#policy.allow.length > 0) {
            try {
                const url = new URL(rawUrl);
                const port = url.port === "" ? url.protocol === "http:" ? 80 : 443 : Number(url.port);
                const key = hostKey(url.hostname);
                allowNonPublic = key !== null && this.#policy.allow.some((e)=>e.key === key && e.port === port);
            } catch  {
                allowNonPublic = false;
            }
        }
        const timeoutMs = Math.min(Math.max(this.#policy?.requestTimeoutMs ?? 30_000, MIN_TIMEOUT_MS), MAX_TIMEOUT_MS);
        const target = new URL(`${MTLS_PROVIDER_PREFIX}${this.#props.bindingId}/fetch`, "http://mtls.internal").href;
        const forward = upstreamHeaders(headers);
        forward.set("x-of-mtls-url", rawUrl);
        forward.set("x-of-mtls-method", method);
        forward.set("x-of-mtls-timeout-ms", String(timeoutMs));
        if (allowNonPublic) forward.set("x-of-mtls-allow-nonpublic", "1");
        forward.set("x-open-compute-request-id", crypto.randomUUID());
        const resp = await backendCallWithTimeout(this.#backend, target, {
            method: "POST",
            headers: forward,
            body: body ?? null
        }, timeoutMs + BACKEND_SLACK_MS);
        if (resp === BACKEND_TIMEOUT) throw bindingError("MTLS_UPSTREAM_TIMEOUT");
        if (resp instanceof Error) throw bindingError("BINDING_BACKEND_UNAVAILABLE");
        const errorCode = resp.headers.get("x-open-compute-error-code");
        if (errorCode !== null) throw bindingError(errorCode);
        if (resp.status === 101 || resp.status === 204 || resp.status === 304) {
            resp.body?.cancel().catch(()=>{});
            return new Response(null, {
                status: resp.status,
                statusText: resp.statusText,
                headers: downstreamHeaders(resp.headers)
            });
        }
        return new Response(resp.body, {
            status: resp.status,
            statusText: resp.statusText,
            headers: downstreamHeaders(resp.headers)
        });
    }
}
