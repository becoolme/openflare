// Shared typed wire between `facade-ai` (the ai wrapped binding's
// inner `fetcher` service) and the provider's ai route — BOTH sides
// import these constants so the contract cannot silently fork (same
// discipline as vectorize-wire.ts / email-wire.ts).
// Provider mirror: of-provider::server::parse_ai_path.
//
// The upstream `cloudflare-internal:ai-api` shim posts:
//   POST /run?version=3            body {inputs, options}
//   POST /ai-gateway/run?version=3 (same handling upstream-side)
//   GET  /ai-api/models/search     catalog probe
// The response is the CF inference surface verbatim — JSON or
// `text/event-stream` — and is NEVER drained or buffered by the
// facade: streaming answers flow through token by token.

export const AI_PROVIDER_PREFIX = "/internal/bindings/v1/ai/";

/// Ops the facade accepts, keyed by the shim path they arrive on.
/// Values are the provider op leaf.
export const AI_POST_ROUTES: Record<string, string> = {
  "/run": "run",
  "/ai-gateway/run": "run",
};
export const AI_GET_ROUTES: Record<string, string> = {
  "/ai-api/models/search": "models",
};

/// Inbound body cap for one run call (mirrors provider
/// AI_MAX_BODY_BYTES). LLM prompts are text; 8MiB covers every
/// realistic context window as JSON.
export const AI_BODY_MAX_BYTES = 8 * 1024 * 1024;
/// Garbage-stream bound for the drain-before-return invariant.
export const AI_DRAIN_MAX_BYTES = AI_BODY_MAX_BYTES * 2;

/// facade -> provider call deadline (ms). Bounds time-to-headers only
/// (a streaming body is not covered); the provider's own upstream
/// headers timeout defaults to 60s, so the facade bound sits just
/// above it — a wedged adapter still surfaces as a typed error.
export const AI_BACKEND_TIMEOUT_MS = 75_000;

/// Trusted-context prefixes that must never ride into the provider —
/// inbound copies are user-controlled forgery (T34d).
export const AI_STRIP_HEADER_PREFIX = "x-of-";
export const OPEN_COMPUTE_PREFIX = "x-open-compute-";
