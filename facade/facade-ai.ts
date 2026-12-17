// facade-ai system worker — inner `fetcher` of the
// `cloudflare-internal:ai-api` wrapped binding. Receives the shim's
// inference calls (`POST /run`, `POST /ai-gateway/run`,
// `GET /ai-api/models/search`), injects signed props identity, and
// forwards to the provider's ai route (facade-ai → provider →
// configured upstream adapter).
//
// Unlike the other facades the response is NOT drained: inference
// answers can be `text/event-stream` bodies that flow token by token —
// the facade returns the provider response verbatim so streaming
// reaches the tenant as it is generated.
//
// Trust boundary (T37 precedent): every inbound `x-of-`/
// `x-open-compute-*` header is user-controlled and MUST be stripped;
// identity comes only from host-injected ctx.props.
import { WorkerEntrypoint } from "cloudflare:workers";
import {
  resourceProps,
  wrapBindingBackend,
} from "./props.js";
import {
  AI_PROVIDER_PREFIX,
  AI_POST_ROUTES,
  AI_GET_ROUTES,
  AI_STRIP_HEADER_PREFIX,
  OPEN_COMPUTE_PREFIX,
  AI_BODY_MAX_BYTES,
  AI_DRAIN_MAX_BYTES,
  AI_BACKEND_TIMEOUT_MS,
} from "./ai-wire.js";
import { drainToBuffer } from "./queue-wire.js";
import {
  BACKEND_TIMEOUT,
  backendCallWithTimeout,
} from "./deadline.js";

/** AI error surface: non-200 `{errors: [{code, message}]}` — the
 * shape the upstream shim's `_parseError` raises as
 * `InferenceUpstreamError` in the tenant. */
function aiError(code: number, message: string, status: number): Response {
  return new Response(JSON.stringify({ errors: [{ code, message }] }), {
    status,
    headers: { "content-type": "application/json" },
  });
}

interface FetchLike {
  fetch(input: unknown, init?: { headers?: unknown; [key: string]: unknown }): unknown;
}

export class AiFacade extends WorkerEntrypoint {
  async fetch(request: Request): Promise<Response> {
    try {
      const props = resourceProps(this.ctx.props);
      const backend = wrapBindingBackend(
        (this.env as { BINDING_BACKEND?: FetchLike }).BINDING_BACKEND,
        this.ctx.props,
      );
      const url = new URL(request.url);
      if (request.headers.get("upgrade") === "websocket") {
        return aiError(5002, "ai websocket inference is not supported", 400);
      }
      const postOp = AI_POST_ROUTES[url.pathname];
      const getOp = AI_GET_ROUTES[url.pathname];
      const op = request.method === "POST" ? postOp : request.method === "GET" ? getOp : null;
      if (!op) {
        return aiError(5002, "unsupported ai route", 404);
      }
      // READ-BEFORE-RETURN (T37r2): drain the inbound body bounded
      // before any return — inference posts are small JSON.
      let body: ArrayBuffer | null = null;
      if (request.method === "POST") {
        const drained = await drainToBuffer(
          request.body,
          AI_BODY_MAX_BYTES,
          AI_DRAIN_MAX_BYTES,
        );
        if (!drained.ok) {
          return aiError(5001, "ai request body too large", 413);
        }
        body = drained.body;
      }
      const headers = new Headers(request.headers);
      for (const key of [...headers.keys()]) {
        const k = key.toLowerCase();
        if (k.startsWith(AI_STRIP_HEADER_PREFIX) || k.startsWith(OPEN_COMPUTE_PREFIX)) {
          headers.delete(key);
        }
      }
      headers.set("x-open-compute-request-id", crypto.randomUUID());
      const target = new URL(
        `${AI_PROVIDER_PREFIX}${props.bindingId}/${op}${url.search}`,
        request.url,
      ).href;
      const resp = await backendCallWithTimeout(
        backend,
        target,
        { method: request.method, headers, body, redirect: "manual" },
        AI_BACKEND_TIMEOUT_MS,
      );
      if (resp === BACKEND_TIMEOUT) {
        return aiError(5004, "ai backend timeout", 504);
      }
      if (resp instanceof Error) {
        return aiError(5003, "ai backend error", 502);
      }
      return resp;
    } catch {
      return aiError(5003, "ai facade error", 500);
    }
  }
}

export default AiFacade;
