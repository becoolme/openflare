import { WorkerEntrypoint } from "cloudflare:workers";
import { resourceProps, wrapBindingBackend } from "./props.js";
import { AI_PROVIDER_PREFIX, AI_POST_ROUTES, AI_GET_ROUTES, AI_STRIP_HEADER_PREFIX, OPEN_COMPUTE_PREFIX, AI_BODY_MAX_BYTES, AI_DRAIN_MAX_BYTES, AI_BACKEND_TIMEOUT_MS } from "./ai-wire.js";
import { drainToBuffer } from "./queue-wire.js";
import { BACKEND_TIMEOUT, backendCallWithTimeout } from "./deadline.js";
function aiError(code, message, status) {
    return new Response(JSON.stringify({
        errors: [
            {
                code,
                message
            }
        ]
    }), {
        status,
        headers: {
            "content-type": "application/json"
        }
    });
}
export class AiFacade extends WorkerEntrypoint {
    async fetch(request) {
        try {
            const props = resourceProps(this.ctx.props);
            const backend = wrapBindingBackend(this.env.BINDING_BACKEND, this.ctx.props);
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
            let body = null;
            if (request.method === "POST") {
                const drained = await drainToBuffer(request.body, AI_BODY_MAX_BYTES, AI_DRAIN_MAX_BYTES);
                if (!drained.ok) {
                    return aiError(5001, "ai request body too large", 413);
                }
                body = drained.body;
            }
            const headers = new Headers(request.headers);
            for (const key of [
                ...headers.keys()
            ]){
                const k = key.toLowerCase();
                if (k.startsWith(AI_STRIP_HEADER_PREFIX) || k.startsWith(OPEN_COMPUTE_PREFIX)) {
                    headers.delete(key);
                }
            }
            headers.set("x-open-compute-request-id", crypto.randomUUID());
            const target = new URL(`${AI_PROVIDER_PREFIX}${props.bindingId}/${op}${url.search}`, request.url).href;
            const resp = await backendCallWithTimeout(backend, target, {
                method: request.method,
                headers,
                body,
                redirect: "manual"
            }, AI_BACKEND_TIMEOUT_MS);
            if (resp === BACKEND_TIMEOUT) {
                return aiError(5004, "ai backend timeout", 504);
            }
            if (resp instanceof Error) {
                return aiError(5003, "ai backend error", 502);
            }
            return resp;
        } catch  {
            return aiError(5003, "ai facade error", 500);
        }
    }
}
export default AiFacade;
