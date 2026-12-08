# Workers AI (`ai`)

`env.<binding>` is the Cloudflare Workers AI binding: `run(model, inputs,
options?)` runs one inference and resolves the CF response shape —
`{response}` for chat-style text generation, `{shape, data}` for
embeddings — or a streaming body when `stream: true`. Inference is not
self-hosted: the cell relays each call to the operator-configured
upstream provider (Cloudflare AI Gateway, OpenRouter, OpenAI, or any
OpenAI-compatible API), translating between the CF inference surface
and the upstream's OpenAI-compatible wire.

**Status: Partial** — chat-style text generation (streaming and
non-streaming) and embeddings are implemented end to end. Which
upstream serves a model is **cell configuration**, never part of a
deploy: a worker cannot redirect or rekey inference from its wrangler
file. Differences from Cloudflare are listed under *Known
differences*.

## Wrangler configuration

```toml
[ai]
binding = "AI"
```

`binding` is required; `remote` is a CF local-dev knob accepted and
ignored (inference always relays to the cell's configured upstream —
there is no remote/local split). Every other key fails closed.

Native `of.toml` equivalent — binding names only, no resource
reference:

```toml
[bindings]
ai = ["AI"]
```

## Control-plane deploy

`of deploy` against a control plane translates the normalized `[ai]`
table into a plane `AI` binding whose `resourceId` is the constant
sentinel `ai` — like `images`/`browser`, the binding is a pure
capability: it points at no deploy-time resource because the upstream
provider, model map and credentials are operator-level cell
configuration. Admission requires the cell's `ai` capability bit.

The bit is operator opt-in: set `ai = true` in `cell-controller.toml`
only when the of-provider serving the same cell has a working `[ai]`
upstream adapter. The facade chain ships in the current runtime, but an
admitted worker whose provider has no `[ai]` configuration would render
and then fail every inference call closed; the capability exists to keep
that state unschedulable.

## Using it

```js
export default {
  async fetch(req, env) {
    // Non-streaming chat — resolves {response: "..."}:
    const out = await env.AI.run("@cf/meta/llama-3.1-8b-instruct", {
      messages: [
        { role: "system", content: "You are terse." },
        { role: "user", content: "Say hi" },
      ],
    });

    // Streaming — the body is the CF SSE stream
    // (`data: {"response":"chunk"}` lines, `data: [DONE]` end):
    const stream = await env.AI.run("@cf/meta/llama-3.1-8b-instruct", {
      messages: [{ role: "user", content: "Count to ten" }],
      stream: true,
    });

    // Embeddings — resolves {shape: [n, dims], data: [[...floats]]}:
    const emb = await env.AI.run("@cf/baai/bge-base-en-v1.5", {
      text: ["hello", "world"],
    });

    return Response.json(out);
  },
};
```

`env.AI` also carries the catalog helper (`models()`); the catalog
answers the operator's configured model map.

## Behaviour notes

The facade posts the shim's `{inputs, options}` envelope (model id in
the `cf-consn-model-id` header) to the provider unchanged. The adapter
then:

- chat tasks → OpenAI `POST /chat/completions` (`messages`,
  `max_tokens`, `temperature`, `top_p`, `frequency_penalty`,
  `presence_penalty`, `seed`, `stop` map through; `stream: true` adds
  `stream_options.include_usage` when enabled);
- embeddings tasks (`{text}` input) → OpenAI `POST /embeddings`;
- non-streaming answers translate back to CF shape —
  `{response, usage?, tool_calls?}` for chat, `{shape, data}` for
  embeddings;
- streaming answers are **never buffered**: upstream SSE chunks are
  transformed event by event into CF `data: {"response":"..."}` lines
  as they arrive, `data: [DONE]` terminates the stream, and a stalled
  upstream read ends the stream under `sse_idle_timeout_ms` instead of
  pinning the tenant slot.

## Limits

- one inference call body is capped at 8 MiB (prompt-sized JSON;
  larger posts fail typed before authorization);
- `timeout_ms` (default 60 s) bounds a buffered upstream exchange —
  time-to-response-headers plus the body read — so an upstream that
  sends headers and then stalls fails with a typed 504 instead of
  holding dispatch permits; `sse_idle_timeout_ms` (default 30 s)
  bounds any single stalled read on a streaming body;
- the facade adds its own bounded call deadline just above the
  provider timeout, so a wedged adapter surfaces as a typed timeout
  rather than a hanging tenant call.

## Where it runs

The binding renders as a workerd `wrapped` binding over
`cloudflare-internal:ai-api` whose inner `fetcher` service binding
points at the `facade-ai` system worker (`of-config/src/capnp.rs`,
`facade/facade-ai.ts`). Signed props carry `bindingId` =
`{workerId}~{name}` and the CF access grant (`read` = inference
permission); like send-email there is no resource id — the binding
name alone is the resource key because upstream choice and credentials
are cell configuration.

The facade drains the request body bounded, strips user-controllable
`x-of-*` / `x-open-compute-*` headers, mints the provider request id,
and forwards to `/internal/bindings/v1/ai/<bindingId>/<op>` on the
provider socket — the same `BINDING_BACKEND` channel as d1/queue/k2.
Unlike the other facades the response is **not** drained: inference
answers can be `text/event-stream` bodies that flow token by token,
so the facade returns the provider response verbatim and streaming
reaches the tenant as it is generated.

## Backends

`of-provider`'s `ai` route validates identity and permissions, maps
the model id through the operator's `[ai.models]` table, then hands
off to the upstream adapter selected by `[ai] backend` in provider
config:

| `backend` | Behaviour |
|---|---|
| `log` | Dev adapter — echoes a canned response, never leaves the process |
| `openai` | OpenAI API; endpoint defaults to `https://api.openai.com/v1` |
| `openrouter` | OpenRouter; endpoint defaults to `https://openrouter.ai/api/v1` |
| `cf-ai-gateway` | Cloudflare AI Gateway — `endpoint` required (e.g. `https://gateway.ai.cloudflare.com/v1/<account>/<gateway>/openai`) |
| `openai-compatible` | Any OpenAI-compatible server (vLLM, Ollama, …) — `endpoint` required; no auth header when `api_key_env` is unset (local inference servers) |

Secrets are always env-var **names**, never inline values. The
`[ai.models]` table maps CF catalog ids (or any alias) to upstream
model ids; unmapped ids pass through verbatim, and `*` is a catch-all
— so an upstream that already understands `@cf/`-style names needs no
table at all. Absent `[ai]` config → the route fails closed (503) —
an authorized inference call is never silently dropped.

## Unsupported keys and error shape

- `[ai]` accepts `binding` and `remote` only — anything else →
  `OF_CONFIG_UNSUPPORTED_FIELD` (`ai.<key>`).
- Missing/non-string `binding` or non-boolean `remote` →
  `OF_CONFIG_INVALID`.
- Runtime errors match the upstream shim shape — non-200
  `{errors: [{code, message}]}`, raised in the tenant as
  `InferenceUpstreamError` — with OF codes `5001` (validation or
  permission), `5002` (unsupported route or surface: raw-input
  overloads, WebSocket inference, unknown paths), `5003` (upstream or
  adapter failure), `5004` (backend timeout).

## Examples and tests

- `facade/facade-ai.ts` + `facade/ai-wire.ts` — route table, header
  strip + request-id mint, unbuffered SSE pass-through.
- `facade/test/ai.test.mjs` — facade suite: signed identity headers,
  forgery strip, route mapping, typed errors, streaming pass-through.
- `of-provider/src/ai.rs` — task detection, model mapping, the four
  upstream adapters, CF↔OpenAI translation, SSE transform.
- `of-local/src/project_cfg.rs` — `[ai]` normalize (table keys
  `binding`, `remote`).
- `of-local/tests/ai_binding.rs` — wrangler regression: `[ai]` checks,
  builds, deploys (jsonc + toml), `remote` accepted and ignored,
  unknown keys fail closed.

## Known differences from Cloudflare

- Task coverage is chat + embeddings. Vision/audio/moderation inputs
  and the finetune surfaces fail closed with a typed validation error
  rather than guessing an upstream mapping.
- `run` raw-input overloads (`ReadableStream` inputs, the
  `?userInputs=` form) and WebSocket inference sessions are rejected
  (typed `{errors:[{code:5002}]}`, non-200).
- `include_usage` injects `stream_options.include_usage` on streaming
  chat so a final usage chunk survives translation; disable it for
  upstreams that reject unknown keys.
- Catalog search (`models()`) answers the operator's configured model
  map, not the Cloudflare catalog.
