// K2 producer probe. send() resolves to the CF K2 result envelope: on
// success there is no `error` field; failures come back non-throwing as
// {error:{code,message,retryable}} (or, defensively, as a throw the probe
// also reports). The probe normalizes both into {ok, errorCode}.
const enc = new TextEncoder();

async function send(env, records) {
  try {
    const result = await env.EVENTS.send(records);
    return {
      ok: !result?.error,
      errorCode: result?.error?.code ?? null,
      threw: false,
    };
  } catch (e) {
    return { ok: false, errorCode: String(e?.code ?? e?.message ?? e), threw: true };
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const j = (v) => Response.json(v);
    try {
      if (url.pathname === "/send") {
        // CF K2 record: content ≤1MiB bytes, headers map<string,string>.
        const r = await send(env, [
          {
            content: enc.encode(JSON.stringify({ t: "hello" })),
            headers: { "event-type": "order.created" },
          },
        ]);
        return j({ ok: r.ok, hasError: Boolean(r.errorCode), threw: r.threw });
      }
      if (url.pathname === "/send-batch") {
        const r = await send(env, [
          { content: enc.encode("m1") },
          { content: enc.encode("m2"), headers: { seq: "2" } },
        ]);
        return j({ ok: r.ok, hasError: Boolean(r.errorCode), threw: r.threw });
      }
      if (url.pathname === "/send-err") {
        // Over the 1,000,000-byte per-record ceiling: the binding must
        // refuse (error result or throw), never silently accept.
        const r = await send(env, [{ content: new Uint8Array(1_000_001) }]);
        return j({ refused: !r.ok, ok: r.ok });
      }
      return j({ unknown: true }, { status: 404 });
    } catch (e) {
      return j({ threw: true, message: String(e?.message ?? e) }, { status: 200 });
    }
  },
};
