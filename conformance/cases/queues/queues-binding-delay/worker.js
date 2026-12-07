const DDL =
  "CREATE TABLE IF NOT EXISTS deliveries (id INTEGER PRIMARY KEY AUTOINCREMENT, info TEXT)";

async function send(env, binding, body, options = {}) {
  try {
    await env[binding].send(body, { contentType: "text", ...options });
    return { threw: false };
  } catch (e) {
    return { threw: true, message: String(e?.message ?? e) };
  }
}

async function observed(env) {
  await env.DB.exec(DDL);
  const rows = await env.DB.prepare("SELECT info FROM deliveries ORDER BY id").all();
  const seen = new Map();
  for (const row of rows.results) {
    for (const message of JSON.parse(row.info).messages ?? []) {
      if (typeof message.lagSeconds === "number") seen.set(message.body, message.lagSeconds);
    }
  }
  const inherited = seen.get("binding-inherited");
  const explicitZero = seen.get("binding-explicit-zero");
  const explicitOne = seen.get("binding-explicit-one");
  const fallback = seen.get("binding-fallback");
  return {
    inherited,
    explicitZero,
    explicitOne,
    fallback,
    inheritedFound: typeof inherited === "number",
    explicitZeroFound: typeof explicitZero === "number",
    explicitOneFound: typeof explicitOne === "number",
    fallbackFound: typeof fallback === "number",
    // All four probes share one consumer cadence. Comparing lags keeps the
    // assertion meaningful even when the dispatcher adds the same baseline
    // latency to every message.
    bindingDelayInherited: typeof inherited === "number" && inherited >= 4,
    explicitZeroWins:
      typeof inherited === "number" &&
      typeof explicitZero === "number" &&
      inherited - explicitZero >= 3,
    explicitOneWins:
      typeof inherited === "number" &&
      typeof explicitOne === "number" &&
      inherited - explicitOne >= 2,
    fallbackIsImmediate:
      typeof inherited === "number" &&
      typeof fallback === "number" &&
      inherited - fallback >= 3,
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const j = (value) => Response.json(value);
    try {
      if (url.pathname === "/reset") {
        await env.DB.exec("DROP TABLE IF EXISTS deliveries");
        return j({ ok: true });
      }
      if (url.pathname === "/send-inherited") {
        return j(await send(env, "Q", "binding-inherited"));
      }
      if (url.pathname === "/send-explicit-zero") {
        return j(await send(env, "Q", "binding-explicit-zero", { delaySeconds: 0 }));
      }
      if (url.pathname === "/send-explicit-one") {
        return j(await send(env, "Q", "binding-explicit-one", { delaySeconds: 1 }));
      }
      if (url.pathname === "/send-fallback") {
        return j(await send(env, "QNODEFAULT", "binding-fallback"));
      }
      if (url.pathname === "/observed") {
        return j(await observed(env));
      }
      return new Response("nf", { status: 404 });
    } catch (error) {
      return j({ error: String(error?.message ?? error) });
    }
  },

  async queue(batch, env) {
    await env.DB.exec(DDL);
    const info = {
      messages: batch.messages.map((message) => ({
        body: message.body,
        lagSeconds:
          message.timestamp instanceof Date
            ? Math.round((Date.now() - message.timestamp.getTime()) / 1000)
            : null,
      })),
    };
    await env.DB.prepare("INSERT INTO deliveries (info) VALUES (?)")
      .bind(JSON.stringify(info))
      .run();
    batch.ackAll();
  },
};
