// Example worker for @openflare/test-server (examples/test-server).
//   GET /       -> JSON { greeting } from the GREETING var
//   GET /kv     -> increments the "count" KV key, returns the new value
//   GET /log    -> console.log("hello from worker"), returns "logged"

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/kv") {
      const before = await env.KV.get("count");
      const next = String(Number(before ?? "0") + 1);
      await env.KV.put("count", next);
      return new Response(next);
    }
    if (url.pathname === "/log") {
      console.log("hello from worker");
      return new Response("logged");
    }
    return Response.json({ greeting: env.GREETING ?? null });
  },
};
