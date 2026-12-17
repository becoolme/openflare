// Workload shared by every benchmark target.
//
// All targets serve the same source file so the JavaScript execution time is
// comparable. The bindings are only exercised on paths that opt into them:
// `/plain` touches no binding, `/kv` does one KV read, `/d1` does one indexed
// D1 read. `POST /seed` (or `GET /seed`) creates the one row each binding
// scenario reads, so the measured path never writes.

const BODY = "openflare-bench-ok\n";
const KV_KEY = "bench-key";
const D1_SQL_CREATE =
  "CREATE TABLE IF NOT EXISTS bench (id INTEGER PRIMARY KEY CHECK (id = 1), v TEXT NOT NULL)";
const D1_SQL_SEED =
  "INSERT INTO bench (id, v) VALUES (1, 'openflare-bench-ok') ON CONFLICT(id) DO UPDATE SET v = excluded.v";
const D1_SQL_READ = "SELECT v FROM bench WHERE id = 1";

function text(body) {
  return new Response(body, {
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/seed") {
      const seeded = [];
      if (env.CACHE !== undefined) {
        await env.CACHE.put(KV_KEY, "openflare-bench-ok");
        seeded.push("kv");
      }
      if (env.DB !== undefined) {
        await env.DB.exec(D1_SQL_CREATE);
        await env.DB.prepare(D1_SQL_SEED).run();
        seeded.push("d1");
      }
      return text(`seeded:${seeded.join(",")}\n`);
    }

    if (url.pathname === "/plain") {
      return text(BODY);
    }

    if (url.pathname === "/kv") {
      if (env.CACHE === undefined) return text("kv binding missing\n");
      const value = await env.CACHE.get(KV_KEY);
      return text(value === null ? "kv missing\n" : `${value}\n`);
    }

    if (url.pathname === "/d1") {
      if (env.DB === undefined) return text("d1 binding missing\n");
      const row = await env.DB.prepare(D1_SQL_READ).first();
      return text(row === null ? "d1 missing\n" : `${row.v}\n`);
    }

    return new Response("not found\n", { status: 404 });
  },
};
