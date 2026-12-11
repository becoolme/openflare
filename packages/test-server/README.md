# @openflare/test-server

Programmatic integration-test server that runs your Worker on the
real OpenFlare runtime, backed by `of dev --test`.

```js
import { createTestServer } from "@openflare/test-server";

const server = createTestServer({
  workers: [{ projectDir: "./my-worker" }],
});

await server.listen();
const res = await server.fetch("/hello");
await server.close();
```

`listen()` / `fetch()` / `reset()` (empty storage, via a wiped
state root and restart) / `close()`, captured worker logs
(`logs`, `waitForLog`), and ephemeral loopback ports with a fresh
temp state root per server.

Requires the `of` binary (`ofBin` option, `$OF_BIN`, or `of` on
PATH). Full documentation, the `of dev --test` ready-line
contract, and the migration table from the upstream test-server
APIs (including what is not supported yet) live in
`docs/testing.md` in the repository.
