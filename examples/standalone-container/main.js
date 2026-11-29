import { DurableObject } from "cloudflare:workers";

// The same startAndWaitForPort shape as the CF Containers examples: start is
// asynchronous, so the DO polls the TCP port until the container is ready.
async function startAndWaitForPort(container, port, timeoutMs = 15000) {
  if (!container.running) {
    container.start();
  }
  const deadline = Date.now() + timeoutMs;
  let lastError;
  while (Date.now() < deadline) {
    try {
      return await container.getTcpPort(port).fetch("http://container/");
    } catch (error) {
      lastError = error;
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }
  throw lastError ?? new Error("container port did not become ready");
}

export class ContainerActor extends DurableObject {
  async fetch() {
    const response = await startAndWaitForPort(this.ctx.container, 80);
    if (!this.monitorStarted) {
      this.monitorStarted = true;
      this.ctx.waitUntil(this.ctx.container.monitor().catch(() => {}));
    }
    const body = await response.text();
    return Response.json({
      status: response.status,
      nginx: body.includes("Welcome to nginx"),
    });
  }
}

export default {
  async fetch(request, env) {
    const stub = env.CONTAINER_ACTOR.get(env.CONTAINER_ACTOR.idFromName("one"));
    return stub.fetch(request);
  },
};
