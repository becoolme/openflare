import { WorkerEntrypoint } from "cloudflare:workers";

// A named entrypoint with a connect handler, reached through a service
// binding. The binding targets this Worker itself, so the case needs one
// project only.
export class Backend extends WorkerEntrypoint {
  async connect(socket) {
    const text = await new Response(socket.readable).text();
    const writer = socket.writable.getWriter();
    await writer.write(new TextEncoder().encode(`backend:${text}`));
    await writer.close();
  }
}

export default {
  fetch() {
    return new Response("tcp-service-handoff");
  },
  async connect(socket, env) {
    const upstream = env.BACKEND.connect("backend.internal:1");
    await Promise.all([
      socket.readable.pipeTo(upstream.writable),
      upstream.readable.pipeTo(socket.writable),
    ]);
  },
};
