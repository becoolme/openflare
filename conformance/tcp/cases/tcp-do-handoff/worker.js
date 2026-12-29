import { DurableObject } from "cloudflare:workers";

// The Durable Object's own connect handler answers. Inbound sockets are not
// passed to the stub: `stub.connect(address)` opens a socket to the object
// and the Worker pipes both directions.
export class Room extends DurableObject {
  async connect(socket) {
    const text = await new Response(socket.readable).text();
    const writer = socket.writable.getWriter();
    await writer.write(new TextEncoder().encode(`room:${text}`));
    await writer.close();
  }
}

export default {
  fetch() {
    return new Response("tcp-do-handoff");
  },
  async connect(socket, env) {
    const stub = env.ROOM.get(env.ROOM.idFromName("lobby"));
    const upstream = stub.connect("room.internal:1");
    await Promise.all([
      socket.readable.pipeTo(upstream.writable),
      upstream.readable.pipeTo(socket.writable),
    ]);
  },
};
