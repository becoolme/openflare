// Replies only after the client's FIN: the read side has ended while the
// write side is still open, so a lost half-close would hang or drop the reply.
export default {
  fetch() {
    return new Response("tcp-half-close");
  },
  async connect(socket) {
    const text = await new Response(socket.readable).text();
    const writer = socket.writable.getWriter();
    await writer.write(new TextEncoder().encode(`len=${text.length}:${text}`));
    await writer.close();
  },
};
