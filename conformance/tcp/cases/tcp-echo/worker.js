// Streams every chunk straight back. pipeTo closes the write side once the
// client's FIN ends the readable, so the client sees EOF after its own.
export default {
  fetch() {
    return new Response("tcp-echo");
  },
  async connect(socket) {
    await socket.readable.pipeTo(socket.writable);
  },
};
