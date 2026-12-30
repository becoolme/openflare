export default {
  async fetch(request, env) {
    if (new URL(request.url).pathname === "/typed") {
      return Response.json({
        number: env.CONFORMANCE_NUMBER,
        boolean: env.CONFORMANCE_BOOLEAN,
        object: env.CONFORMANCE_OBJECT,
      });
    }
    return Response.json({ value: env.CONFORMANCE_VALUE });
  },
};
