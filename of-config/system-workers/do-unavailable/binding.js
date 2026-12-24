// Stand-in for a Durable Object namespace binding whose class this
// generation launched without (of-config `do_unavailable`). Every id
// helper works, so tenant code reaches the stub; every call on the stub
// rejects with a retryable error, the same shape a reset or overloaded
// Durable Object surfaces.
function unavailable(className) {
  const err = new Error(
    `Durable Object class ${className} is temporarily unavailable; retry later`,
  );
  err.retryable = true;
  err.overloaded = false;
  err.code = "do_class_unavailable";
  return err;
}

class UnavailableId {
  #hex;
  constructor(hex, name) {
    this.#hex = hex;
    if (name !== undefined) this.name = name;
  }
  toString() {
    return this.#hex;
  }
  equals(other) {
    return String(other) === this.#hex;
  }
}

function randomHex() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function makeStub(className, id) {
  const fail = () => Promise.reject(unavailable(className));
  return new Proxy(
    {},
    {
      get(_target, prop) {
        if (prop === "id") return id;
        if (prop === "name") return id.name;
        // Not a thenable: `await stub` must not call the rejecting stub.
        if (prop === "then" || typeof prop === "symbol") return undefined;
        return fail;
      },
    },
  );
}

class UnavailableNamespace {
  #className;
  constructor(className) {
    this.#className = className;
  }
  newUniqueId() {
    return new UnavailableId(randomHex());
  }
  idFromName(name) {
    return new UnavailableId(randomHex(), String(name));
  }
  idFromString(hex) {
    return new UnavailableId(String(hex));
  }
  get(id) {
    return makeStub(this.#className, id);
  }
  getByName(name) {
    return makeStub(this.#className, this.idFromName(name));
  }
  getExisting(id) {
    return makeStub(this.#className, id);
  }
  jurisdiction() {
    return this;
  }
}

export default function makeBinding(env) {
  return new UnavailableNamespace(String(env.className));
}
