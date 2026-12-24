import { value } from "demo-wrapper";

export default {
  fetch() {
    return new Response(value);
  },
};
