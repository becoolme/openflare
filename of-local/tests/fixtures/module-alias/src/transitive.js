import { value } from "./helper.js";

export default {
  fetch() {
    return new Response(value);
  },
};
