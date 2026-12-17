// Workers-safe stand-in for `wrangler`'s config helpers.
//
// The Wrangler package pulls in Node-only modules and is far too large to
// evaluate inside the config sandbox. A `wrangler.config.*` only needs
// `defineConfig` at evaluation time, which is an identity helper.
export function defineConfig(config) {
  return config;
}

export const unstable_defineConfig = defineConfig;
