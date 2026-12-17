import assert from "node:assert/strict";
import test from "node:test";
import {
  checkoutName,
  classify,
  exitCode,
  installCommand,
  needsShortDir,
  statusMatches,
  validateDev,
} from "../real-projects-dev.mjs";
import { validateProjects } from "../run.mjs";

test("statusMatches: exact, class, bound, any-of", () => {
  assert.equal(statusMatches(200, 200), true);
  assert.equal(statusMatches(200, 201), false);
  assert.equal(statusMatches("2xx", 204), true);
  assert.equal(statusMatches("2xx", 302), false);
  assert.equal(statusMatches("<500", 404), true);
  assert.equal(statusMatches("<500", 500), false);
  assert.equal(statusMatches("<500", 0), false, "connection failure never passes");
  assert.equal(statusMatches([200, "3xx"], 301), true);
  assert.equal(statusMatches("ok", 200), false);
});

test("installCommand follows the lockfile", () => {
  assert.equal(installCommand(["package.json", "pnpm-lock.yaml"]), "pnpm install --frozen-lockfile --config.strict-dep-builds=false");
  assert.equal(installCommand(["package.json", "bun.lockb"]), "bun install --frozen-lockfile");
  assert.equal(installCommand(["package.json", "yarn.lock"]), "yarn install --frozen-lockfile");
  assert.equal(installCommand(["package.json", "package-lock.json"]), "npm ci --no-audit --no-fund");
  assert.equal(installCommand(["package.json"]), "npm install --no-audit --no-fund");
  assert.equal(installCommand(["worker.js"]), null);
});

test("classify + exitCode: only unexpected failures gate", () => {
  assert.equal(classify(true, "works"), "PASS");
  assert.equal(classify(false, "unknown"), "FAIL");
  assert.equal(classify(false, "fails"), "XFAIL");
  assert.equal(classify(true, "fails"), "XPASS");
  assert.equal(exitCode([{ verdict: "PASS" }, { verdict: "XFAIL" }, { verdict: "XPASS" }]), 0);
  assert.equal(exitCode([{ verdict: "PASS" }, { verdict: "FAIL" }]), 1);
});

test("checkoutName is filesystem-safe and commit-scoped", () => {
  assert.equal(
    checkoutName("https://github.com/cloudflare/templates", "dfdf14099a81a08cfe1ffc78f8463605670ae513"),
    "cloudflare__templates@dfdf14099a81",
  );
  assert.equal(checkoutName("https://github.com/a/b.git", null), "a__b@HEAD");
});

test("validateDev accepts the documented shape", () => {
  assert.deepEqual(validateDev(undefined), []);
  assert.deepEqual(
    validateDev({
      install: false,
      build: "npm run build",
      dir: "build/server",
      env: { A: "1" },
      ofArgs: ["--env", "prod"],
      readyTimeoutS: 60,
      checks: [{ path: "/", status: [200, "3xx"], bodyIncludes: "hi" }],
    }),
    [],
  );
});

test("validateDev rejects bad shapes", () => {
  const errs = validateDev({
    nope: 1,
    build: 3,
    dir: "../escape",
    readyTimeoutS: 0,
    env: { A: 1 },
    ofArgs: "--env",
    checks: [{ path: "x", status: "ok", extra: true }],
  });
  for (const want of ["nope", "build", "dir", "readyTimeoutS", "env", "ofArgs", "checks[0].path", "checks[0].status", "checks[0].extra"])
    assert.ok(errs.some((e) => e.includes(want)), `missing error for ${want}: ${errs.join("; ")}`);
  assert.equal(validateDev([]).length, 1);
  assert.ok(validateDev({ checks: [] })[0].includes("non-empty"));
});

test("validateProjects surfaces dev errors", () => {
  const v = validateProjects({
    schemaVersion: 1,
    projects: [
      { name: "a", repo: "https://github.com/a/b", commit: null, bindings: [], expect: "works", dev: { dir: "/abs" } },
    ],
  });
  assert.equal(v.ok, false);
  assert.ok(v.errors.some((e) => e.includes("projects[0].dev.dir")));
});

test("needsShortDir mirrors the AF_UNIX budget of `of dev`", () => {
  assert.equal(needsShortDir("/private/tmp/of-rp/abc123"), false);
  assert.equal(needsShortDir(`/Users/x/.cache/openflare/real-projects/src/cloudflare__templates@dfdf14099a81/d1-template`), true);
});
