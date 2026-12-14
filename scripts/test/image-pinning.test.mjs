import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

const pins = {
  "traefik:v3.3": "sha256:2cd5cc75530c8d07ae0587c743d23eb30cae2436d07017a5ff78498b1a43d09f",
  "victoriametrics/victoria-metrics:v1.108.0":
    "sha256:6a0455ed68c1877cd6d9a81b12f51ca1855ee92d34ff4645cd9d9d2a403deb32",
  "prom/alertmanager:v0.28.1":
    "sha256:27c475db5fb156cab31d5c18a4251ac7ed567746a2483ff264516437a39b15ba",
  "victoriametrics/vmalert:v1.108.0":
    "sha256:54676dc11dfe323d8b015a6fa8730b7e24bf8ba5a49b0fd8ad80212602e7fc9b",
};

const dockerfilePins = {
  "debian:bookworm-slim":
    "sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e",
  "rust:1.93.0-bookworm":
    "sha256:d0a4aa3ca2e1088ac0c81690914a0d810f2eee188197034edf366ed010a2b382",
  "rust:1.97.0-bookworm":
    "sha256:8fa55b2f3ddf97471ab6a767bfa3f37e6bad0986ba823e75fea57e2a2a5c3073",
  "docker:29.10-dind":
    "sha256:4dda1d83098d4c558ba4699e172b396c85b8c1f93e2f7bd8ad58ab266d902b34",
};

function imageBasename(reference) {
  const noDigest = reference.split("@")[0];
  const base = noDigest.slice(noDigest.lastIndexOf("/") + 1);
  const colon = base.indexOf(":");
  return colon === -1 ? base : base.slice(0, colon);
}

function outerInterpolationDefault(reference) {
  if (!reference.startsWith("${")) return null;
  let depth = 0;
  let separator = -1;
  let close = -1;
  for (let index = 0; index < reference.length; index += 1) {
    if (reference[index] === "$" && reference[index + 1] === "{") {
      depth += 1;
      index += 1;
      continue;
    }
    if (reference[index] === "}") {
      depth -= 1;
      if (depth === 0) {
        close = index;
        break;
      }
      continue;
    }
    if (depth === 1 && reference[index] === ":" && reference[index + 1] === "-") {
      separator = index;
    }
  }
  if (close !== reference.length - 1 || separator === -1) return null;
  return reference.slice(separator + 2, close);
}

function defaultInterpolated(reference) {
  let current = reference;
  for (let depth = 0; depth < 10; depth += 1) {
    const next = outerInterpolationDefault(current);
    if (next === null) return current;
    current = next;
  }
  return current;
}

function isComposeFile(name) {
  return /^(?:docker-)?compose(?:[.-][^/]+)?\.ya?ml$/.test(name);
}

function collectComposeFiles(directory) {
  const files = [];
  for (const entry of readdirSync(directory, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name),
  )) {
    if ([".git", "node_modules", "target", "coverage", "dist"].includes(entry.name)) continue;
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectComposeFiles(path));
    } else if (entry.isFile() && isComposeFile(entry.name)) {
      files.push(path);
    }
  }
  return files;
}

test("every compose third-party image default is digest-pinned", () => {
  const files = collectComposeFiles(root);
  assert.ok(
    files.some((file) => relative(root, file) === "deploy/standalone/docker-compose.yml"),
    "compose file discovery must include the standalone compose file",
  );

  const seen = [];
  for (const file of files) {
    const displayPath = relative(root, file);
    const lines = readFileSync(file, "utf8").split("\n");
    for (const [index, line] of lines.entries()) {
      const match = line.match(/^\s*image:\s*["']?([^"'\s#]+)["']?\s*(?:#.*)?$/);
      if (!match) continue;
      const image = defaultInterpolated(match[1]);
      const base = imageBasename(image);
      if (base === "of-standalone" || base === "of-standalone-stub") continue;
      assert.ok(
        !image.includes("${"),
        `${displayPath}:${index + 1} third-party image has an unproven interpolation: ${image}`,
      );
      assert.match(
        image,
        /@sha256:[0-9a-f]{64}$/,
        `${displayPath}:${index + 1} third-party image is mutable: ${image}`,
      );
      seen.push(image);
    }
  }

  for (const [reference, digest] of Object.entries(pins)) {
    assert.ok(
      seen.some((image) => image === `${reference}@${digest}`),
      `compose inventory lost the exact pin ${reference}@${digest}`,
    );
  }
});

function collectDockerfiles(directory) {
  return readdirSync(directory, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.startsWith("Dockerfile"))
    .map((entry) => join(directory, entry.name))
    .sort((a, b) => a.localeCompare(b));
}

function parseFromLine(line) {
  const match = line.match(
    /^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*(?:#.*)?$/i,
  );
  if (!match) return null;
  return { reference: match[1], stage: match[2] };
}

function exactArgName(reference) {
  const match = reference.match(/^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/);
  return match ? match[1] : null;
}

test("production dockerfile base image defaults are digest-pinned", () => {
  const directory = join(root, "deploy", "docker");
  const files = collectDockerfiles(directory);
  assert.ok(
    files.some((file) => relative(root, file) === "deploy/docker/Dockerfile.container-runtime"),
    "Dockerfile discovery must include the container runtime image",
  );

  const seen = [];
  for (const file of files) {
    const displayPath = relative(root, file);
    const lines = readFileSync(file, "utf8").split("\n");
    const args = new Map();
    const stages = new Set(["scratch"]);
    const froms = [];

    for (const [index, line] of lines.entries()) {
      const arg = line.match(/^ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(\S+)\s*(?:#.*)?$/);
      if (arg) args.set(arg[1], arg[2]);
      const from = parseFromLine(line);
      if (from) {
        froms.push({ ...from, line: index + 1 });
        if (from.stage) stages.add(from.stage.toLowerCase());
      }
    }

    for (const [name, value] of args.entries()) {
      if (!name.endsWith("_IMAGE")) continue;
      assert.match(
        value,
        /@sha256:[0-9a-f]{64}$/,
        `${displayPath} ARG ${name} has a mutable image default: ${value}`,
      );
    }

    for (const from of froms) {
      let image = from.reference;
      const argName = exactArgName(image);
      if (argName !== null) {
        assert.ok(
          args.has(argName),
          `${displayPath}:${from.line} FROM uses unbound ARG ${argName}`,
        );
        image = args.get(argName);
      }

      if (stages.has(image.toLowerCase())) continue;
      if (/^workerd-\$\{WORKERD_SOURCE\}$/.test(from.reference)) continue;

      assert.ok(
        !image.includes("${"),
        `${displayPath}:${from.line} base image has an unproven interpolation: ${image}`,
      );
      assert.match(
        image,
        /@sha256:[0-9a-f]{64}$/,
        `${displayPath}:${from.line} base image is mutable: ${image}`,
      );
      seen.push(image);
    }
  }

  for (const [reference, digest] of Object.entries(dockerfilePins)) {
    assert.ok(
      seen.some((image) => image === `${reference}@${digest}`),
      `Dockerfile inventory lost the exact pin ${reference}@${digest}`,
    );
  }
});

test("compose build image defaults are digest-pinned", () => {
  const files = collectComposeFiles(root);
  const seen = [];

  for (const file of files) {
    const displayPath = relative(root, file);
    const lines = readFileSync(file, "utf8").split("\n");
    for (const [index, line] of lines.entries()) {
      const match = line.match(/^\s*[A-Z][A-Z0-9_]*_IMAGE:\s*([^\s#]+)\s*(?:#.*)?$/);
      if (!match || !match[1].includes(":-")) continue;
      const image = defaultInterpolated(match[1]);
      assert.ok(
        !image.includes("${"),
        `${displayPath}:${index + 1} build image has an unproven interpolation: ${image}`,
      );
      assert.match(
        image,
        /@sha256:[0-9a-f]{64}$/,
        `${displayPath}:${index + 1} build image default is mutable: ${image}`,
      );
      seen.push(image);
    }
  }

  const reference = "debian:bookworm-slim";
  const digest = dockerfilePins[reference];
  assert.ok(
    seen.some((image) => image === `${reference}@${digest}`),
    `compose build inventory lost the exact pin ${reference}@${digest}`,
  );
});
