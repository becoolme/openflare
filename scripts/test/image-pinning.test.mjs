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
