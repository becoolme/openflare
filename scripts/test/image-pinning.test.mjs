import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

// The inventories assert image coverage, not exact digests. Dependabot must
// be able to merge a digest or tag update without also editing this test.
const composeImageRepositories = [
  "traefik",
  "victoriametrics/victoria-metrics",
  "prom/alertmanager",
  "victoriametrics/vmalert",
];

const dockerfileImageRepositories = ["debian", "rust", "docker"];

// The control repository's release path builds these two images with
// `RUST_IMAGE` / `DEBIAN_IMAGE` bake args set to its release-validated pins,
// so they keep the ARG indirection (Dependabot cannot update those FROM lines;
// the release pins are the source of truth for them). Every other Dockerfile
// must use literal FROM references so Dependabot can bump them.
const releaseOverrideArgs = new Map([
  ["deploy/docker/Dockerfile.cells", new Set(["RUST_IMAGE", "DEBIAN_IMAGE"])],
  ["deploy/docker/Dockerfile.of-local", new Set(["RUST_IMAGE", "DEBIAN_IMAGE"])],
]);

function imageRepository(reference) {
  const noDigest = reference.split("@")[0];
  const lastSlash = noDigest.lastIndexOf("/");
  const lastColon = noDigest.lastIndexOf(":");
  return lastColon > lastSlash ? noDigest.slice(0, lastColon) : noDigest;
}

function imageBasename(reference) {
  const noDigest = reference.split("@")[0];
  const base = noDigest.slice(noDigest.lastIndexOf("/") + 1);
  const colon = base.indexOf(":");
  return colon === -1 ? base : base.slice(0, colon);
}

function imageTag(reference) {
  const noDigest = reference.split("@")[0];
  const lastSlash = noDigest.lastIndexOf("/");
  const lastColon = noDigest.lastIndexOf(":");
  return lastColon > lastSlash ? noDigest.slice(lastColon + 1) : "latest";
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

  for (const repository of composeImageRepositories) {
    assert.ok(
      seen.some((image) => imageRepository(image) === repository),
      `compose inventory lost the pinned ${repository} image`,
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

test("production dockerfile base images are digest-pinned and use one rust toolchain tag", () => {
  const directory = join(root, "deploy", "docker");
  const files = collectDockerfiles(directory);
  assert.ok(
    files.some((file) => relative(root, file) === "deploy/docker/Dockerfile.container-runtime"),
    "Dockerfile discovery must include the container runtime image",
  );

  const seen = [];
  const rustImages = [];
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
          argName === "WORKERD_IMAGE" ||
            (releaseOverrideArgs.get(displayPath)?.has(argName) ?? false),
          `${displayPath}:${from.line} hides a pinned base image behind ARG ${argName}; ` +
            "Dependabot only updates literal FROM references",
        );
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
      if (imageRepository(image) === "rust") {
        rustImages.push({ displayPath, line: from.line, tag: imageTag(image) });
      }
    }
  }

  for (const repository of dockerfileImageRepositories) {
    assert.ok(
      seen.some((image) => imageRepository(image) === repository),
      `Dockerfile inventory lost the pinned ${repository} image`,
    );
  }

  const rustTags = new Set(rustImages.map((image) => image.tag));
  const rustImageDetails = rustImages
    .map((image) => `${image.displayPath}:${image.line} uses ${image.tag}`)
    .join("; ");
  assert.equal(
    rustTags.size,
    1,
    `production Dockerfiles use multiple rust toolchain tags: ${rustImageDetails}`,
  );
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

  assert.ok(
    seen.some((image) => imageRepository(image) === "debian"),
    "compose build inventory lost the pinned debian image",
  );
});
