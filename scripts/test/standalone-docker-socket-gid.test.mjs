import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  chmodSync,
  chownSync,
  lstatSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const standalone = join(root, "deploy", "standalone");
const helper = join(standalone, "docker-socket-gid.sh");
const overlay = join(standalone, "docker-compose.containers.yml");
const baseCompose = join(standalone, "docker-compose.yml");
const overlaySource = readFileSync(overlay, "utf8");
const interceptorImage =
  "example/proxy@sha256:0000000000000000000000000000000000000000000000000000000000000000";
const dockerComposeAvailable =
  spawnSync("docker", ["compose", "version"], { stdio: "ignore" }).status === 0;
const helperFailure = "docker compose is required for the containers overlay contract";

function composeEnv(extra = {}) {
  const env = { ...process.env };
  delete env.OF_DOCKER_SOCKET_GID;
  env.OF_CONTAINER_INTERCEPTOR_IMAGE = interceptorImage;
  return { ...env, ...extra };
}

function runHelper(script, env) {
  return spawnSync("bash", ["-c", script, "bash", helper], {
    env,
    encoding: "utf8",
  });
}

test("containers overlay never defaults OF_DOCKER_SOCKET_GID to root", () => {
  assert.doesNotMatch(overlaySource, /\$\{OF_DOCKER_SOCKET_GID:-/);
  assert.match(overlaySource, /\$\{OF_DOCKER_SOCKET_GID:\?/);
});

test("containers overlay scripts parse and resolve the socket gid", () => {
  const scripts = [
    "up.sh",
    "e2e-containers.sh",
    "e2e-private-registry-pull.sh",
  ];
  for (const name of scripts) {
    const path = join(standalone, name);
    execFileSync("bash", ["-n", path], { stdio: "pipe" });
    assert.equal(statSync(path).mode & 0o100, 0o100, `${name} must stay executable`);
    const source = readFileSync(path, "utf8");
    assert.match(source, /docker-socket-gid\.sh/, `${name} must source the gid helper`);
    const resolveIndex = source.indexOf("resolve_docker_socket_gid");
    const composeIndex = source.indexOf("${DC[@]}");
    assert.ok(resolveIndex !== -1, `${name} must resolve the socket gid`);
    assert.ok(
      composeIndex === -1 || resolveIndex < composeIndex,
      `${name} must resolve the socket gid before calling docker compose`,
    );
  }
});

test(
  "raw compose fails with a clear message when OF_DOCKER_SOCKET_GID is unset",
  { skip: !dockerComposeAvailable ? helperFailure : false },
  () => {
    const result = spawnSync(
      "docker",
      ["compose", "-f", baseCompose, "-f", overlay, "config"],
      { cwd: root, env: composeEnv(), encoding: "utf8" },
    );
    assert.notEqual(result.status, 0, "compose config must reject a missing gid");
    assert.match(result.stderr, /OF_DOCKER_SOCKET_GID/);
    assert.match(result.stderr, /gid owning \/var\/run\/docker\.sock/);
  },
);

test(
  "raw compose renders an explicit OF_DOCKER_SOCKET_GID",
  { skip: !dockerComposeAvailable ? helperFailure : false },
  () => {
    const result = spawnSync(
      "docker",
      ["compose", "-f", baseCompose, "-f", overlay, "config"],
      {
        cwd: root,
        env: composeEnv({ OF_DOCKER_SOCKET_GID: "4242" }),
        encoding: "utf8",
      },
    );
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /group_add:\s*\n\s*-\s*"?4242"?/);
  },
);

test("resolve_docker_socket_gid preserves an explicit OF_DOCKER_SOCKET_GID", () => {
  const result = runHelper(
    'set -euo pipefail; . "$1"; resolve_docker_socket_gid /nonexistent/socket; printf "%s" "$OF_DOCKER_SOCKET_GID"',
    { ...process.env, OF_DOCKER_SOCKET_GID: "4321" },
  );
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, "4321");
});

test("resolve_docker_socket_gid reports a missing socket when unset", () => {
  const env = { ...process.env };
  delete env.OF_DOCKER_SOCKET_GID;
  const result = runHelper(
    'set -euo pipefail; . "$1"; resolve_docker_socket_gid /nonexistent/of-docker.sock',
    env,
  );
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /OF_DOCKER_SOCKET_GID is unset/);
  assert.match(result.stderr, /does not exist/);
});

test("resolve_docker_socket_gid resolves the container-visible socket group", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "of-socket-gid-"));
  try {
    const target = join(dir, "docker.sock");
    const link = join(dir, "link.sock");
    writeFileSync(target, "");
    chmodSync(target, 0o660);
    symlinkSync(target, link);
    let expected = "0";
    if (process.platform !== "darwin") {
      const groups = execFileSync("id", ["-G"], { encoding: "utf8" })
        .trim()
        .split(/\s+/)
        .map(Number);
      const linkGid = lstatSync(link).gid;
      const targetGid = groups.find((gid) => gid !== linkGid);
      if (targetGid === undefined) {
        t.skip("requires a supplementary group distinct from the symlink group");
        return;
      }
      chownSync(target, -1, targetGid);
      assert.notEqual(lstatSync(link).gid, targetGid);
      expected = String(targetGid);
    }
    const env = { ...process.env };
    delete env.OF_DOCKER_SOCKET_GID;
    const result = spawnSync(
      "bash",
      [
        "-c",
        'set -euo pipefail; . "$1"; resolve_docker_socket_gid "$2"; printf "%s" "$OF_DOCKER_SOCKET_GID"',
        "bash",
        helper,
        link,
      ],
      { env, encoding: "utf8" },
    );
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, expected);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
