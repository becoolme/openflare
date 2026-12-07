#!/usr/bin/env node
/** K denominator discovery/execution harness for contract-covered Rust modules.
 * --list enumerates the real cargo-mutants denominator. --sample executes one
 * explicitly selected mutant in cargo-mutants' isolated copy. Nightly CI uses
 * the same module manifest with shards; survivors are classified in reports. */
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

const root = process.cwd();
const manifest = JSON.parse(
  readFileSync(
    path.join(root, "contract/mutation-denominator.v1.json"),
    "utf8",
  ),
);
const sample = process.argv.includes("--sample");
const shard = process.argv.find((arg) => arg.startsWith("--shard="))?.slice(8);
const report = {
  schemaVersion: 1,
  generatedAt: new Date().toISOString(),
  modules: [],
  ok: true,
};
for (const mod of manifest.contractCoveredModules) {
  const list = execFileSync(
    "cargo",
    ["mutants", "--no-config", "--list", "-f", mod.file],
    {
      cwd: root,
      encoding: "utf8",
      maxBuffer: 20 * 1024 * 1024,
    },
  );
  const mutants = list
    .split("\n")
    .filter(
      (line) => line.includes(": replace ") || line.includes(": delete "),
    );
  const entry = { ...mod, mutantCount: mutants.length, sample: null };
  if (mutants.length === 0) {
    entry.error = "zero mutants discovered";
    report.ok = false;
  }
  if (sample && mod.id === "wire-compute-desired") {
    const pattern = "replace valid_queue_id -> bool with true";
    const args = [
      "mutants",
      "--no-config",
      "--copy-target",
      "true",
      "--baseline",
      "skip",
      "-f",
      mod.file,
      "-F",
      pattern,
      "--timeout",
      "180",
      "--build-timeout",
      "180",
      "--",
      "--offline",
      "-p",
      mod.package,
    ];
    if (shard) args.splice(12, 0, "--shard", shard);
    try {
      const out = execFileSync("cargo", args, {
        cwd: root,
        encoding: "utf8",
        maxBuffer: 20 * 1024 * 1024,
      });
      entry.sample = {
        pattern,
        exitCode: 0,
        classification: /0 mutants caught/.test(out)
          ? "survived-contract-gap"
          : "executed",
        outputTail: out.split("\n").slice(-30).join("\n"),
      };
    } catch (error) {
      const out = `${error.stdout ?? ""}${error.stderr ?? ""}`;
      entry.sample = {
        pattern,
        exitCode: error.status ?? 1,
        classification:
          out.includes("MISSED") || out.includes("missed")
            ? "survived-contract-gap"
            : out.includes("caught")
              ? "caught"
              : "execution-error",
        outputTail: out.split("\n").slice(-40).join("\n"),
      };
    }
    if (!["caught", "executed"].includes(entry.sample.classification))
      report.ok = false;
  }
  report.modules.push(entry);
}
mkdirSync(path.join(root, "contract/reports"), { recursive: true });
writeFileSync(
  path.join(root, "contract/reports/mutation-denominator.json"),
  `${JSON.stringify(report, null, 2)}\n`,
);
console.log(
  JSON.stringify(
    {
      ok: report.ok,
      modules: report.modules.map((m) => ({
        id: m.id,
        mutantCount: m.mutantCount,
        sample: m.sample?.classification ?? null,
      })),
    },
    null,
    2,
  ),
);
if (!report.ok) process.exit(1);
