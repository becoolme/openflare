#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { loadCases } from '../conformance/run.mjs'

const root = process.cwd()
const errors = []
const warnings = []
function read(file) {
  return fs.readFileSync(path.join(root, file), 'utf8')
}
function fail(message) {
  errors.push(message)
}
function warn(message) {
  warnings.push(message)
}

try {
  execFileSync(process.execPath, ['contract/gen-contract-matrix.mjs', '--check'], { cwd: root, stdio: 'pipe' })
} catch (error) {
  fail(`generated runtime plan is stale: ${error.stderr || error.message}`)
}
try {
  execFileSync(process.execPath, ['contract/check-binding-inventory.mjs'], { cwd: root, stdio: 'pipe' })
} catch (error) {
  fail(`binding inventory check failed: ${error.stdout || error.stderr || error.message}`)
}
try {
  execFileSync(process.execPath, ['contract/gen-serde-derived.mjs', '--check'], { cwd: root, stdio: 'pipe' })
} catch (error) {
  fail(`approved Rust serde derived snapshot check failed: ${error.stdout || error.stderr || error.message}`)
}
try {
  execFileSync(process.execPath, ['contract/gen-serde-parser-cases.mjs', '--check'], { cwd: root, stdio: 'pipe' })
} catch (error) {
  fail(`approved Rust serde parser corpus check failed: ${error.stdout || error.stderr || error.message}`)
}

const plan = JSON.parse(read('contract/generated/runtime-plan.json'))
if (plan.cases.some((testCase) => testCase.status === 'blocked' && testCase.evidenceCases?.length > 0)) {
  fail('a blocked smoke obligation carries passing evidence cases')
}
const ids = new Set()
for (const testCase of plan.cases) {
  if (ids.has(testCase.id)) fail(`duplicate runtime matrix case id ${testCase.id}`)
  ids.add(testCase.id)
  if (!testCase.owner) fail(`${testCase.id}: owner missing`)
  if (!testCase.basis?.kind) fail(`${testCase.id}: machine-readable basis missing`)
}

const projectCfg = read('of-local/src/project_cfg.rs')
if (!projectCfg.includes('wrangler_queue_delivery_delay_normalizes_and_validates')) {
  fail('CLI wrangler delivery_delay evidence test missing')
}
for (const anchor of ['86401', String.raw`\"5\"`, 'queues.producers[0].delivery_delay']) {
  if (!projectCfg.includes(anchor)) warn(`CLI delivery_delay negative anchor not literal: ${anchor}`)
}
const workerPkg = read('of-local/src/worker_pkg.rs')
if (!workerPkg.includes('delivery_delay_seconds') || !workerPkg.includes('deny_unknown_fields')) {
  fail('worker package queue target does not carry/fail-close delivery_delay_seconds')
}
const protocol = [
  'snapshot-protocol/src/compute_desired.rs',
  'snapshot-protocol/src/compute_desired/bindings.rs',
].map(read).join('\n')
for (const anchor of [
  'pub const MAX_QUEUE_DELIVERY_DELAY_SECS: u32 = 86_400;',
  'per-message (or per-batch) delay always wins, including `0`',
  'Absent = no queue-level default and omitted from the wire',
  'deny_unknown_fields',
]) {
  if (!protocol.includes(anchor)) fail(`snapshot protocol queue-delay anchor missing: ${anchor}`)
}

const conformanceCases = loadCases(path.join(root, 'conformance/cases')).filter((entry) => entry.ok)
const stepIndex = new Set()
for (const entry of conformanceCases) {
  for (const step of entry.case.steps) stepIndex.add(`${entry.id}/${step.id}`)
}
for (const testCase of plan.cases.filter((row) => row.kind === 'precedence')) {
  if (!stepIndex.has(testCase.conformanceStep)) {
    fail(`${testCase.id}: conformance step evidence missing: ${testCase.conformanceStep}`)
  }
}
const conformanceCaseIds = new Set(conformanceCases.map((entry) => entry.id))
for (const testCase of plan.cases.filter((row) => row.kind === 'binding-smoke-obligation')) {
  for (const id of testCase.evidenceCases ?? []) {
    if (!conformanceCaseIds.has(id)) fail(`${testCase.id}: evidence case ${id} missing`)
  }
}

const unsupported = JSON.parse(read('contract/binding-inventory.v1.json')).unsupported ?? []
for (const row of unsupported) {
  for (const entry of conformanceCases) {
    if (entry.case.binding === row.id) fail(`unsupported capability ${row.id} falsely has conformance case ${entry.id}`)
  }
}
let revision = 'unknown'
try {
  revision = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim()
} catch {}
const report = {
  schemaVersion: 1,
  ok: errors.length === 0,
  revision,
  planDigest: plan.planDigest,
  cases: plan.cases.length,
  errors,
  warnings,
}
fs.writeFileSync(path.join(root, 'contract/runtime-contract-check-report.json'), `${JSON.stringify(report, null, 2)}\n`)
console.log(JSON.stringify(report, null, 2))
if (errors.length > 0) process.exit(1)
