#!/usr/bin/env node
/**
 * Execute contract/workerd-load-calibration.v1.json against the pinned
 * Linux workerd binary. The binary runs in an isolated Docker rootfs; every
 * config is generated in a fresh temp directory and deleted afterwards.
 */
import { execFileSync, spawnSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(fileURLToPath(new URL('../..', import.meta.url)))
const registryPath = path.join(root, 'contract/workerd-load-calibration.v1.json')
const registry = JSON.parse(fs.readFileSync(registryPath, 'utf8'))
const args = process.argv.slice(2)
const selfTest = args.includes('--self-test')
const dockerImage = process.env.VRT_LOADCAL_IMAGE ?? 'openflare-plane:local'
const configuredWorkerd = process.env.VRT_WORKERD_LINUX
if (!configuredWorkerd) {
  throw new Error('VRT_WORKERD_LINUX must point at a digest-verified pinned Linux workerd binary')
}
const workerdPath = path.resolve(configuredWorkerd)

function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
}
function q(value) {
  return JSON.stringify(String(value))
}
function baseConfig({ workerExtra = '', compatibilityDate = '2026-11-01', socketAddress = '127.0.0.1:0' }) {
  return `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "main", worker = (
      modules = [(name = "worker.js", esModule = "export default { fetch() { return new Response('ok') } }")],
      compatibilityDate = ${q(compatibilityDate)}${workerExtra}
    ))
  ],
  sockets = [(name = "http", address = ${q(socketAddress)}, http = (), service = "main")]
);
`
}
function renderCase(testcase) {
  if (testcase.kind === 'baseline') return baseConfig({})
  if (testcase.kind === 'limit') return baseConfig({ workerExtra: `, limits = (${testcase.field} = ${testcase.value})` })
  if (testcase.kind === 'compatDate') return baseConfig({ compatibilityDate: testcase.value })
  if (testcase.kind === 'compatFlags') {
    return baseConfig({ workerExtra: `, compatibilityFlags = [${testcase.value.map(q).join(', ')}]` })
  }
  if (testcase.kind === 'unixSocketPathLength') {
    const length = testcase.value
    const prefix = '/tmp/'
    const socketPath = prefix + 'x'.repeat(length - prefix.length)
    return baseConfig({ socketAddress: `unix:${socketPath}` })
  }
  if (testcase.kind === 'rawExtraWorkerField') return baseConfig({ workerExtra: `, ${testcase.value}` })
  if (testcase.kind === 'malformed') return 'using Workerd = import "/workerd/workerd.capnp";\nconst config :Workerd.Config = ( services = [;\n'
  throw new Error(`unknown calibration case kind ${testcase.kind}`)
}
function unixSocketPathLengthValid(length) {
  return length >= '/tmp/'.length
}
function caBundle() {
  for (const candidate of ['/etc/ssl/certs/ca-certificates.crt', '/etc/ssl/cert.pem']) {
    if (fs.existsSync(candidate)) return candidate
  }
  throw new Error('no local CA bundle found at /etc/ssl/certs/ca-certificates.crt or /etc/ssl/cert.pem')
}
function runDocker(configPath) {
  const argv = [
    'run', '--rm',
    '-v', `${configPath}:/work/c.capnp:ro`,
    '-v', `${workerdPath}:/ci/workerd:ro`,
    '-v', `${caBundle()}:/etc/ssl/certs/ca-certificates.crt:ro`,
    '--entrypoint', '/ci/workerd',
    dockerImage,
    'test', '/work/c.capnp', '__vrt_preflight_no_tests__',
  ]
  const started = Date.now()
  const result = spawnSync('docker', argv, { encoding: 'utf8', maxBuffer: 1024 * 1024 })
  return {
    exitCode: result.status,
    signal: result.signal,
    output: `${result.stdout ?? ''}${result.stderr ?? ''}`.slice(0, 8192),
    durationMs: Date.now() - started,
    spawnError: result.error?.message,
  }
}
function classify(output, exitCode) {
  const lines = output.split(/\r?\n/).filter(Boolean)
  const benign = (line) => line.includes('No tests found!') || line.includes('Tests failed!')
  const noTests = lines.some((line) => line.includes('No tests found!'))
  const nonBenign = lines.filter((line) => !benign(line))
  return { accepted: exitCode === 1 && noTests && nonBenign.length === 0, noTests, nonBenign }
}
function executeOne(testcase) {
  if (!fs.existsSync(workerdPath)) {
    return { id: testcase.id, ok: false, error: `pinned Linux workerd missing at ${workerdPath}; fetch it with scripts/fetch-workerd.sh into a caller-selected isolated directory and set VRT_WORKERD_LINUX` }
  }
  if (testcase.kind === 'unixSocketPathLength' && !unixSocketPathLengthValid(testcase.value)) {
    return { id: testcase.id, ok: false, error: 'invalid registry path length shorter than /tmp/ prefix' }
  }
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'workerd-loadcal-'))
  try {
    const configPath = path.join(temp, 'c.capnp')
    fs.writeFileSync(configPath, renderCase(testcase))
    const run = runDocker(configPath)
    const verdict = classify(run.output, run.exitCode)
    const expected = testcase.expect
    const actual = verdict.accepted ? 'accept' : 'reject'
    let ok = actual === expected
    let diagnosticOk = true
    if (expected === 'reject' && testcase.diagnostic) {
      diagnosticOk = run.output.includes(testcase.diagnostic)
      ok = ok && diagnosticOk
    }
    return {
      id: testcase.id,
      kind: testcase.kind,
      value: testcase.value,
      expect: expected,
      actual,
      ok,
      diagnosticOk,
      exitCode: run.exitCode,
      signal: run.signal,
      durationMs: run.durationMs,
      diagnostic: run.output.split(/\r?\n/).filter(Boolean).slice(0, 3),
      comparison: testcase.comparison,
    }
  } finally {
    fs.rmSync(temp, { recursive: true, force: true })
  }
}

const results = []
for (const testcase of registry.cases) results.push(executeOne(testcase))
let negativeControl = { skipped: !selfTest }
if (selfTest) {
  const inverted = { ...registry.cases.find((row) => row.id === 'baseline'), id: 'selftest-inverted-baseline', expect: 'reject' }
  const outcome = executeOne(inverted)
  negativeControl = {
    id: inverted.id,
    harnessDetectedMismatch: !outcome.ok,
    expected: 'inverted baseline expectation must not pass',
  }
  if (!negativeControl.harnessDetectedMismatch) results.push({ id: 'selftest-inverted-baseline', ok: false, error: 'inverted expectation unexpectedly matched' })
}

const version = spawnSync('docker', ['run', '--rm', '-v', `${workerdPath}:/ci/workerd:ro`, '--entrypoint', '/ci/workerd', dockerImage, '--version'], { encoding: 'utf8' })
const report = {
  schemaVersion: 1,
  generatedAt: new Date().toISOString(),
  registry: 'contract/workerd-load-calibration.v1.json',
  workerd: {
    path: workerdPath,
    sha256: fs.existsSync(workerdPath) ? sha256File(workerdPath) : null,
    versionOutput: `${version.stdout ?? ''}${version.stderr ?? ''}`.trim(),
    dockerImage,
    note: 'The Docker image is only the Linux glibc/CA carrier; the SUT executable is the mounted pinned workerd binary.',
  },
  isolation: 'fresh temp config directory per case; no disk service, no live path, no matching test handler',
  cases: results,
  negativeControl,
  failures: results.filter((row) => !row.ok).map((row) => row.id),
  ok: results.every((row) => row.ok) && (!selfTest || negativeControl.harnessDetectedMismatch === true),
}
fs.mkdirSync(path.join(root, 'contract/reports'), { recursive: true })
fs.writeFileSync(path.join(root, 'contract/reports/workerd-load-calibration.json'), `${JSON.stringify(report, null, 2)}\n`)
console.log(JSON.stringify({ ok: report.ok, cases: results.length, failures: report.failures, negativeControl }, null, 2))
if (!report.ok) process.exit(1)
