#!/usr/bin/env node
/**
 * Runtime e2e for the control-plane CLI against an already-running all-in-one
 * plane. Unlike control-plane-cli-e2e.mjs (real `of` + mock plane), this uses
 * the real plane/cell/runtime path and proves ingress execution:
 *
 *   PLANE_ADMIN_TOKEN=... node scripts/test/control-plane-runtime-e2e.mjs
 *
 * Optional env: OF_BIN, PLANE_URL, INGRESS_URL, OF_CELL_ID, OF_E2E_KEEP=1.
 * The script never prints the test secret value; it only asserts whether the
 * runtime received it.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const OF_BIN = resolve(process.env.OF_BIN ?? 'target/debug/of')
const PLANE_URL = process.env.PLANE_URL ?? 'http://127.0.0.1:8787'
const INGRESS_URL = process.env.INGRESS_URL ?? 'http://127.0.0.1:8080'
const CELL = process.env.OF_CELL_ID ?? 'local'
const TOKEN = process.env.PLANE_ADMIN_TOKEN
if (!TOKEN) throw new Error('PLANE_ADMIN_TOKEN is required')
if (!/^[ -~]{32,256}$/.test(TOKEN)) throw new Error('PLANE_ADMIN_TOKEN shape is invalid')

const suffix = `${Date.now().toString(36)}${Math.floor(Math.random() * 1e4).toString(36)}`
const team = `ofrt-${suffix}`.slice(0, 60)
const worker = `of-runtime-${suffix}`.slice(0, 60)
const hostname = `of-runtime-${suffix}.test`.slice(0, 253)
const secretValue = `runtime-secret-${suffix}`
const secretSha256 = createHash('sha256').update(secretValue).digest('hex')
const tmp = mkdtempSync(join(tmpdir(), 'of-runtime-e2e-'))
const cfgHome = join(tmp, 'cfg')
const workerDir = join(tmp, 'worker')
mkdirSync(workerDir)

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const cliTranscript = []
function spawnOf(args, input = '') {
  return new Promise((resolveRun, reject) => {
    const child = spawn(OF_BIN, args, {
      env: { ...process.env, OF_CONFIG_HOME: cfgHome },
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (d) => (stdout += d))
    child.stderr.on('data', (d) => (stderr += d))
    child.on('error', reject)
    child.on('close', (status) => {
      cliTranscript.push({ args, status, stdout, stderr })
      resolveRun({ status, stdout, stderr })
    })
    child.stdin.end(input)
  })
}
async function run(args, input = '') {
  const r = await spawnOf(args, input)
  assert.equal(r.status, 0, `of ${args.join(' ')} failed\nstdout:${r.stdout}\nstderr:${r.stderr}`)
  return r.stdout
}

async function waitFor(fn, label, timeoutMs = 120_000, intervalMs = 500) {
  const deadline = Date.now() + timeoutMs
  let last
  while (Date.now() < deadline) {
    try {
      const value = await fn()
      if (value) return value
    } catch (error) {
      last = error
    }
    await sleep(intervalMs)
  }
  throw new Error(`${label} timed out${last ? `: ${last.message ?? last}` : ''}`)
}

async function ingress() {
  const url = new URL(INGRESS_URL)
  return await new Promise((resolveRequest, reject) => {
    const request = http.request(
      {
        host: url.hostname,
        port: url.port || (url.protocol === 'https:' ? 443 : 80),
        path: `${url.pathname}${url.search}`,
        method: 'GET',
        headers: { host: hostname, connection: 'close' },
      },
      (response) => {
        const chunks = []
        response.on('data', (chunk) => chunks.push(chunk))
        response.on('end', () =>
          resolveRequest({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString() })
        )
      }
    )
    request.on('error', reject)
    request.end()
  })
}

let deleteAttempted = false
async function cleanup() {
  if (!deleteAttempted) {
    deleteAttempted = true
    await spawnOf(['delete', '--profile', 'runtime-e2e', '--worker', worker, '--yes']).catch(() => {})
  }
  if (process.env.OF_E2E_KEEP !== '1') rmSync(tmp, { recursive: true, force: true })
}

try {
  writeFileSync(
    join(workerDir, 'main.js'),
    `export default { async fetch(_request, env) {
  const bytes = new TextEncoder().encode(env.E2E_SECRET ?? '')
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  const hex = [...digest].map((b) => b.toString(16).padStart(2, '0')).join('')
  const secretOk = hex === '${secretSha256}'
  const numberOk = typeof env.E2E_NUMBER === 'number' && env.E2E_NUMBER === 42
  return new Response('of-runtime:' + env.E2E_VAR + ':secret-' + (secretOk ? 'ok' : 'missing') + ':number-' + (numberOk ? 'ok' : 'bad'))
} }\n`
  )
  writeFileSync(
    join(workerDir, 'wrangler.toml'),
    `name=${JSON.stringify(worker)}\nmain="main.js"\ncompatibility_date="2024-09-25"\n\n[vars]\nE2E_VAR="present"\nE2E_NUMBER=42\n`
  )
  writeFileSync(join(tmp, 'secrets.env'), `E2E_SECRET=${secretValue}\n`)

  await waitFor(async () => (await fetch(`${PLANE_URL}/healthz`)).ok, 'plane healthz', 30_000, 200)
  await run(
    ['login', '--url', PLANE_URL, '--profile', 'runtime-e2e', '--cell', CELL, '--team', team],
    `${TOKEN}\n`
  )
  const deploy = JSON.parse(await run(['deploy', '--json', '--profile', 'runtime-e2e', '--secrets-file', join(tmp, 'secrets.env'), workerDir]))
  assert.equal(deploy.activated, true)
  assert.equal(deploy.secretsUploaded, 1)
  assert.ok(deploy.versionId, JSON.stringify(deploy))

  await run(['hostnames', 'add', '--profile', 'runtime-e2e', '--worker', worker, hostname])
  const ready = await waitFor(
    async () => {
      const r = await ingress()
      return r.status === 200 && r.body === 'of-runtime:present:secret-ok:number-ok' ? r : false
    },
    'worker ingress response',
    180_000
  )
  assert.equal(ready.body, 'of-runtime:present:secret-ok:number-ok')

  const status = JSON.parse(await run(['status', '--profile', 'runtime-e2e', '--worker', worker]))
  assert.equal(status.worker.name, worker)
  assert.equal(status.worker.activeVersionId, deploy.versionId)
  const versions = JSON.parse(await run(['versions', 'list', '--profile', 'runtime-e2e', '--worker', worker]))
  assert.ok((versions.versions ?? []).some((v) => v.versionId === deploy.versionId))
  const logs = JSON.parse(await run(['logs', '--profile', 'runtime-e2e', '--worker', worker, '--limit', '20', '--json']))
  assert.ok(Array.isArray(logs.logs), 'logs response must contain a logs array')

  await run(['delete', '--profile', 'runtime-e2e', '--worker', worker])
  deleteAttempted = true
  await waitFor(
    async () => {
      const r = await spawnOf(['status', '--profile', 'runtime-e2e', '--worker', worker])
      return r.status !== 0
    },
    'deleted worker status failure',
    30_000
  )

  const transcript = JSON.stringify(cliTranscript)
  assert.equal(transcript.includes(secretValue), false, 'CLI output must not leak the secret value')
  console.log(`control-plane runtime e2e ok (worker=${worker})`)
} finally {
  await cleanup()
}
