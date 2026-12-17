#!/usr/bin/env node
/** Deploy one staged conformance case through the all-in-one control plane.
 * Supports the reusable pilot binding families: KV, R2, D1, Queues and vars.
 * Unsupported manifest keys fail closed instead of silently reducing coverage.
 */
import fs from 'node:fs'
import { publicationContainsDeployment } from './publication-evidence.mjs'
import path from 'node:path'

const PLANE = process.env.PLANE_URL
const TOKEN = process.env.PLANE_ADMIN_TOKEN
const CELL = process.env.OF_CELL_ID ?? 'local'
const CASE_DIR = process.env.CASE_DIR
const CASE_ID = process.env.CASE_ID
if (!PLANE || !TOKEN || !CASE_DIR || !CASE_ID) {
  console.error('PLANE_URL, PLANE_ADMIN_TOKEN, CASE_DIR and CASE_ID are required')
  process.exit(2)
}
const suffix = Math.random().toString(36).slice(2, 8)
const trim = (value, max = 52) => String(value).toLowerCase().replace(/[^a-z0-9_-]/g, '-').replace(/^-+|-+$/g, '').slice(0, max)
const team = trim(`conf-${CASE_ID}-${suffix}`, 63)

function parseJsonc(text) {
  let out = ''
  let quote = null
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    const next = text[i + 1]
    if (quote) {
      out += ch
      if (ch === '\\') {
        out += next ?? ''
        i++
      } else if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      out += ch
      continue
    }
    if (ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') i++
      out += '\n'
      continue
    }
    out += ch
  }
  return JSON.parse(out.replace(/,\s*([}\]])/g, '$1'))
}

async function api(method, apiPath, body) {
  const response = await fetch(`${PLANE}${apiPath}`, {
    method,
    headers: {
      authorization: `Bearer ${TOKEN}`,
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const text = await response.text()
  let parsed = null
  try { parsed = text ? JSON.parse(text) : null } catch { parsed = { raw: text } }
  if (![200, 201, 202].includes(response.status)) {
    throw new Error(`${method} ${apiPath}: ${response.status} ${JSON.stringify(parsed)}`)
  }
  return parsed?.data
}
async function apiRaw(method, apiPath, bytes) {
  const response = await fetch(`${PLANE}${apiPath}`, {
    method,
    headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/octet-stream' },
    body: bytes,
  })
  const text = await response.text()
  let parsed = null
  try { parsed = text ? JSON.parse(text) : null } catch { parsed = { raw: text } }
  if (![200, 201, 202].includes(response.status)) {
    throw new Error(`${method} ${apiPath}: ${response.status} ${JSON.stringify(parsed)}`)
  }
  return parsed?.data
}
async function waitFor(fn, label, timeoutMs = 180_000) {
  const deadline = Date.now() + timeoutMs
  let last
  while (Date.now() < deadline) {
    try {
      const value = await fn()
      if (value) return value
    } catch (error) { last = error }
    await new Promise((resolve) => setTimeout(resolve, 500))
  }
  throw new Error(`${label} timed out${last ? `: ${last.message ?? last}` : ''}`)
}

const manifestFile = ['wrangler.jsonc', 'wrangler.json', 'of.toml', 'vrt.toml'].find((name) => fs.existsSync(path.join(CASE_DIR, name)))
if (!manifestFile) throw new Error('deploy-plane hook supports wrangler.json/jsonc and simple of.toml/vrt.toml cases only')
let manifest
if (manifestFile.endsWith('.toml')) {
  const text = fs.readFileSync(path.join(CASE_DIR, manifestFile), 'utf8')
  const scalar = (key) => text.match(new RegExp(`^${key}\\s*=\\s*["']([^"']+)["']`, 'm'))?.[1]
  manifest = {
    name: scalar('name'),
    main: scalar('mainModule'),
    compatibility_date: scalar('compatibilityDate'),
    __vrtKeys: [...text.matchAll(/^([A-Za-z0-9_]+)\s*=/gm)].map((match) => match[1]),
  }
} else {
  manifest = parseJsonc(fs.readFileSync(path.join(CASE_DIR, manifestFile), 'utf8'))
}
const supported = new Set([
  'name', 'main', 'compatibility_date', 'compatibility_flags', 'routes', 'kv_namespaces',
  'r2_buckets', 'd1_databases', 'queues', 'vars', 'durable_objects', 'migrations',
  'ratelimits', 'assets', 'triggers', '__vrtKeys',
])
const unsupported = Object.keys(manifest).filter((key) => !supported.has(key))
if (unsupported.length) throw new Error(`unsupported manifest keys for plane conformance deploy: ${unsupported.join(', ')}`)
if (manifest.__vrtKeys?.some((key) => !['name', 'mainModule', 'compatibilityDate', 'hostnames'].includes(key))) {
  throw new Error(`unsupported ${manifestFile} keys for plane conformance deploy: ${manifest.__vrtKeys.join(', ')}`)
}

const root = `/api/v1/cells/${CELL}`
await api('POST', '/api/v1/teams', { teamId: team, name: `conformance ${CASE_ID}` })
const bindings = []
const resourceNames = {}
for (const row of manifest.kv_namespaces ?? []) {
  const title = trim(`${row.id ?? row.binding}-${suffix}`)
  const created = await api('POST', `${root}/kv/namespaces`, { teamId: team, title })
  bindings.push({ name: row.binding, type: 'KV', resourceId: created.namespace.namespaceId ?? created.namespace.namespace_id, permissionRead: true, permissionWrite: true })
}
for (const row of manifest.r2_buckets ?? []) {
  const bucketName = trim(`${row.bucket_name}-${suffix}`)
  await api('POST', `${root}/r2/buckets`, { teamId: team, bucketName })
  resourceNames[row.bucket_name] = bucketName
  bindings.push({ name: row.binding, type: 'R2', resourceId: bucketName, permissionRead: true, permissionWrite: true })
}
for (const row of manifest.d1_databases ?? []) {
  const name = trim(`${row.database_name ?? row.database_id ?? row.binding}-${suffix}`)
  const created = await api('POST', `${root}/d1/databases`, { teamId: team, name })
  resourceNames[row.database_name ?? row.database_id ?? row.binding] = name
  bindings.push({ name: row.binding, type: 'D1', resourceId: created.database.database_id, permissionRead: true, permissionWrite: true })
}
for (const row of manifest.ratelimits ?? []) {
  bindings.push({
    name: row.name,
    type: 'RATELIMIT',
    resourceId: `${row.namespace_id}:${row.simple.limit}:${row.simple.period}`,
    permissionRead: true,
    permissionWrite: true,
  })
}
const queues = new Map()
for (const row of manifest.queues?.producers ?? []) {
  if (!queues.has(row.queue)) {
    const name = trim(row.queue)
    const created = await api('POST', `${root}/queues`, { teamId: team, name })
    queues.set(row.queue, created.queue)
    resourceNames[row.queue] = name
  }
  const queue = queues.get(row.queue)
  const binding = { name: row.binding, type: 'QUEUE', resourceId: queue.queue_id, permissionRead: true, permissionWrite: true }
  if (row.delivery_delay !== undefined) binding.deliveryDelaySeconds = row.delivery_delay
  bindings.push(binding)
}
for (const row of manifest.queues?.consumers ?? []) {
  if (!queues.has(row.queue)) {
    const name = trim(row.queue)
    const created = await api('POST', `${root}/queues`, { teamId: team, name })
    queues.set(row.queue, created.queue)
    resourceNames[row.queue] = name
  }
}
for (const row of manifest.queues?.consumers ?? []) {
  if (row.dead_letter_queue && !queues.has(row.dead_letter_queue)) {
    const name = trim(row.dead_letter_queue)
    const created = await api('POST', `${root}/queues`, { teamId: team, name })
    queues.set(row.dead_letter_queue, created.queue)
    resourceNames[row.dead_letter_queue] = name
  }
  const supported = ['queue','max_batch_size','max_batch_timeout','max_retries','retry_delay','retry_delay_secs','max_concurrency','dead_letter_queue']
  const unknown = Object.keys(row).filter((key) => !supported.includes(key))
  if (unknown.length) throw new Error(`unsupported queue consumer fields: ${unknown.join(', ')}`)
  if (row.retry_delay !== undefined && row.retry_delay_secs !== undefined) throw new Error('conflicting retry delay fields')
}
if (manifest.triggers && (Object.keys(manifest.triggers).some((key) => key !== 'crons') || !Array.isArray(manifest.triggers.crons) || manifest.triggers.crons.some((value) => typeof value !== 'string'))) throw new Error('unsupported cron trigger configuration')
const queueConsumers = (manifest.queues?.consumers ?? []).map((row) => {
  const queue = queues.get(row.queue)
  return {
    queueId: queue.queue_id,
    queueName: queue.name,
    maxBatchSize: row.max_batch_size,
    maxBatchTimeoutMs: row.max_batch_timeout === undefined ? undefined : row.max_batch_timeout * 1000,
    maxRetries: row.max_retries,
    retryDelaySeconds: row.retry_delay ?? row.retry_delay_secs,
    deadLetterQueueId: row.dead_letter_queue ? queues.get(row.dead_letter_queue).queue_id : undefined,
    maxConcurrency: row.max_concurrency,
  }
})

resourceNames[manifest.name ?? CASE_ID] = trim(`${manifest.name ?? CASE_ID}-${suffix}`, 63)
const worker = resourceNames[manifest.name ?? CASE_ID]
const base = `${root}/teams/${team}/workers/${worker}`
await api('POST', `${root}/workers`, { teamId: team, name: worker })
const main = manifest.main ?? 'worker.js'
const modules = [{ name: path.basename(main), type: 'esModule', text: fs.readFileSync(path.join(CASE_DIR, main), 'utf8') }]
for (const row of manifest.durable_objects?.bindings ?? []) {
  bindings.push({
    name: row.name,
    type: 'DO',
    resourceId: `${team}:${worker}:${row.class_name}`,
    permissionRead: true,
    permissionWrite: true,
  })
}
const exportedClassNames = (manifest.migrations ?? []).flatMap((row) => [
  ...(row.new_classes ?? []),
  ...(row.new_sqlite_classes ?? []),
])
if (manifest.assets?.binding) {
  const directory = path.join(CASE_DIR, manifest.assets.directory ?? 'public')
  const files = []
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) walk(full)
      else files.push(full)
    }
  }
  walk(directory)
  const manifestFiles = []
  for (const file of files.sort()) {
    const bytes = fs.readFileSync(file)
    const uploaded = await apiRaw('POST', `${base}/assets/objects`, bytes)
    const rel = `/${path.relative(directory, file).split(path.sep).join('/')}`
    const ext = path.extname(file).toLowerCase()
    const mime = ext === '.html' ? 'text/html' : ext === '.css' ? 'text/css' : ext === '.js' ? 'text/javascript' : ext === '.png' ? 'image/png' : 'text/plain'
    manifestFiles.push({ path: rel, sha256: uploaded.digest, size: bytes.length, mime })
  }
  const uploadedManifest = await api('POST', `${base}/assets/manifests`, {
    schemaVersion: 1,
    files: manifestFiles,
    htmlHandling: 'auto-trailing-slash',
    notFoundHandling: 'none',
  })
  bindings.push({
    name: manifest.assets.binding,
    type: 'ASSETS',
    resourceId: uploadedManifest.digest,
    permissionRead: true,
    permissionWrite: false,
  })
}
const deployed = await api('POST', `${base}/deploy-source`, {
  compatibilityDate: manifest.compatibility_date ?? '2025-01-01',
  compatibilityFlags: manifest.compatibility_flags ?? [],
  modules,
  vars: manifest.vars ?? {},
  bindings,
  queueConsumers,
  crons: (manifest.triggers?.crons ?? []).map((expression, index) => ({ scheduleId: `conformance-${index}`, expression })),
  exportedClassNames,
  durableObjectClasses: exportedClassNames.map((className) => ({ className, enableSql: true })),
  assetsRouting: manifest.assets?.run_worker_first === true ? 'WORKER_FIRST' : manifest.assets ? 'ASSETS_FIRST' : undefined,
  assetsRunWorkerFirst: [],
})
await waitFor(async () => {
  const publication = (await api('GET', `${root}/publications/${deployed.revision}`)).publication
  if (publication?.ackStatus === 'REJECTED') throw new Error(`revision rejected: ${publication.ackReason}`)
  if (publication?.ackStatus === 'APPLIED') return true
  const list = (await api('GET', `${root}/publications?includeSystem=true&limit=200`)).publications
  for (const candidate of list.filter((row) => row.revision > deployed.revision && row.ackStatus === 'APPLIED')) {
    const newer = (await api('GET', `${root}/publications/${candidate.revision}`)).publication
    if (publicationContainsDeployment(newer, `${team}:${worker}`, deployed.version.versionId)) return true
  }
  return false
}, `publication ${deployed.revision} APPLIED`)
const detail = await api('GET', base)
const host = detail.hostnames.find((item) => item.kind === 'MANAGED')?.hostname
if (!host) throw new Error('managed worker hostname missing')
console.log(`OF_DEPLOY_RESOURCES=${JSON.stringify(resourceNames)}`)
console.log(`OF_CASE_HOSTNAME=${host}`)
