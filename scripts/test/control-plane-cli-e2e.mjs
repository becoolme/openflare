#!/usr/bin/env node
// Contract e2e for the control-plane CLI: real `of` binary against an
// in-process plane-shaped HTTP API. This checks CLI auth, paths, argument
// parsing, JSON unwrapping, and secret redaction without needing Docker.
import http from 'node:http'
import { spawn } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

const token = 'e2e-token-0123456789abcdef0123456789abcdef0123456789abcdef'
const workers = new Map()
const namespaces = new Map()
const kvOps = new Map()
  const aeOps = new Map()
const buckets = new Map()
const r2Ops = new Map()
const databases = new Map()
const d1Ops = new Map()

// Match the plane/runtime migration ordering contract closely enough for the
// ASCII fixture names: numeric leading path segments order numerically before
// unnumbered segments, then fall back lexicographically.
function compareD1MigrationPaths(a, b) {
  const numeric = (segment) => {
    const match = /^\s*([+-]?)(\d+)/.exec(segment)
    if (!match) return null
    return { negative: match[1] === '-', magnitude: BigInt(match[2]) }
  }
  const as = String(a).split('/')
  const bs = String(b).split('/')
  for (let i = 0; i < Math.min(as.length, bs.length); i += 1) {
    const an = numeric(as[i])
    const bn = numeric(bs[i])
    if (an && bn) {
      if (an.negative !== bn.negative) return an.negative ? -1 : 1
      const cmp = an.magnitude < bn.magnitude ? -1 : an.magnitude > bn.magnitude ? 1 : 0
      const ordered = an.negative ? -cmp : cmp
      if (ordered !== 0) return ordered
    } else if (an) return -1
    else if (bn) return 1
    if (as[i] !== bs[i]) return as[i] < bs[i] ? -1 : 1
  }
  return as.length - bs.length
}
const d1MigrationLedger = new Map()
const d1ImportAssets = new Map()
const queues = new Map()
const queueOps = new Map()
const assetObjects = new Map()
const assetManifests = new Map()
let assetObjectUploads = 0
let assetManifestUploads = 0
const flagshipApps = new Map()
const flagshipPuts = []
const publishCauses = []
const vectorizeIndexes = new Map()
const vectorizeOps = new Map()
const hyperdrives = new Map()
const pgTenants = new Map()
const k2Streams = new Map()
const k2Ops = new Map()
const k2Subscriptions = new Map()
let k2StreamCreates = 0
let k2SubscriptionCreates = 0
let k2BatchCreates = 0
let k2OpCreates = 0
let k2Return202 = false
const k2hex = (n) => n.toString(16).padStart(32, '0')
const k2key = (streamId, subscriptionId) => `${streamId}:${subscriptionId}`
const k2batchWire = (batch, hexContent) => ({
  batchId: batch?.batchId ?? null,
  leasedUntilMs: batch?.leasedUntilMs ?? null,
  records: (batch?.records ?? []).map((record) => ({
    ...record,
    content: hexContent ? record.content : Buffer.from(record.content, 'hex').toString('base64'),
  })),
})
const k2finish = (res, result, inline, status = 200) => {
  if (k2Return202) {
    const opId = `k2-op-${++k2OpCreates}`
    k2Ops.set(opId, { id: opId, kind: 'K2_OP', status: 'DONE', result, error: null })
    return json(res, 202, { opId, channel: 'cell', statusUrl: `/api/v1/cells/local/ops/${opId}` })
  }
  return json(res, status, inline)
}
let d1Creates = 0
let queueCreates = 0
const hyperdriveCredentialPuts = []
const pgCredentialPuts = []
const containers = new Map()
const containerCreateSecrets = []
const containerBuildDeployments = new Map()
const containerBuildEnvs = new Map()
const containerBuildEnvPuts = []
const containerBuildEnvDeletes = []
let containerBuildEnvConflictOnce = false
let containerBuildEnvRevision = 0
const containerGitBindings = new Map()
const containerGitBindingPuts = []
const secretsStoreRows = new Map()
const secretsStorePuts = []
const doClasses = new Map()
const workflowRows = new Map()
const workflowPosts = []
const workflowOps = new Map()
const requests = []
const secretPuts = []
const deployBodies = []
const cliOutput = []
let revision = 0
const json = (res, status, data, code = 'E2E') => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(status >= 400 ? { error: { code, message: data } } : { data }))
}
const publicBuildEnv = (state) => ({
  revision: state.revision,
  variables: state.variables.map((entry) => entry.secret
    ? { name: entry.name, secret: true }
    : { name: entry.name, secret: false, value: entry.value }),
})
const stepUpRequired = (res, action, label, resource) => {
  res.writeHead(403, { 'content-type': 'application/json' })
  res.end(JSON.stringify({
    data: null,
    error: {
      code: 'OF_STEP_UP_REQUIRED',
      message: 'Confirm it is you to continue.',
      action,
      label,
      methods: ['totp'],
      mode: 'always',
      resource,
    },
  }))
}
const wid = (team, name) => `${team}:${name}`
const workerOf = (parts) => {
  const i = parts.indexOf('workers')
  return workers.get(wid(parts[parts.indexOf('teams') + 1], decodeURIComponent(parts[i + 1] ?? '')))
}
// Scoped API keys mirror the real plane's model: `<resource>:read|write`
// scopes or `*`, derived from the LAST resource segment of the path.
// Surface outside that matrix is refused to keys outright — authentication
// passes, authorization denies. `/api/v1/identity` is the one exception
// post-openflare-control#228: introspection is read-only self-knowledge,
// so every authenticated key is admitted there and reads its own row.
const apiKeys = new Map()
// Optional per-key metadata for the introspection response; tests that do
// not care about rendering get deterministic defaults like any real row.
const apiKeyDetails = new Map()
// Flip off to simulate planes that predate key introspection: scoped keys
// are then authenticated at `/api/v1/identity` and refused with 403.
let identityIntrospection = true
const KEY_RESOURCES = ['workers', 'kv', 'd1', 'r2', 'queues', 'hyperdrive', 'workflows', 'durable-objects', 'domains', 'cells', 'teams', 'backups', 'edge', 'git-deploy', 'assets', 'containers']
const opScope = (opId) => {
  if (d1Ops.has(opId)) return 'd1:write'
  const kv = kvOps.get(opId)
  if (kv) return ['KV_GET', 'KV_LIST'].includes(kv.kind) ? 'kv:read' : 'kv:write'
  const r2 = r2Ops.get(opId)
  if (r2) return ['R2_LIST', 'R2_HEAD', 'R2_GET', 'R2_STATS'].includes(r2.kind) ? 'r2:read' : 'r2:write'
  if (queueOps.has(opId)) return 'queues:write'
  const workflow = workflowOps.get(opId)
  if (workflow) return workflow.kind === 'WF_GET' ? 'workflows:read' : 'workflows:write'
  if (aeOps.has(opId)) return 'cells:read'
  return null
}
const requiredScope = (method, pathname, body = {}) => {
  const segments = pathname.split('/').filter(Boolean)
  // Post-openflare-control#216: unified polling is authorized by the stored
  // op's originating kind, never by a blanket cells:read classification.
  if (segments.length === 6 && segments[2] === 'cells' && segments[4] === 'ops' && (method === 'GET' || method === 'HEAD')) {
    return opScope(decodeURIComponent(segments[5]))
  }
  // Resource op submission admits either resource direction at the outer
  // boundary and the route then requires the exact op kind. The net effect
  // for this mock is the exact kind requirement.
  if (method === 'POST' && segments.length === 8 && segments[2] === 'cells' && segments[7] === 'ops') {
    if (segments[4] === 'kv') return ['KV_GET', 'KV_LIST'].includes(body.kind) ? 'kv:read' : 'kv:write'
    if (segments[4] === 'r2') return ['R2_LIST', 'R2_HEAD', 'R2_GET', 'R2_STATS'].includes(body.kind) ? 'r2:read' : 'r2:write'
  }
  if (segments[2] === 'cells' && segments[4] === 'teams' && segments[6] === 'containers' && segments[8] === 'git-deploy') {
    return `containers:${method === 'GET' || method === 'HEAD' ? 'read' : 'write'}`
  }
  const resource = [...segments].reverse().find((s) => KEY_RESOURCES.includes(s))
  if (!resource) return null
  return `${resource}:${method === 'GET' || method === 'HEAD' ? 'read' : 'write'}`
}
const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x')
  const parts = u.pathname.split('/').filter(Boolean)
  requests.push(`${req.method} ${u.pathname}${u.search}`)
  const bearer = (req.headers.authorization ?? '').replace(/^Bearer /, '')
  const isMaster = bearer === token
  const keyScopes = apiKeys.get(bearer)
  if (req.method === 'GET' && u.pathname === '/api/v1/identity') {
    if (!isMaster && !keyScopes) return json(res, 401, 'bad token')
    if (keyScopes) {
      if (!identityIntrospection) {
        return json(res, 403, 'API keys may not use this part of the management surface')
      }
      const details = apiKeyDetails.get(bearer) ?? {}
      const label = details.label ?? 'e2e key'
      return json(res, 200, {
        login: `api-key:${label}`,
        authType: 'api-key',
        key: {
          id: details.id ?? 'e2ekeyid00000001',
          label,
          scopes: keyScopes,
          createdAt: details.createdAt ?? '2026-01-01T00:00:00.000Z',
          expiresAt: Object.hasOwn(details, 'expiresAt') ? details.expiresAt : null,
          lastUsedAt: details.lastUsedAt ?? null,
        },
      })
    }
    // Pre-introspection planes know nothing of authType either: with the
    // simulation flipped off, the master answer degrades to the bare login.
    return json(res, 200, identityIntrospection ? { login: 'admin', authType: 'master' } : { login: 'admin' })
  }
  const chunks = []
  req.on('data', (c) => chunks.push(c))
  req.on('end', () => {
    const rawBody = Buffer.concat(chunks)
    const assetUpload = parts[3] === 'local' && parts[4] === 'teams' && parts[6] === 'assets'
    const d1TransferUpload = parts[3] === 'local' && parts[4] === 'd1' && parts[5] === 'databases' && parts[7] === 'import-assets'
    const b = rawBody.length && !assetUpload && !d1TransferUpload ? JSON.parse(rawBody.toString('utf8')) : {}
    if (!isMaster && !keyScopes) return json(res, 401, 'bad token')
    if (keyScopes) {
      const need = requiredScope(req.method, u.pathname, b)
      if (!need || (!keyScopes.includes('*') && !keyScopes.includes(need))) {
        return json(res, 403, need ? `API key lacks the required scope '${need}'` : 'API keys may not use this part of the management surface')
      }
    }
    if (req.method === 'GET' && u.pathname === '/api/v1/cells') return json(res, 200, { cells: [{ cellId: 'local' }] })
    if (req.method === 'GET' && u.pathname === '/api/v1/teams') return json(res, 200, { teams: [] })
    if (req.method === 'POST' && u.pathname === '/api/v1/teams') return json(res, 201, { team: { teamId: b.teamId } })
    if (req.method === 'POST' && u.pathname === '/api/v1/cells/local/workers') {
      const key = wid(b.teamId, b.name)
      if (!workers.has(key)) workers.set(key, { name: b.name, team: b.teamId, secrets: new Map(), hostnames: [], versions: [], activeVersionId: null })
      const w = workers.get(key)
      return json(res, 201, { worker: { name: b.name, activeVersionId: w.activeVersionId } })
    }
    if (parts[3] === 'local' && parts[4] === 'teams' && parts[6] === 'assets') {
      const kind = parts[7]
      const digest = parts[8]
      if (req.method !== 'PUT' || !/^[0-9a-f]{64}$/.test(digest ?? '')) return json(res, 404, 'asset endpoint not found')
      const actual = createHash('sha256').update(rawBody).digest('hex')
      if (actual !== digest) return json(res, 400, 'digest mismatch')
      if (kind === 'objects') {
        assetObjectUploads += 1
        assetObjects.set(digest, Buffer.from(rawBody))
        return json(res, 201, { digest, bytes: rawBody.length })
      }
      if (kind === 'manifests') {
        let manifest
        try { manifest = JSON.parse(rawBody.toString('utf8')) } catch { return json(res, 400, 'bad manifest json') }
        for (const file of manifest.files ?? []) {
          if (!assetObjects.has(file.sha256)) return json(res, 400, `missing object ${file.sha256}`)
        }
        assetManifestUploads += 1
        assetManifests.set(digest, Buffer.from(rawBody))
        return json(res, 201, { digest, files: manifest.files.length })
      }
    }
    if (parts[3] === 'local' && parts[4] === 'kv' && parts[5] === 'namespaces') {
      const nsId = parts[6] ? decodeURIComponent(parts[6]) : null
      if (!nsId && req.method === 'GET') {
        const team = u.searchParams.get('teamId')
        return json(res, 200, { namespaces: [...namespaces.values()].filter((n) => !team || n.team_id === team).map((n) => ({ namespace_id: n.namespace_id, title: n.title, team_id: n.team_id })) })
      }
      if (!nsId && req.method === 'POST') {
        const namespace = { namespace_id: 'aaaaaaaaaaaaaaaaaaaaaaaaaa', title: b.title, team_id: b.teamId, data: new Map() }
        namespaces.set(namespace.namespace_id, namespace)
        return json(res, 201, { namespace: { namespace_id: namespace.namespace_id, title: namespace.title, team_id: namespace.team_id } })
      }
      const ns = namespaces.get(nsId)
      if (!ns) return json(res, 404, 'KV namespace not found')
      if (parts[7] === 'ops' && req.method === 'POST') {
        const payload = b.payload ?? {}
        let result
        if (b.kind === 'KV_PUT') {
          ns.data.set(payload.key, { value: payload.value, metadata: payload.metadata })
          result = { stored: true }
        } else if (b.kind === 'KV_GET') {
          const entry = ns.data.get(payload.key)
          result = entry
            ? { found: true, value: entry.value, valueBase64: Buffer.from(entry.value, 'utf8').toString('base64'), ...(entry.metadata ? { metadata: entry.metadata } : {}) }
            : { found: false }
        } else if (b.kind === 'KV_DELETE') {
          ns.data.delete(payload.key)
          result = { deleted: true }
        } else if (b.kind === 'KV_LIST') {
          const limit = payload.limit ?? 1000
          const keys = [...ns.data.keys()].filter((k) => !payload.prefix || k.startsWith(payload.prefix)).sort().slice(0, limit)
          result = { keys: keys.map((name) => ({ name })), complete: true, cursor: null }
        } else if (b.kind === 'KV_BULK_PUT') {
          for (const entry of payload.entries ?? []) ns.data.set(entry.key, { value: entry.value, metadata: entry.metadata })
          result = { stored: (payload.entries ?? []).length }
        } else if (b.kind === 'KV_BULK_DELETE') {
          for (const key of payload.keys ?? []) ns.data.delete(key)
          result = { deleted: (payload.keys ?? []).length }
        } else {
          return json(res, 400, 'unsupported kv op')
        }
        const opId = `kv-op-${kvOps.size + 1}`
        const markerKey = payload.key ?? payload.keys?.[0] ?? payload.entries?.[0]?.key
        const status = markerKey === 'force-fail' ? 'FAILED' : markerKey === 'force-pending' ? 'PENDING' : 'DONE'
        kvOps.set(opId, {
          id: opId,
          kind: b.kind,
          payload,
          status,
          result: status === 'DONE' ? result : null,
          error: status === 'FAILED' ? 'forced failure' : null,
        })
        return json(res, 202, { opId, channel: 'cell' })
      }
      if (!parts[7] && req.method === 'DELETE') {
        namespaces.delete(nsId)
        return json(res, 200, { deleted: true })
      }
    }
    if (parts[3] === 'local' && parts[4] === 'queues') {
      const queueId = parts[5] ? decodeURIComponent(parts[5]) : null
      if (!queueId && req.method === 'GET') {
        const team = u.searchParams.get('teamId')
        return json(res, 200, { queues: [...queues.values()].filter((x) => !team || x.team_id === team).map((x) => ({ queue_id: x.queue_id, name: x.name, team_id: x.team_id, delivery_delay_seconds: x.delivery_delay_seconds })) })
      }
      if (!queueId && req.method === 'POST') {
        const existing = [...queues.values()].find((x) => x.team_id === b.teamId && x.name === b.name)
        if (existing) return json(res, 200, { queue: existing })
        const queue = {
          queue_id: createHash('sha256').update(`queue:${b.teamId}:${b.name}:${++queueCreates}`).digest('hex').slice(0, 26),
          name: b.name,
          team_id: b.teamId,
          delivery_delay_seconds: b.deliveryDelaySeconds ?? null,
        }
        queues.set(queue.queue_id, queue)
        return json(res, 201, { queue })
      }
      const queue = queues.get(queueId)
      if (!queue) return json(res, 404, 'Queue not found')
      if (!parts[6] && req.method === 'PATCH') {
        queue.delivery_delay_seconds = b.deliveryDelaySeconds
        return json(res, 200, { queue })
      }
      const httpAction = parts.slice(6).join('/')
      if (req.method === 'POST' && ['consumer/http', 'messages/pull', 'messages/ack'].includes(httpAction)) {
        const opId = `queue-op-${queueOps.size + 1}`
        const status = httpAction === 'messages/pull' && b.batch_size === 99 ? 'FAILED'
          : httpAction === 'messages/pull' && b.batch_size === 100 ? 'PENDING' : 'DONE'
        const dlq = b.dead_letter_queue ? [...queues.values()].find((x) => x.name === b.dead_letter_queue) : null
        const result = httpAction === 'consumer/http'
          ? { enabled: b.enabled, max_retries: b.max_retries, deadLetterQueueId: b.enabled && dlq ? dlq.queue_id : null }
          : httpAction === 'messages/pull'
            ? { messages: [{ id: 'message-1', body: 'hello', lease_id: 'lease-1', attempts: 1 }], message_backlog_count: 1 }
            : { ackCount: b.acks.length, retryCount: b.retries.length }
        const kind = httpAction === 'consumer/http' ? 'QUEUE_HTTP_CONFIG' : httpAction === 'messages/pull' ? 'QUEUE_PULL' : 'QUEUE_ACK'
        queueOps.set(opId, { id: opId, kind, payload: b, status, result: status === 'DONE' ? result : null, error: status === 'FAILED' ? 'forced HTTP pull failure' : null })
        return json(res, 202, { opId, channel: 'cell' })
      }
      if (parts[6] === 'messages' && req.method === 'POST') {
        const opId = `queue-op-${queueOps.size + 1}`
        const marker = b.messages?.[0]?.body ?? ''
        const status = marker.includes('force-fail') ? 'FAILED' : marker.includes('force-pending') ? 'PENDING' : 'DONE'
        queueOps.set(opId, {
          id: opId,
          kind: 'QUEUE_SEND',
          payload: b,
          status,
          result: status === 'DONE' ? { sent: b.messages.length } : null,
          error: status === 'FAILED' ? 'forced failure' : null,
        })
        return json(res, 202, { opId, channel: 'cell', messages: b.messages.length })
      }
      if (parts[6] === 'stats' && req.method === 'GET') {
        return json(res, 200, { queueId, deliveryDelaySeconds: queue.delivery_delay_seconds, consumers: 0, producers: 0, backlog: 1, backlogBytes: 4, visible: 1, inFlight: 0, delayed: 0, oldestMessageAgeMs: 10, deadLetterDepth: 0, delivered: null, sampledAt: null })
      }
      if (!parts[6] && req.method === 'DELETE') {
        const referenced = [...workers.values()].some((w) => w.versions.some((v) =>
          (v.bindings ?? []).some((binding) => binding.type === 'QUEUE' && binding.resourceId === queueId) ||
          (v.queueConsumers ?? []).some((consumer) => consumer.queueId === queueId || consumer.deadLetterQueueId === queueId)
        ))
        if (referenced) return json(res, 409, 'Queue is referenced by a version')
        const opId = `queue-drop-${queueId}`
        queueOps.set(opId, { id: opId, kind: 'DROP', status: 'DONE', result: { success: true, dropped: true }, error: null })
        queues.delete(queueId)
        return json(res, 202, { opId, seq: 1, channel: 'cell', status: 'PURGE_PENDING' })
      }
    }
    if (parts[3] === 'local' && parts[4] === 'workflows' && parts[6] === 'instances' && req.method === 'GET') {
      const workflowName = decodeURIComponent(parts[5] ?? '')
      const rows = [...workflowRows.values()].filter((x) => x.name === workflowName)
      if (rows.length === 0) return json(res, 404, 'Workflow not found')
      return json(res, 200, {
        workflow: workflowName,
        instances: rows.map((x) => ({ id: 'inst-1', bytes: 4096, workerId: x.worker_id })),
        total: rows.length,
        storageBytes: 4096 * rows.length,
        truncated: false,
        sampledAt: '2026-01-01T00:00:00.000Z',
        waiting: false,
        note: 'instance ids are the engine class-dir file stems',
      })
    }
    if (parts[3] === 'local' && parts[4] === 'durable-objects' && parts[5] && req.method === 'GET') {
      const className = decodeURIComponent(parts[5])
      const declared = [...doClasses.values()].filter((x) => x.className === className)
      if (declared.length === 0) return json(res, 404, 'Durable Object class not found')
      if (parts[6] === 'stats') {
        return json(res, 200, {
          className,
          bindings: 1,
          instances: declared.length,
          storageBytes: 2048 * declared.length,
          truncated: false,
          sampledAt: '2026-01-01T00:00:00.000Z',
        })
      }
      if (parts[6] === 'instances') {
        return json(res, 200, {
          className,
          instances: [{ id: 'do-inst-1', bytes: 2048, workerId: declared[0].worker_id ?? 'w' }],
          total: declared.length,
          storageBytes: 2048,
          truncated: false,
          sampledAt: '2026-01-01T00:00:00.000Z',
          waiting: false,
        })
      }
    }
    if (parts[3] === 'local' && parts[4] === 'd1' && parts[5] === 'databases') {
      const dbId = parts[6] ? decodeURIComponent(parts[6]) : null
      if (!dbId && req.method === 'GET') {
        const team = u.searchParams.get('teamId')
        return json(res, 200, { databases: [...databases.values()].filter((x) => !team || x.team_id === team).map((x) => ({ database_id: x.database_id, name: x.name, team_id: x.team_id })) })
      }
      if (!dbId && req.method === 'POST') {
        const existing = [...databases.values()].find((x) => x.team_id === b.teamId && x.name === b.name)
        if (existing) return json(res, 200, { database: existing })
        const database = {
          database_id: createHash('sha256').update(`d1:${b.teamId}:${b.name}:${++d1Creates}`).digest('hex').slice(0, 26),
          name: b.name,
          team_id: b.teamId,
        }
        databases.set(database.database_id, database)
        return json(res, 201, { database })
      }
      const db = databases.get(dbId)
      if (!db) return json(res, 404, 'D1 database not found')
      const action = parts[7]
      if (action === 'migrations' && req.method === 'GET') {
        const applied = [...(d1MigrationLedger.get(dbId) ?? [])].sort(compareD1MigrationPaths).map((name) => ({ name, opId: null, appliedAt: '2026-01-01T00:00:00.000Z' }))
        if (parts[8] === 'status') {
          return json(res, 200, { applied, pending: [...d1Ops.values()].filter((x) => x.kind === 'MIGRATIONS_APPLY' && x.status === 'PENDING') })
        }
        return json(res, 200, { migrations: applied })
      }
      if (action === 'import-assets' && req.method === 'POST') {
        const inputSha256 = createHash('sha256').update(rawBody).digest('hex')
        if (parts[8] === 'csv') {
          const table = u.searchParams.get('table') ?? ''
          const rows = rawBody.toString('utf8').trim().split(/\r?\n/).length - 1
          const columns = rawBody.toString('utf8').split(/\r?\n/, 1)[0].split(',')
          const generated = Buffer.from(`INSERT INTO "${table}" VALUES (1);\n`)
          const assetId = `csvasset${String(d1ImportAssets.size + 1).padStart(18, '0')}`
          const asset = {
            table,
            rows,
            columns,
            inputBytes: rawBody.length,
            inputSha256: table === 'torn' ? '0'.repeat(64) : inputSha256,
            sha256: createHash('sha256').update(generated).digest('hex'),
            bytes: generated.length,
          }
          d1ImportAssets.set(assetId, asset)
          return json(res, 201, { assetId, ...asset })
        }
        return json(res, 404, 'not found')
      }
      if (action === 'import' && req.method === 'POST') {
        const asset = d1ImportAssets.get(b.assetId)
        if (!asset) return json(res, 404, 'D1 transfer asset not found')
        const opId = `d1-op-${d1Ops.size + 1}`
        d1Ops.set(opId, {
          id: opId,
          kind: 'IMPORT',
          payload: { assetId: b.assetId, sha256: asset.sha256, bytes: asset.bytes },
          status: 'DONE',
          result: { success: true, statements: asset.rows, rowsWritten: asset.rows },
          error: null,
        })
        return json(res, 202, { opId, channel: 'cell' })
      }
      if ((action === 'query' || action === 'migrations' || action === 'promote' || action === 'time-travel') && req.method === 'POST') {
        const kind = action === 'query' ? 'EXECUTE' : action === 'migrations' ? 'MIGRATIONS_APPLY' : action === 'time-travel' ? 'TIME_TRAVEL' : 'PROMOTE'
        let result
        let alreadyApplied = []
        let payload = b
        if (kind === 'EXECUTE') {
          result = String(b.sql).includes('sql-error')
            ? { success: false, error: 'near "missing": syntax error', code: 'OF_SQL_ERROR', retryable: false }
            : { results: [{ success: true, results: [], meta: { changes: b.sql.startsWith('insert') ? 1 : 0 } }] }
        } else if (kind === 'MIGRATIONS_APPLY') {
          const ledger = d1MigrationLedger.get(dbId) ?? new Set()
          d1MigrationLedger.set(dbId, ledger)
          alreadyApplied = (b.migrations ?? []).filter((x) => ledger.has(x.name)).map((x) => x.name)
          const pending = (b.migrations ?? []).filter((x) => !ledger.has(x.name))
          if (pending.length === 0) return json(res, 200, { status: 'NOOP', applied: [], alreadyApplied })
          payload = { ...b, migrations: pending }
          result = { applied: pending.map((x) => x.name) }
        } else if (kind === 'TIME_TRAVEL') {
          result = {
            databaseId: dbId,
            resolvedEpoch: 1,
            resolvedLsn: 41,
            previousEpoch: 1,
            previousLsn: 42,
            newEpoch: b.dryRun ? 1 : 2,
            newLsn: b.dryRun ? 42 : 43,
            previousBookmark: 'pb-e2e',
            newBookmark: b.dryRun ? null : 'nb-e2e',
            dryRun: b.dryRun === true,
          }
        } else {
          result = { success: true, promoted: true, epoch: (b.expectedEpoch ?? 1) + 1 }
        }
        const opId = `d1-op-${d1Ops.size + 1}`
        const migrationFailureIndex = kind === 'MIGRATIONS_APPLY'
          ? (payload.migrations ?? []).findIndex((x) => String(x.name).includes('force-fail'))
          : -1
        const marker = kind === 'EXECUTE'
          ? b.sql
          : kind === 'MIGRATIONS_APPLY'
            ? (payload.migrations ?? []).map((x) => x.name).join('\n')
            : (b.reason ?? '')
        const status = marker.includes('force-fail') ? 'FAILED' : marker.includes('force-pending') ? 'PENDING' : 'DONE'
        if (kind === 'MIGRATIONS_APPLY' && status === 'FAILED' && migrationFailureIndex >= 0) {
          result = { applied: payload.migrations.slice(0, migrationFailureIndex).map((x) => x.name) }
        }
        if (kind === 'MIGRATIONS_APPLY') {
          const ledger = d1MigrationLedger.get(dbId)
          for (const name of result.applied ?? []) ledger.add(name)
        }
        d1Ops.set(opId, {
          id: opId,
          kind,
          payload,
          status,
          result,
          error: status === 'FAILED' ? 'forced failure' : null,
        })
        return json(res, 202, { opId, channel: 'd1', alreadyApplied })
      }
      if (action === 'promotions' && req.method === 'GET') {
        return json(res, 200, {
          writer: { epoch: 2, addr: null, lsn: 42, updatedAt: '2026-01-01T00:00:00.000Z' },
          promotions: [...d1Ops.values()].filter((x) => x.kind === 'PROMOTE'),
        })
      }
      if (action === 'stats' && req.method === 'GET') {
        return json(res, 200, {
          databaseId: dbId,
          ops: d1Ops.size,
          pendingOps: [...d1Ops.values()].filter((x) => x.status === 'PENDING').length,
          failedOps: [...d1Ops.values()].filter((x) => x.status === 'FAILED').length,
          lastOpAt: null,
          pendingMigrations: 0,
          sizeBytes: 4096,
          pageCount: 1,
          pageSize: 4096,
          tableCount: 1,
          tables: ['t'],
          indexCount: 0,
          userVersion: 1,
          sampledAt: '2026-01-01T00:00:00.000Z',
        })
      }
      if (!action && req.method === 'GET') {
        return json(res, 200, { database: db })
      }
      if (!action && req.method === 'DELETE') {
        const referenced = [...workers.values()].some((w) => w.versions.some((v) => (v.bindings ?? []).some((binding) => binding.type === 'D1' && binding.resourceId === dbId)))
        if (referenced) return json(res, 409, 'D1 database is referenced by a version')
        const opId = `d1-drop-${dbId}`
        d1Ops.set(opId, { id: opId, kind: 'DROP', status: 'DONE', result: { success: true, dropped: true }, error: null })
        databases.delete(dbId)
        return json(res, 202, { opId, seq: 1, channel: 'cell', status: 'PURGE_PENDING' })
      }
    }
    if (parts[3] === 'local' && parts[4] === 'r2' && parts[5] === 'buckets') {
      const bucketName = parts[6] ? decodeURIComponent(parts[6]) : null
      if (!bucketName && req.method === 'GET') {
        const team = u.searchParams.get('teamId')
        return json(res, 200, { buckets: [...buckets.values()].filter((x) => !team || x.team_id === team).map((x) => ({ bucket_name: x.bucket_name, bucket_id: x.bucket_id, team_id: x.team_id })) })
      }
      if (!bucketName && req.method === 'POST') {
        const bucket = { bucket_name: b.bucketName, bucket_id: `of-${b.bucketName}`, team_id: b.teamId, data: new Map() }
        buckets.set(bucket.bucket_name, bucket)
        return json(res, 201, { bucket: { bucket_name: bucket.bucket_name, bucket_id: bucket.bucket_id, team_id: bucket.team_id } })
      }
      const bucket = buckets.get(bucketName)
      if (!bucket) return json(res, 404, 'R2 bucket not found')
      if (parts[7] === 'ops' && req.method === 'POST') {
        const payload = b.payload ?? {}
        const meta = (key, entry, full = false) => ({
          key,
          size: entry.body.length,
          etag: `etag-${key}`,
          uploaded: '2026-01-01T00:00:00.000Z',
          ...(entry.contentType ? { httpMetadata: { contentType: entry.contentType } } : {}),
          ...(full && entry.customMetadata ? { customMetadata: entry.customMetadata } : {}),
        })
        let result
        if (b.kind === 'R2_PUT') {
          const entry = { body: Buffer.from(payload.bodyBase64, 'base64'), contentType: payload.contentType, customMetadata: payload.customMetadata }
          bucket.data.set(payload.key, entry)
          result = { stored: true, etag: `etag-${payload.key}`, size: entry.body.length }
        } else if (b.kind === 'R2_HEAD') {
          const entry = bucket.data.get(payload.key)
          result = entry ? { found: true, object: meta(payload.key, entry, true) } : { found: false }
        } else if (b.kind === 'R2_GET') {
          const entry = bucket.data.get(payload.key)
          result = entry
            ? { found: true, object: meta(payload.key, entry, true), bodyBase64: entry.body.toString('base64'), body: entry.body.toString('utf8') }
            : { found: false }
        } else if (b.kind === 'R2_DELETE') {
          for (const key of payload.keys ?? []) bucket.data.delete(key)
          result = { deleted: (payload.keys ?? []).length }
        } else if (b.kind === 'R2_LIST') {
          const limit = payload.limit ?? 1000
          const prefix = payload.prefix ?? ''
          const delimiter = payload.delimiter
          const delimited = new Set()
          const objects = []
          const keys = [...bucket.data.keys()].filter((k) => k.startsWith(prefix) && (!payload.cursor || k > payload.cursor)).sort()
          for (const key of keys) {
            if (delimiter) {
              const rest = key.slice(prefix.length)
              const at = rest.indexOf(delimiter)
              if (at >= 0) {
                delimited.add(prefix + rest.slice(0, at + delimiter.length))
                continue
              }
            }
            objects.push(meta(key, bucket.data.get(key)))
          }
          result = {
            objects: objects.slice(0, limit),
            delimitedPrefixes: [...delimited].sort(),
            truncated: objects.length > limit,
            cursor: objects.length > limit ? objects[limit - 1].key : null,
          }
        } else {
          return json(res, 400, 'unsupported r2 op')
        }
        const opId = `r2-op-${r2Ops.size + 1}`
        const status = payload.key === 'force-fail' ? 'FAILED' : payload.key === 'force-pending' ? 'PENDING' : 'DONE'
        r2Ops.set(opId, {
          id: opId,
          kind: b.kind,
          payload,
          status,
          result: status === 'DONE' ? result : null,
          error: status === 'FAILED' ? 'forced failure' : null,
        })
        return json(res, 202, { opId, channel: 'cell' })
      }
      if (!parts[7] && req.method === 'DELETE') {
        if (bucketName === 'proxy-detach') {
          const opId = `r2-detach-${r2Ops.size + 1}`
          r2Ops.set(opId, {
            id: opId,
            kind: 'R2_PROXY_DETACH',
            payload: {},
            status: 'DONE',
            result: { emptyUploads: true },
            error: null,
          })
          buckets.delete(bucketName)
          return json(res, 202, { opId, channel: 'cell' })
        }
        buckets.delete(bucketName)
        return json(res, 200, { deleted: true })
      }
    }
    if (parts[3] === 'local' && parts[4] === 'hyperdrive') {
      const hdId = parts[5] ? decodeURIComponent(parts[5]) : null
      const publicHd = (row) => ({ ...row, credential_user: undefined, credential_password: undefined, credentialConfigured: row.credential_user != null })
      if (!hdId && req.method === 'GET') {
        const team = u.searchParams.get('teamId')
        return json(res, 200, { hyperdrives: [...hyperdrives.values()].filter((x) => !team || x.team_id === team).map(publicHd) })
      }
      if (!hdId && req.method === 'POST') {
        const key = `${b.teamId}:${b.name}`
        const existing = [...hyperdrives.values()].find((x) => x.team_id === b.teamId && x.name === b.name)
        if (existing) return json(res, 409, 'Hyperdrive already exists')
        const row = {
          hyperdrive_id: createHash('sha256').update(`local:${key}`).digest('hex').slice(0, 26),
          team_id: b.teamId,
          cluster_id: 'local',
          name: b.name,
          origin: b.origin,
          caching: b.caching ?? true,
          credential_user: b.credentials?.user ?? null,
          credential_password: b.credentials?.password ?? null,
        }
        hyperdrives.set(row.hyperdrive_id, row)
        return json(res, 201, { hyperdrive: publicHd(row) })
      }
      const row = hyperdrives.get(hdId)
      if (!row) return json(res, 404, 'Hyperdrive not found')
      if (!parts[6] && req.method === 'GET') return json(res, 200, { hyperdrive: publicHd(row) })
      if (!parts[6] && req.method === 'DELETE') {
        const resourceId = `ofdb:${hdId}`
        const referenced = [...workers.values()].some((w) => w.versions.some((v) => (v.bindings ?? []).some((binding) => binding.type === 'HYPERDRIVE' && binding.resourceId === resourceId)))
        if (referenced) return json(res, 409, 'Hyperdrive is referenced by a version')
        hyperdrives.delete(hdId)
        return json(res, 200, { deleted: true })
      }
      if (parts[6] === 'credential' && req.method === 'PUT') {
        row.credential_user = b.user
        row.credential_password = b.password
        hyperdriveCredentialPuts.push({ id: hdId, user: b.user, password: b.password })
        return json(res, 200, { credentialConfigured: true })
      }
      if (parts[6] === 'binding' && req.method === 'GET') {
        return json(res, 200, {
          binding: { type: 'HYPERDRIVE', resourceId: `ofdb:${hdId}` },
          credentialConfigured: row.credential_user != null,
          credentialNote: 'connection credentials are write-only in the plane and delivered only to the cell provider',
        })
      }
    }
    if (parts[3] === 'local' && parts[4] === 'pg') {
      const pgId = parts[5] ? decodeURIComponent(parts[5]) : null
      const publicPg = (row) => ({ ...row, credential_token: undefined, credential_version: undefined, credentialConfigured: row.credential_token != null })
      if (!pgId && req.method === 'GET') {
        const team = u.searchParams.get('teamId')
        return json(res, 200, { pgTenants: [...pgTenants.values()].filter((x) => !team || x.team_id === team).map(publicPg) })
      }
      if (!pgId && req.method === 'POST') {
        const key = `${b.teamId}:${b.name}`
        const existing = [...pgTenants.values()].find((x) => x.team_id === b.teamId && x.name === b.name)
        if (existing) return json(res, 409, 'PG tenant already exists')
        const row = {
          pg_id: createHash('sha256').update(`pg:${key}`).digest('hex').slice(0, 26),
          team_id: b.teamId,
          cluster_id: 'local',
          name: b.name,
          endpoint: b.endpoint,
          tenant_slug: b.tenantSlug,
          read_only: b.readOnly === true,
          credential_token: b.token ?? null,
          credential_version: 1,
        }
        pgTenants.set(row.pg_id, row)
        return json(res, 201, { pgTenant: publicPg(row) })
      }
      const row = pgTenants.get(pgId)
      if (!row) return json(res, 404, 'PG tenant not found')
      if (!parts[6] && req.method === 'GET') return json(res, 200, { pgTenant: publicPg(row) })
      if (!parts[6] && req.method === 'PATCH') {
        if (b.endpoint !== undefined) row.endpoint = b.endpoint
        if (b.tenantSlug !== undefined) row.tenant_slug = b.tenantSlug
        if (b.readOnly !== undefined) row.read_only = b.readOnly
        row.credential_version = (row.credential_version ?? 1) + 1
        return json(res, 200, { pgTenant: publicPg(row) })
      }
      if (!parts[6] && req.method === 'DELETE') {
        const resourceId = `ofpg:${pgId}`
        const referenced = [...workers.values()].some((w) => w.versions.some((v) => (v.bindings ?? []).some((binding) => binding.type === 'PG' && binding.resourceId === resourceId)))
        if (referenced) return json(res, 409, 'PG tenant is referenced by a version')
        pgTenants.delete(pgId)
        return json(res, 200, { deleted: true })
      }
      if (parts[6] === 'credential' && req.method === 'PUT') {
        row.credential_token = b.token
        pgCredentialPuts.push({ id: pgId, token: b.token })
        return json(res, 200, { credentialConfigured: true })
      }
      if (parts[6] === 'binding' && req.method === 'GET') {
        return json(res, 200, {
          binding: { type: 'PG', resourceId: `ofpg:${pgId}` },
          credentialConfigured: row.credential_token != null,
          credentialNote: 'PG tokens are write-only in the plane and delivered only to the cell provider',
        })
      }
    }
    if (parts[3] === 'local' && parts[4] === 'k2' && parts[5] === 'streams') {
      const streamId = parts[6] ? decodeURIComponent(parts[6]) : null
      if (!streamId && req.method === 'GET') {
        const team = u.searchParams.get('teamId')
        return json(res, 200, { streams: [...k2Streams.values()].filter((x) => !team || x.team_id === team) })
      }
      if (!streamId && req.method === 'POST') {
        if (!/^[A-Za-z0-9_-]{1,256}$/.test(b.name ?? '')) return json(res, 400, 'invalid K2 stream name')
        const existing = [...k2Streams.values()].find((x) => x.team_id === b.teamId && x.name === b.name)
        if (existing) return json(res, 200, { stream: existing })
        const stream = {
          stream_id: createHash('sha256').update(`k2:${b.teamId}:${b.name}:${++k2StreamCreates}`).digest('hex').slice(0, 32),
          team_id: b.teamId,
          cluster_id: 'local',
          name: b.name,
        }
        k2Streams.set(stream.stream_id, stream)
        return json(res, 201, { stream })
      }
      const stream = k2Streams.get(streamId)
      if (!stream) return json(res, 404, 'K2 stream not found')
      if (!parts[7] && req.method === 'GET') return json(res, 200, { stream })
      if (!parts[7] && req.method === 'DELETE') {
        const referenced = [...workers.values()].some((w) => w.versions.some((v) => (v.bindings ?? []).some((binding) => binding.type === 'K2' && binding.resourceId === streamId)))
        if (referenced) return json(res, 409, 'K2 stream is referenced by a version')
        const opId = `k2-drop-${streamId}`
        k2Ops.set(opId, { id: opId, kind: 'DROP', status: 'DONE', result: { success: true, dropped: true }, error: null })
        k2Streams.delete(streamId)
        return json(res, 202, { opId, seq: 1, channel: 'cell', status: 'PURGE_PENDING' })
      }
      if (parts[7] === 'subscriptions' && !parts[8]) {
        if (req.method === 'POST') {
          const existing = [...k2Subscriptions.values()].find((x) => x.streamId === streamId && x.subscription.name === b.name)
          if (existing) {
            if (existing.subscription.startAt !== b.startAt) return json(res, 422, 'K2 subscription name exists with different startAt', 'OF_K2_CONFLICT')
            return k2finish(res, { success: true, subscription: existing.subscription }, { subscription: existing.subscription }, 201)
          }
          const subscription = {
            id: k2hex(++k2SubscriptionCreates),
            name: b.name,
            startAt: b.startAt,
            createdMs: 1766000000000 + k2SubscriptionCreates,
          }
          k2Subscriptions.set(k2key(streamId, subscription.id), {
            streamId,
            subscription,
            pending: true,
            leases: new Map(),
          })
          return k2finish(res, { success: true, subscription }, { subscription }, 201)
        }
        if (req.method === 'GET') {
          const subscriptions = [...k2Subscriptions.values()]
            .filter((x) => x.streamId === streamId)
            .map((x) => x.subscription)
          return k2finish(res, { success: true, subscriptions }, { subscriptions })
        }
      }
      if (parts[7] === 'subscriptions' && parts[8]) {
        const subscriptionId = decodeURIComponent(parts[8])
        const state = k2Subscriptions.get(k2key(streamId, subscriptionId))
        if (!parts[9] && req.method === 'DELETE') {
          const deleted = state != null
          if (deleted) k2Subscriptions.delete(k2key(streamId, subscriptionId))
          if (!k2Return202 && !deleted) return json(res, 404, 'K2 subscription not found', 'OF_K2_SUBSCRIPTION_NOT_FOUND')
          return k2finish(res, { success: true, deleted }, { deleted: true })
        }
        if (!state) {
          const failure = { success: false, error: 'k2 not found', code: 'OF_K2_NOT_FOUND' }
          if (!k2Return202) return json(res, 404, 'k2 not found', 'OF_K2_NOT_FOUND')
          return k2finish(res, failure, null)
        }
        if (parts[9] === 'consume' && req.method === 'POST') {
          if (b.workerId === 'oversized-worker') {
            const oversizedBatch = '9'.repeat(32)
            const message = `k2 record seq 1 is too large for the consume response transport; batch ${oversizedBatch} is leased; ack the batch to skip the record, or nack it to leave it pending`
            const failure = { success: false, error: message, code: 'OF_K2_TOO_LARGE' }
            if (!k2Return202) return json(res, 413, message, 'OF_K2_TOO_LARGE')
            return k2finish(res, failure, null)
          }
          let lease = state.leases.get(b.workerId)
          if (!lease && state.pending) {
            lease = {
              batch: {
                batchId: k2hex(0x1000 + ++k2BatchCreates),
                leasedUntilMs: 1766000300000,
                records: [
                  { seq: 1, timestampMs: 1766000000000, content: '68656c6c6f', headers: { kind: 'e2e' } },
                  { seq: 2, timestampMs: 1766000000001, content: '00ff', headers: {} },
                ],
              },
            }
            state.pending = false
            state.leases.set(b.workerId, lease)
          }
          const batch = lease?.batch ?? null
          const rawBatch = k2batchWire(batch, true)
          return k2finish(res, { success: true, batch: rawBatch }, k2batchWire(batch, false))
        }
        if (parts[9] === 'batches' && parts[10] && parts[11] && req.method === 'POST') {
          const batchId = decodeURIComponent(parts[10])
          const action = parts[11]
          if (batchId === 'f'.repeat(32)) {
            const failure = { success: false, error: 'k2 lease lost', code: 'OF_K2_LEASE_LOST' }
            if (!k2Return202) return json(res, 409, 'k2 lease lost', 'OF_K2_LEASE_LOST')
            return k2finish(res, failure, null)
          }
          if (action === 'ack') {
            for (const [worker, lease] of state.leases) {
              if (lease.batch.batchId === batchId) state.leases.delete(worker)
            }
            return k2finish(res, { success: true }, { batchId, acked: true })
          }
          if (action === 'nack') {
            for (const [worker, lease] of state.leases) {
              if (lease.batch.batchId === batchId) {
                state.leases.delete(worker)
                state.pending = true
              }
            }
            return k2finish(res, { success: true }, { batchId, released: true })
          }
          if (action === 'extend') {
            return k2finish(res, { success: true, leasedUntilMs: 1766000300000 }, { leasedUntilMs: 1766000300000 })
          }
        }
      }
      if (parts[7] === 'config') {
        if (req.method === 'GET') {
          const config = { name: stream.name, retentionSeconds: stream.retentionSeconds ?? 604800 }
          return k2finish(res, { success: true, config }, { config })
        }
        if (req.method === 'PUT') {
          stream.retentionSeconds = b.retentionSeconds
          const config = { name: stream.name, retentionSeconds: b.retentionSeconds }
          return k2finish(res, { success: true }, { config })
        }
      }
      if (parts[7] === 'binding' && req.method === 'GET') {
        return json(res, 200, {
          binding: { type: 'K2', resourceId: streamId, permissionRead: true, permissionWrite: true },
        })
      }
    }
    if (parts[3] === 'local' && parts[4] === 'analytics' && parts[5] === 'query' && req.method === 'POST') {
      const marker = b.sql ?? ''
      const status = marker.includes('force-fail') ? 'FAILED' : 'DONE'
      const opId = `ae-op-${aeOps.size + 1}`
      aeOps.set(opId, {
        id: opId,
        kind: 'AE_QUERY',
        payload: { tenant: b.teamId, dataset: b.dataset, sql: b.sql },
        status,
        result: status === 'DONE' ? { rows_json: '[{"blob1":"a","v":2.0}]', rows: 1, truncated: false } : null,
        error: status === 'FAILED' ? 'forced failure' : null,
      })
      return json(res, 202, { opId, channel: 'cell' })
    }
    if (parts[3] === 'local' && parts[4] === 'ops' && req.method === 'GET') {
      const opId = decodeURIComponent(parts[5] ?? '')
      const op = kvOps.get(opId) ?? r2Ops.get(opId) ?? d1Ops.get(opId) ?? queueOps.get(opId) ?? vectorizeOps.get(opId) ?? workflowOps.get(opId) ?? k2Ops.get(opId) ?? aeOps.get(opId)
      if (!op) return json(res, 404, 'Op not found')
      return json(res, 200, { channel: 'cell', op })
    }
    if (parts[3] === 'local' && parts[4] === 'vectorize' && parts[5] === 'indexes') {
      const indexId = parts[6] ? decodeURIComponent(parts[6]) : null
      if (!indexId && req.method === 'GET') {
        const team = u.searchParams.get('teamId')
        return json(res, 200, { indexes: [...vectorizeIndexes.values()].filter((x) => !team || x.team_id === team) })
      }
      if (!indexId && req.method === 'POST') {
        const existing = [...vectorizeIndexes.values()].find((x) => x.team_id === b.teamId && x.name === b.name)
        if (existing) {
          if (existing.dimensions !== b.dimensions || existing.metric !== b.metric) return json(res, 409, 'Vectorize index dimensions/metric are immutable')
          return json(res, 200, { index: existing })
        }
        const index = {
          index_id: `v${String(vectorizeIndexes.size + 1).padStart(25, '0')}`,
          team_id: b.teamId,
          cluster_id: 'local',
          name: b.name,
          dimensions: b.dimensions,
          metric: b.metric,
        }
        vectorizeIndexes.set(index.index_id, index)
        return json(res, 201, { index })
      }
      const index = vectorizeIndexes.get(indexId)
      if (!index) return json(res, 404, 'Vectorize index not found')
      if (req.method === 'DELETE') {
        const referenced = [...workers.values()].some((w) => w.versions.some((v) => (v.bindings ?? []).some((binding) => binding.type === 'VECTORIZE' && binding.resourceId === indexId)))
        if (referenced) return json(res, 409, 'Vectorize index is referenced by a version')
        const opId = `vectorize-op-${vectorizeOps.size + 1}`
        vectorizeOps.set(opId, {
          id: opId,
          kind: 'STORAGE_PURGE',
          status: 'DONE',
          result: { purged: true, storage: 'vectorize', storageId: indexId },
          error: null,
        })
        vectorizeIndexes.delete(indexId)
        return json(res, 202, { opId, channel: 'cell', status: 'PURGE_PENDING' })
      }
    }
    if (parts[3] === 'local' && parts[4] === 'teams' && parts[6] === 'container-templates' && req.method === 'GET') {
      return json(res, 200, {
        templates: [
          { id: 'postgres', name: 'PostgreSQL', available: true, versions: [{ major: '18', image: 'postgres:18', default: true }] },
          { id: 'redis', name: 'Redis', available: true, versions: [{ major: '8', image: 'redis:8', default: true }] },
        ],
        publicTcp: true,
      })
    }
    if (parts[3] === 'local' && parts[4] === 'teams' && parts[6] === 'containers') {
      const team = decodeURIComponent(parts[5] ?? '')
      const name = parts[7] ? decodeURIComponent(parts[7]) : null
      const sub = parts[8] ?? ''
      if (!name && req.method === 'GET') {
        return json(res, 200, { containers: [...containers.values()].filter((x) => x.teamId === team) })
      }
      if (!name && req.method === 'POST') {
        if (!b.name || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(b.name)) return json(res, 400, 'Invalid request: name')
        if (!b.image) return json(res, 400, 'Invalid request: image')
        if (!Array.isArray(b.ports) || b.ports.length === 0) return json(res, 400, 'Invalid request: ports')
        // instance is required by the real plane (createContainerInput); the CLI must always send it
        if (!b.instance) return json(res, 400, 'Invalid request: instance')
        if (b.secrets !== undefined && (!Array.isArray(b.secrets) || b.secrets.some((entry) => !entry || typeof entry.name !== 'string' || typeof entry.value !== 'string'))) {
          return json(res, 400, 'Invalid request: secrets')
        }
        if ([...containers.values()].some((x) => x.teamId === team && x.name === b.name)) {
          return json(res, 409, 'Container name already exists')
        }
        containerCreateSecrets.push({ team, name: b.name, secrets: structuredClone(b.secrets ?? []) })
        const row = {
          teamId: team,
          name: b.name,
          image: b.image,
          ports: b.ports,
          replicas: b.replicas ?? 1,
          instance: b.instance,
          project: b.project ?? b.name,
          environment: b.environment ?? 'production',
          autoDomain: b.autoDomain === true,
          activeDeploymentId: `dep-${containers.size + 1}`,
          createdAt: new Date().toISOString(),
        }
        containers.set(`${team}/${b.name}`, row)
        containerBuildEnvs.set(`${team}/${b.name}`, { revision: `build-env-rev-${++containerBuildEnvRevision}`, variables: [] })
        return json(res, 201, { container: row, deployment: { deploymentId: row.activeDeploymentId, cause: 'CREATE' }, revision: 42 })
      }
      const row = containers.get(`${team}/${name}`)
      if (!row) return json(res, 404, 'Container not found', 'OF_CONTAINER_NOT_FOUND')
      if (sub === 'build-environment') {
        const key = `${team}/${name}`
        const state = containerBuildEnvs.get(key) ?? { revision: `build-env-rev-${++containerBuildEnvRevision}`, variables: [] }
        containerBuildEnvs.set(key, state)
        const variableName = parts[9] ? decodeURIComponent(parts[9]) : null
        const writeStepUp = (req.method === 'PUT' || req.method === 'DELETE') && name === 'stepapp'
        if (writeStepUp) {
          const action = req.method === 'DELETE' ? 'containers.build_environment.delete' : 'containers.build_environment.set'
          return stepUpRequired(res, action, `Update build environment for ${name}`, u.pathname)
        }
        const raced = containerBuildEnvConflictOnce && name === 'web' && (req.method === 'PUT' || req.method === 'DELETE')
        if (raced) {
          containerBuildEnvConflictOnce = false
          state.revision = `build-env-rev-${++containerBuildEnvRevision}`
          return json(res, 412, 'Build environment changed. Reload before saving.')
        }
        const expectMatch = `"${state.revision}"`
        if ((req.method === 'PUT' || req.method === 'DELETE') && req.headers['if-match'] !== expectMatch) {
          return json(res, 412, 'Build environment changed. Reload before saving.')
        }
        if (!variableName && req.method === 'GET') {
          return json(res, 200, publicBuildEnv(state))
        }
        if (!variableName && req.method === 'PUT') {
          if (!Array.isArray(b.variables)) return json(res, 400, 'Invalid request: variables')
          const previous = new Map(state.variables.map((entry) => [entry.name, entry]))
          const resolved = []
          for (const entry of b.variables) {
            if (!entry || typeof entry.name !== 'string' || typeof entry.secret !== 'boolean') return json(res, 400, 'Invalid request: variables')
            let value = entry.value
            if (entry.secret && value === undefined) value = previous.get(entry.name)?.value
            if (typeof value !== 'string') return json(res, 400, 'Invalid request: value')
            resolved.push({ name: entry.name, secret: entry.secret, value })
          }
          resolved.sort((a, z) => a.name.localeCompare(z.name))
          containerBuildEnvPuts.push({ name, ifMatch: req.headers['if-match'], variables: structuredClone(b.variables) })
          state.variables = resolved
          state.revision = `build-env-rev-${++containerBuildEnvRevision}`
          return json(res, 200, publicBuildEnv(state))
        }
        if (variableName && req.method === 'DELETE') {
          if (parts.length !== 10) return json(res, 404, 'not found')
          const before = state.variables.length
          state.variables = state.variables.filter((entry) => entry.name !== variableName)
          if (state.variables.length === before) return json(res, 404, 'Build variable not found')
          containerBuildEnvDeletes.push({ name, variableName, ifMatch: req.headers['if-match'] })
          state.revision = `build-env-rev-${++containerBuildEnvRevision}`
          return json(res, 200, { ...publicBuildEnv(state), name: variableName, deleted: true })
        }
        return json(res, 404, 'not found')
        }
      if (sub === 'git-deploy' && parts[9] === 'binding') {
        const key = `${team}/${name}`
        if (req.method === 'GET') {
          const binding = containerGitBindings.get(key)
          if (!binding) return json(res, 404, 'Git repository binding not found', 'OF_GIT_BINDING_NOT_FOUND')
          return json(res, 200, { binding })
        }
        if (req.method === 'PUT') {
          if (!b.installationId || !b.repository || !b.branch) return json(res, 400, 'Invalid request: installationId, repository and branch are required')
          if (b.installationId === '111111111') {
            return json(res, 403, 'GitHub installation is not owned by this team', 'OF_GIT_INSTALLATION_NOT_OWNED')
          }
          if (b.installationId === '222222222') {
            return json(res, 409, 'Image builds are disabled on this control plane', 'OF_IMAGE_BUILDS_DISABLED')
          }
          const [repositoryOwner, repositoryName] = String(b.repository).split('/')
          if (repositoryOwner !== 'OpenFlare-Test') {
            return json(res, 403, 'GitHub repository is outside the installation account', 'OF_GIT_REPOSITORY_NOT_OWNED')
          }
          if (Object.hasOwn(b.buildArgs ?? {}, 'BUILD_TOKEN')) {
            return json(res, 400, 'Build argument BUILD_TOKEN collides with a sealed build secret name', 'OF_BUILD_ARG_SECRET_COLLISION')
          }
          const existing = containerGitBindings.get(key)
          const rootDirectory = b.rootDirectory ?? '.'
          const dockerfilePath = b.dockerfilePath ?? `${rootDirectory === '.' ? '' : `${rootDirectory}/`}Dockerfile`
          const now = new Date().toISOString()
          const binding = {
            bindingId: existing?.bindingId ?? `gb${String(containerGitBindings.size + 1).padStart(24, '0')}`,
            provider: 'github',
            installationId: b.installationId,
            connectionId: null,
            teamId: team,
            cellId: 'local',
            targetType: 'app',
            target: { type: 'app', id: `ctr-${name}`, name },
            workerId: null,
            workerName: null,
            containerId: `ctr-${name}`,
            containerName: name,
            repositoryOwner,
            repositoryName,
            repository: b.repository,
            branch: b.branch,
            rootDirectory,
            watchPaths: b.watchPaths ?? [],
            strategy: b.strategy ?? 'auto',
            dockerfilePath,
            buildTarget: b.buildTarget ?? null,
            buildArgs: b.buildArgs ?? {},
            overrides: b.overrides ?? {},
            installCommand: null,
            buildCommand: null,
            status: 'ACTIVE',
            createdAt: existing?.createdAt ?? now,
            updatedAt: now,
          }
          containerGitBindings.set(key, binding)
          containerGitBindingPuts.push(JSON.parse(JSON.stringify(b)))
          return json(res, existing ? 200 : 201, { binding })
        }
        if (req.method === 'DELETE') {
          const binding = containerGitBindings.get(key)
          if (!binding) return json(res, 404, 'Git repository binding not found', 'OF_GIT_BINDING_NOT_FOUND')
          binding.status = 'DISABLED'
          binding.updatedAt = new Date().toISOString()
          return json(res, 200, { binding })
        }
      }
      if (!sub && req.method === 'GET') return json(res, 200, { container: row })
      if (!sub && req.method === 'DELETE') {
        containers.delete(`${team}/${name}`)
        containerBuildEnvs.delete(`${team}/${name}`)
        return json(res, 200, { deleted: true, revision: 43, purgedVolumes: u.searchParams.get('purgeVolumes') === '1' })
      }
      if (sub === 'restart' && req.method === 'POST') {
        return json(res, 200, { container: row, deployment: { deploymentId: 'dep-restart', cause: 'RESTART' }, revision: 44 })
      }
      if (sub === 'rollback' && req.method === 'POST') {
        if (!b.deploymentId) return json(res, 400, 'Invalid request: deploymentId')
        if (b.deploymentId === 'missing-dep') return json(res, 404, 'Deployment not found')
        return json(res, 200, { container: row, deployment: { deploymentId: b.deploymentId, cause: 'ROLLBACK' }, revision: 45 })
      }
      if (sub === 'deployments' && req.method === 'GET') {
        const deployments = containerBuildDeployments.get(`${team}/${name}`) ?? [
          { deploymentId: row.activeDeploymentId, cause: 'CREATE', active: true, createdAt: row.createdAt },
          { deploymentId: 'dep-older', cause: 'CREATE', active: false, createdAt: row.createdAt },
        ]
        const deploymentId = parts[9] ? decodeURIComponent(parts[9]) : null
        // A follow fixture turns terminal on the second deployment poll, so the
        // CLI has to keep polling and only print stages that exist by then.
        if (!deploymentId) {
          for (const deployment of deployments) {
            if (!deployment.followBuildId) continue
            deployment.followPolls = (deployment.followPolls ?? 0) + 1
            if (deployment.followPolls >= 2) {
              deployment.status = 'ACTIVE'
              deployment.imageDigest = `sha256:${'f'.repeat(64)}`
              deployment.build.status = 'SUCCEEDED'
              deployment.stageLogs = deployment.followStageLogs ?? []
            }
          }
        }
        if (deploymentId && parts[10] === 'logs') {
          const deployment = deployments.find((entry) => entry.deploymentId === deploymentId)
          if (!deployment) return json(res, 404, 'Deployment not found', 'OF_DEPLOYMENT_NOT_FOUND')
          if (!deployment.build) return json(res, 404, 'Image build not found for this deployment', 'OF_BUILD_NOT_FOUND')
          const stages = deployment.stageLogs ?? []
          if (!parts[11]) {
            return json(res, 200, {
              logs: stages.map((stage) => ({
                attempt: stage.attempt,
                stage: stage.stage,
                truncated: stage.truncated,
                bytes: Buffer.byteLength(stage.stdout ?? '') + Buffer.byteLength(stage.stderr ?? ''),
                createdAt: stage.createdAt,
              })),
            })
          }
          const attempt = Number(parts[11])
          const stage = parts[12]
          const log = stages.find((entry) => entry.attempt === attempt && entry.stage === stage)
          if (!log) return json(res, 404, 'Stage log not available', 'OF_BUILD_STAGE_LOG_NOT_FOUND')
          return json(res, 200, {
            log: {
              ...log,
              bytes: Buffer.byteLength(log.stdout ?? '') + Buffer.byteLength(log.stderr ?? ''),
            },
          })
        }
        return json(res, 200, { deployments })
      }
      if (sub === 'logs' && req.method === 'GET') {
        return json(res, 200, {
          logs: [{ id: '1', tsMs: 1, level: 'info', kind: 'stdout', message: `log line for ${name} q=${u.searchParams.get('q') ?? ''}` }],
          hasMore: false,
          nextCursor: null,
        })
      }
    }
    if (parts[3] === 'local' && parts[4] === 'teams' && parts[6] === 'secrets-store') {
      const team = parts[5]
      const storeId = parts[7] ? decodeURIComponent(parts[7]) : null
      const secretName = parts[8] ? decodeURIComponent(parts[8]) : null
      if (!storeId && req.method === 'GET') {
        return json(res, 200, {
          secrets: [...secretsStoreRows.entries()]
            .filter(([key]) => key.startsWith(`${team}:`))
            .map(([key, row]) => ({ store_id: key.split(':')[1], secret_name: key.split(':')[2], updated_at: row.updated_at })),
        })
      }
      if (!storeId || !secretName) return json(res, 404, 'not found')
      const hasWorker = [...workers.values()].some((w) => w.team === team)
      if (!hasWorker) return json(res, 404, 'Team has no worker on this cell')
      const key = `${team}:${storeId}:${secretName}`
      if (req.method === 'PUT') {
        secretsStoreRows.set(key, { value: b.value, updated_at: new Date().toISOString() })
        secretsStorePuts.push({ storeId, secretName, value: b.value })
        return json(res, 200, { storeId, secretName })
      }
      if (req.method === 'DELETE') {
        const referenced = [...workers.values()].some((w) => w.versions.some((v) => (v.bindings ?? []).some((binding) => binding.type === 'SECRETS_STORE' && binding.storeId === storeId && binding.secretName === secretName)))
        if (referenced) return json(res, 409, 'Secrets Store secret is referenced by a version')
        if (!secretsStoreRows.delete(key)) return json(res, 404, 'Secret not found')
        return json(res, 200, { deleted: true })
      }
    }
    if (req.method === 'POST' && u.pathname === '/api/v1/cells/local/publish') {
      publishCauses.push(b.cause)
      return json(res, 201, { revision: ++revision })
    }
    if (parts[3] === 'local' && parts[4] === 'teams' && parts[6] === 'flagship' && parts[7] === 'apps') {
      const team = parts[5]
      if (!parts[8] && req.method === 'GET') {
        return json(res, 200, {
          apps: [...flagshipApps.entries()]
            .filter(([key]) => key.startsWith(`${team}:`))
            .map(([key, config]) => ({ appId: key.slice(team.length + 1), config, updatedAt: null })),
        })
      }
      const appId = decodeURIComponent(parts[8] ?? '')
      if (req.method === 'PUT') {
        const hasWorker = [...workers.values()].some((w) => w.team === team)
        if (!hasWorker) return json(res, 404, 'Team has no worker on this cell')
        flagshipApps.set(`${team}:${appId}`, b.config)
        flagshipPuts.push({ appId, config: b.config })
        return json(res, 201, { appId })
      }
      if (req.method === 'DELETE') {
        const referenced = [...workers.values()].some((w) => w.versions.some((v) => (v.bindings ?? []).some((binding) => binding.type === 'FLAGSHIP' && binding.resourceId === appId)))
        if (referenced) return json(res, 409, 'Flagship app is referenced by a version')
        if (!flagshipApps.delete(`${team}:${appId}`)) return json(res, 404, 'Flagship app not found')
        return json(res, 200, { deleted: true })
      }
    }
    if (parts.includes('workers')) {
      const w = workerOf(parts)
      if (!w) return json(res, 404, 'Worker not found')
      const tail = parts.slice(parts.indexOf('workers') + 2)
      if (!tail.length && req.method === 'GET') return json(res, 200, { worker: { status: 'ACTIVE', activeVersionId: w.activeVersionId }, versions: w.versions, vars: [], secretKeys: [...w.secrets.keys()], hostnames: w.hostnames })
      if (!tail.length && req.method === 'DELETE') { workers.delete(wid(w.team, w.name)); return json(res, 200, { deleted: true, revision: ++revision }) }
      if (tail[0] === 'secrets') {
        if (req.method === 'GET') return json(res, 200, { keys: [...w.secrets.keys()] })
        const key = decodeURIComponent(tail[1] ?? '')
        if (req.method === 'PUT') { if (key === 'E2E_MOCK_FAIL') return json(res, 500, 'injected secret write failure'); w.secrets.set(key, b.value); secretPuts.push({ key, value: b.value }); return json(res, 200, { key, revision: ++revision }) }
        if (req.method === 'DELETE') { w.secrets.delete(key); return json(res, 200, { deleted: true, revision: ++revision }) }
      }
      if (tail[0] === 'durable-object-classes' && !tail[1] && req.method === 'GET') {
        const workerId = wid(w.team, w.name)
        return json(res, 200, {
          classes: [...doClasses.values()]
            .filter((row) => row.worker_id === workerId)
            .sort((a, b) => a.className.localeCompare(b.className))
            .map((row) => ({
              className: row.className,
              uniqueKey: row.uniqueKey,
              enableSql: row.enableSql,
              transferFromWorkerId: row.transferFromWorkerId ?? null,
            })),
        })
      }
      if (tail[0] === 'durable-object-classes' && tail[1] && tail[1] !== 'migrations' && req.method === 'DELETE') {
        const key = `${wid(w.team, w.name)}:${decodeURIComponent(tail[1])}`
        if (!doClasses.has(key)) return json(res, 404, 'Durable Object class not found')
        const referenced = [...workers.values()].some((candidate) => candidate.versions.some((version) => (version.bindings ?? []).some((binding) => binding.type === 'DO' && binding.resourceId === key)))
        if (referenced) return json(res, 409, 'Durable Object class is referenced by a version')
        doClasses.delete(key)
        return json(res, 200, { deleted: true, revision: ++revision })
      }
      if (tail[0] === 'durable-object-classes' && tail[1] === 'migrations' && req.method === 'POST') {
        const transfers = b.transferredClasses ?? []
        const nonTransferCount = (b.newClasses?.length ?? 0) + (b.newSqliteClasses?.length ?? 0) + (b.renamedClasses?.length ?? 0) + (b.deletedClasses?.length ?? 0)
        if (transfers.length > 0 && nonTransferCount > 0) return json(res, 400, 'transferredClasses must be applied in a dedicated durable-object migration')
        if (transfers.length === 0) {
          const ownerId = wid(w.team, w.name)
          for (const rename of b.renamedClasses ?? []) {
            const fromKey = `${ownerId}:${rename.from}`
            const toKey = `${ownerId}:${rename.to}`
            const row = doClasses.get(fromKey)
            if (!row) return json(res, 404, `Durable Object class not found: ${rename.from}`)
            if (doClasses.has(toKey)) return json(res, 409, `Durable Object class already exists: ${rename.to}`)
            doClasses.delete(fromKey)
            doClasses.set(toKey, { ...row, className: rename.to })
          }
          for (const className of b.deletedClasses ?? []) {
            doClasses.delete(`${ownerId}:${className}`)
          }
          return json(res, 200, { applied: true, revision: ++revision })
        }
        const seenSources = new Set()
        const seenTargets = new Set()
        for (const transfer of transfers) {
          if (typeof transfer?.from !== 'string' || typeof transfer?.fromScript !== 'string' || typeof transfer?.to !== 'string') {
            return json(res, 400, 'Invalid transferredClasses entry')
          }
          const sourceId = wid(w.team, transfer.fromScript)
          const targetId = wid(w.team, w.name)
          if (sourceId === targetId) return json(res, 400, 'A class cannot transfer from its own worker')
          const sourceKey = `${sourceId}:${transfer.from}`
          const targetKey = `${targetId}:${transfer.to}`
          if (seenSources.has(sourceKey) || seenTargets.has(targetKey)) return json(res, 400, 'transferredClasses entries must be unique')
          seenSources.add(sourceKey)
          seenTargets.add(targetKey)
        }
        for (const transfer of transfers) {
          const sourceId = wid(w.team, transfer.fromScript)
          const targetId = wid(w.team, w.name)
          if (!workers.has(sourceId)) return json(res, 400, 'Transfer source worker not found in this team/cell')
          const sourceKey = `${sourceId}:${transfer.from}`
          const targetKey = `${targetId}:${transfer.to}`
          const row = doClasses.get(sourceKey)
          if (!row) return json(res, 404, `Durable Object class not found: ${transfer.from}`)
          if (row.transferFromWorkerId) return json(res, 409, 'Durable Object class already has transfer lineage')
          if (doClasses.has(targetKey)) return json(res, 409, `Durable Object class already exists: ${transfer.to}`)
          const activelyReferenced = [...workers.values()].some((candidate) => {
            const active = candidate.versions.find((version) => version.versionId === candidate.activeVersionId)
            return (active?.bindings ?? []).some((binding) => binding.type === 'DO' && binding.resourceId === sourceKey)
          })
          if (activelyReferenced) return json(res, 409, 'Durable Object class is referenced by an active version; deploy referrers without the binding before transfer')
        }
        for (const transfer of transfers) {
          const sourceId = wid(w.team, transfer.fromScript)
          const targetId = wid(w.team, w.name)
          const sourceKey = `${sourceId}:${transfer.from}`
          const targetKey = `${targetId}:${transfer.to}`
          const row = doClasses.get(sourceKey)
          doClasses.delete(sourceKey)
          doClasses.set(targetKey, {
            ...row,
            worker_id: targetId,
            className: transfer.to,
            transferFromWorkerId: sourceId,
          })
        }
        return json(res, 200, { applied: true, revision: ++revision })
      }
      if (tail[0] === 'deploy-source' && req.method === 'POST') {
        deployBodies.push(b)
        const seenDoDeclarations = new Set()
        for (const declaration of b.durableObjectClasses ?? []) {
          if (typeof declaration?.className !== 'string' || typeof declaration?.enableSql !== 'boolean') {
            return json(res, 400, 'Invalid durable object class declaration')
          }
          if (seenDoDeclarations.has(declaration.className)) {
            return json(res, 400, 'Durable Object class is declared more than once')
          }
          seenDoDeclarations.add(declaration.className)
          const key = `${wid(w.team, w.name)}:${declaration.className}`
          const existing = doClasses.get(key)
          if (existing && existing.enableSql !== declaration.enableSql) {
            return json(res, 409, 'Durable Object class storage mode does not match the declared class')
          }
          if (!existing) {
            doClasses.set(key, {
              worker_id: wid(w.team, w.name),
              className: declaration.className,
              uniqueKey: createHash('sha256').update(key).digest('hex'),
              enableSql: declaration.enableSql,
              transferFromWorkerId: null,
            })
          }
        }
        for (const binding of b.bindings ?? []) {
          if (binding.type === 'ASSETS' && !assetManifests.has(binding.resourceId)) {
            return json(res, 400, 'Asset manifest is not uploaded')
          }
          if (binding.type === 'DO') {
            const sep = String(binding.resourceId ?? '').lastIndexOf(':')
            const declaringId = sep === -1 ? '' : binding.resourceId.slice(0, sep)
            const className = sep === -1 ? '' : binding.resourceId.slice(sep + 1)
            if (!workers.has(declaringId)) return json(res, 400, 'DO binding declaring worker is not in this team/cell')
            if (!doClasses.has(`${declaringId}:${className}`)) return json(res, 400, `Durable Object class is not declared: ${className}`)
          }
        }
        const jsonVars = {}
        for (const [key, value] of Object.entries(b.vars ?? {})) {
          if (typeof value !== 'string') jsonVars[key] = value
        }
        const v = {
          versionId: b.versionId,
          bundleSha256: 'e2e-digest',
          status: 'ACTIVE',
          bindings: b.bindings ?? [],
          queueConsumers: b.queueConsumers ?? [],
          tag: b.tag ?? '',
          jsonVars: Object.keys(jsonVars).length > 0 ? jsonVars : null,
          cache: null,
        }
        if (!w.versions.some((x) => x.versionId === v.versionId)) w.versions.unshift(v)
        w.activeVersionId = v.versionId
        return json(res, 200, { version: v, bundleDigest: 'e2e-digest', activated: true, revision: ++revision })
      }
      if (tail[0] === 'workflows') {
        const workerId = wid(w.team, w.name)
        if (!tail[1] && req.method === 'GET') {
          return json(res, 200, { workflows: [...workflowRows.values()].filter((x) => x.worker_id === workerId) })
        }
        if (!tail[1] && req.method === 'POST') {
          if (b.scriptName) {
            const target = workers.get(wid(w.team, b.scriptName))
            if (!target?.activeVersionId) return json(res, 404, 'scriptName worker not found')
          }
          const key = `${workerId}:${b.name}`
          const existing = workflowRows.get(key)
          const row = {
            workflow_id: existing?.workflow_id ?? `w${createHash('sha256').update(key).digest('hex').slice(0, 25)}`,
            worker_id: workerId,
            team_id: w.team,
            cluster_id: 'local',
            name: b.name,
            class_name: b.className,
            binding: b.binding ?? b.name,
            unique_key: createHash('sha256').update(`${workerId}:workflow:${b.name}`).digest('hex'),
            limits_steps: b.limitsSteps ?? null,
            admission_mode: b.admissionMode ?? null,
            queue_depth_limit: b.queueDepthLimit ?? null,
            service_worker_id: b.scriptName && b.scriptName !== w.name ? wid(w.team, b.scriptName) : null,
            success_retention_ms: null,
            error_retention_ms: null,
            concurrency_limit: null,
          }
          workflowRows.set(key, row)
          workflowPosts.push({ workerId, body: b })
          return json(res, 201, { workflow: row, revision: ++revision })
        }
        if (tail[1] && tail[2] === 'stats' && req.method === 'GET') {
          const workflowName = decodeURIComponent(tail[1])
          const row = workflowRows.get(`${workerId}:${workflowName}`)
          if (!row) return json(res, 404, 'Workflow not found')
          return json(res, 200, {
            workflow: workflowName,
            className: row.class_name,
            ops: workflowOps.size,
            pendingOps: [...workflowOps.values()].filter((x) => x.status === 'PENDING').length,
            failedOps: [...workflowOps.values()].filter((x) => x.status === 'FAILED').length,
            instances: 2,
            storageBytes: 8192,
            truncated: false,
            sampledAt: '2026-01-01T00:00:00.000Z',
            runningInstances: null,
            waitingInstances: null,
            completedInstances: null,
            erroredInstances: null,
          })
        }
        if (tail[1] && tail[2] === 'ops' && req.method === 'POST') {
          const workflowName = decodeURIComponent(tail[1])
          if (!workflowRows.has(`${workerId}:${workflowName}`)) return json(res, 404, 'Workflow not found')
          const opId = `wf-op-${workflowOps.size + 1}`
          const marker = b.instanceId ?? ''
          const status = marker.includes('force-fail') ? 'FAILED' : marker.includes('force-pending') ? 'PENDING' : 'DONE'
          workflowOps.set(opId, {
            id: opId,
            kind: b.kind,
            payload: b,
            status,
            result: status === 'DONE' ? {
              kind: b.kind,
              workflow: workflowName,
              instanceId: b.instanceId ?? null,
              params: b.params ?? null,
              action: b.action ?? null,
              eventType: b.eventType ?? null,
              payloadEcho: b.payload ?? null,
            } : null,
            error: status === 'FAILED' ? 'forced failure' : null,
          })
          return json(res, 202, { opId, channel: 'cell' })
        }
        if (tail[1] && req.method === 'DELETE') {
          const key = `${workerId}:${decodeURIComponent(tail[1])}`
          if (!workflowRows.delete(key)) return json(res, 404, 'Workflow not found')
          return json(res, 200, { deleted: true, revision: ++revision })
        }
      }
      if (tail[0] === 'versions' && req.method === 'GET') return json(res, 200, { versions: w.versions })
      if (tail[0] === 'versions' && tail[2] === 'activate' && req.method === 'POST') { w.activeVersionId = decodeURIComponent(tail[1]); return json(res, 200, { workerId: wid(w.team, w.name), versionId: w.activeVersionId, activated: true, revision: ++revision }) }
      if (tail[0] === 'hostnames') {
        if (req.method === 'POST') {
          const taken = [...workers.values()].some((other) => other !== w && other.hostnames.some((x) => x.hostname === b.hostname))
          if (taken) return json(res, 409, 'Hostname already claimed')
          if (!w.hostnames.some((x) => x.hostname === b.hostname)) {
            w.hostnames.push({ hostname: b.hostname, status: 'VERIFIED', kind: 'CUSTOM' })
          }
          return json(res, 201, { hostname: b.hostname, revision: ++revision })
        }
        if (req.method === 'DELETE') {
          const h = decodeURIComponent(tail[1] ?? '')
          const before = w.hostnames.length
          w.hostnames = w.hostnames.filter((x) => x.hostname !== h)
          if (w.hostnames.length === before) return json(res, 404, 'Hostname not found')
          return json(res, 200, { deleted: true, revision: ++revision })
        }
      }
    }
    if (req.method === 'GET' && u.pathname === '/api/v1/cells/local/logs') return json(res, 200, { logs: [{ workerId: u.searchParams.get('workerId'), message: 'GET /probe', status: 200 }] })
    json(res, 404, 'not found')
  })
})
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
const port = server.address().port
const tmp = mkdtempSync(join(tmpdir(), 'of-plane-e2e-'))
const env = { ...process.env, OF_CONFIG_HOME: join(tmp, 'cfg') }
const target = process.env.CARGO_TARGET_DIR || 'target'
const exe = process.platform === 'win32' ? 'of.exe' : 'of'
const of = resolve(process.env.OF_BIN || join(target, 'debug', exe))
const spawnOf = (args, input = '', cwd, extraEnv = {}) => new Promise((resolve, reject) => {
  const child = spawn(of, args, { env: { ...env, ...extraEnv }, ...(cwd ? { cwd } : {}) })
  let stdout = ''
  let stderr = ''
  child.stdout.on('data', (c) => (stdout += c))
  child.stderr.on('data', (c) => (stderr += c))
  child.on('error', reject)
  child.on('close', (status) => {
    cliOutput.push(stdout, stderr)
    resolve({ status, stdout, stderr })
  })
  // Most commands never read stdin. An immediate failure can therefore
  // close the pipe before a secret-bearing invocation writes to
  // it; the child result, not this transport race, is what the assertions
  // need to judge.
  child.stdin.on('error', (err) => {
    if (err.code !== 'EPIPE') reject(err)
  })
  child.stdin.end(input)
})
// Keep the contract fixtures focused on plane behaviour: destructive
// commands are exercised explicitly by the Rust cli_contract test, so the
// helper supplies the non-interactive --yes confirmation here.
const DESTRUCTIVE_PREFIXES = [
  'containers build-env delete',
  'containers delete',
  'd1 delete',
  'd1 import',
  'd1 migrations apply',
  'd1 time-travel',
  'delete',
  'durable-objects delete',
  'durable-objects rename',
  'durable-objects transfer',
  'flagship delete',
  'hostnames rm',
  'hyperdrive delete',
  'k2 delete',
  'k2 unsubscribe',
  'kv bulk delete',
  'kv key delete',
  'kv namespace delete',
  'pg delete',
  'queues delete',
  'r2 bucket delete',
  'r2 object delete',
  'secret rm',
  'secrets-store delete',
  'vectorize delete',
  'versions prune',
  'workflows delete',
]
const withConfirmation = (args) => {
  let prefix = ''
  let destructive = false
  for (const arg of args) {
    if (arg === '--' || arg.startsWith('-')) break
    prefix = prefix ? `${prefix} ${arg}` : arg
    if (DESTRUCTIVE_PREFIXES.includes(prefix)) destructive = true
  }
  if (!destructive || args.includes('--yes')) return args
  const endOfOptions = args.indexOf('--')
  return endOfOptions === -1
    ? [...args, '--yes']
    : [...args.slice(0, endOfOptions), '--yes', ...args.slice(endOfOptions)]
}
const run = async (args, input = '', cwd, extraEnv) => {
  args = withConfirmation(args)
  const r = await spawnOf(args, input, cwd, extraEnv)
  if (r.status !== 0) {
    throw new Error(`of ${args.join(' ')} failed\nstdout:${r.stdout}\nstderr:${r.stderr}`)
  }
  return r.stdout
}
const runErr = async (args, input = '', cwd, extraEnv) => {
  args = withConfirmation(args)
  const r = await spawnOf(args, input, cwd, extraEnv)
  if (r.status === 0) throw new Error(`of ${args.join(' ')} unexpectedly succeeded\nstdout:${r.stdout}`)
  return r.stderr || r.stdout
}

try {
  mkdirSync(join(tmp, 'w'))
  writeFileSync(join(tmp, 'w', 'main.js'), 'export default { async fetch() { return new Response("ok") } }\n')
  writeFileSync(join(tmp, 'w', 'of.toml'), 'name="e2e"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[secrets]\nAPI_KEY="API_REF"\n')
  mkdirSync(join(tmp, 'defaultw'))
  writeFileSync(join(tmp, 'defaultw', 'main.js'), 'export default { async fetch() { return new Response("ok") } }\n')
  writeFileSync(join(tmp, 'defaultw', 'of.toml'), 'name="default-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n')
  writeFileSync(join(tmp, 'secrets'), 'API_REF=super-secret-value\nDIRECT=other-secret\n')
  writeFileSync(join(tmp, 'kv-file.txt'), 'file-value\n')
  writeFileSync(join(tmp, 'r2-binary.bin'), Buffer.from([0, 1, 2, 255]))
  const r2Large = Buffer.alloc(4 * 1024 * 1024)
  for (let i = 0; i < r2Large.length; i++) r2Large[i] = (i * 131 + 17) % 256
  writeFileSync(join(tmp, 'r2-large.bin'), r2Large)
  writeFileSync(join(tmp, 'r2-oversize.bin'), Buffer.alloc(4 * 1024 * 1024 + 1, 0x5a))
  writeFileSync(join(tmp, 'query.sql'), 'select 1')
  writeFileSync(join(tmp, '001.sql'), 'create table t (id integer primary key)')
  writeFileSync(join(tmp, '002.sql'), 'insert into t values (1)')
  writeFileSync(join(tmp, 'migrations.json'), JSON.stringify([{ name: '002_json', sql: 'insert into t values (1)' }]))
  mkdirSync(join(tmp, 'd1proj', 'migrations'), { recursive: true })
  writeFileSync(join(tmp, 'd1proj', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'd1proj', 'wrangler.toml'), 'name="d1proj"\nmain="main.js"\ncompatibility_date="2024-09-25"\n\n[[d1_databases]]\nbinding="DB"\ndatabase_name="cli-db"\n')
  writeFileSync(join(tmp, 'd1proj', 'migrations', '003_dir.sql'), 'create table dir_loaded (id integer)')
  writeFileSync(join(tmp, 'd1proj', 'migrations', '000_blank.sql'), '  \n')
  mkdirSync(join(tmp, 'd1proj', 'migrations', '9_nested'), { recursive: true })
  mkdirSync(join(tmp, 'd1proj', 'migrations', '10_nested'), { recursive: true })
  writeFileSync(join(tmp, 'd1proj', 'migrations', '9_nested', 'migration.sql'), 'create table nested_nine (id integer)')
  writeFileSync(join(tmp, 'd1proj', 'migrations', '10_nested', 'migration.sql'), 'create table nested_ten (id integer)')
  mkdirSync(join(tmp, 'd1proj', 'migrations', 'deep', '11_deepest'), { recursive: true })
  mkdirSync(join(tmp, 'd1proj', 'migrations', 'deep', '12_later'), { recursive: true })
  writeFileSync(join(tmp, 'd1proj', 'migrations', 'deep', '11_deepest', 'migration.sql'), 'create table deep_eleven (id integer)')
  writeFileSync(join(tmp, 'd1proj', 'migrations', 'deep', '12_later', 'migration.sql'), 'create table deep_twelve (id integer)')
  // minimatch `dot: false`: wildcards never match dot segments, so neither
  // file is discovered in the flat (*.sql) or nested (*/migration.sql)
  // phase. The exact applied-name assertions below fail if either leaks in.
  writeFileSync(join(tmp, 'd1proj', 'migrations', '.hidden.sql'), 'create table hidden_flat (id integer)')
  mkdirSync(join(tmp, 'd1proj', 'migrations', '.dotdir'), { recursive: true })
  writeFileSync(join(tmp, 'd1proj', 'migrations', '.dotdir', 'migration.sql'), 'create table hidden_nested (id integer)')
  for (const project of ['d1empty', 'd1whitespace']) {
    mkdirSync(join(tmp, project, 'migrations'), { recursive: true })
    writeFileSync(join(tmp, project, 'main.js'), 'export default {}\n')
    writeFileSync(join(tmp, project, 'wrangler.toml'), `name="${project}"\nmain="main.js"\ncompatibility_date="2024-09-25"\n\n[[d1_databases]]\nbinding="DB"\ndatabase_name="cli-db"\n`)
  }
  writeFileSync(join(tmp, 'd1whitespace', 'migrations', '000_blank.sql'), '  \n\t\n')
  mkdirSync(join(tmp, 'qc'))
  writeFileSync(join(tmp, 'qc', 'main.js'), 'export default { async fetch() { return new Response("ok") }, async queue() {} }\n')
  writeFileSync(join(tmp, 'qc', 'of.toml'), 'name="qc-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[[queueConsumers]]\nqueue="cli-queue"\ndeadLetterQueue="cli-dlq"\nmaxBatchSize=5\nmaxBatchTimeoutMs=1000\nmaxRetries=2\nretryDelaySeconds=3\nmaxConcurrency=4\n\n[bindings]\nversionMetadata="CF_VERSION_METADATA"\nworkerLoaders=["LOADER"]\nunsafeEvals=["UNSAFE"]\nimages=["IMAGES"]\nbrowser=["BROWSER"]\n\n[bindings.analyticsEngine]\nAE="weather"\n\n[bindings.ratelimit]\nRL={namespaceId="1001",limit=1500,period=60}\n\n[bindings.sendEmail]\nEMAIL={allowedSenderAddresses=["ops@example.com"],allowedDestinationAddresses=["a@example.com","b@example.com"]}\nPIN={destinationAddress="test@example.com"}\n\n[bindings.flagship]\nFLAGS="checkout"\n\n[bindings.vectorize]\nVECTORIZE={index_name="docs-index",dimensions=3,metric="cosine"}\n\n[bindings.hyperdrive]\nDB="edge-db"\n\n[bindings.pg]\nPG="edge-pg"\n\n[bindings.k2]\nSTREAM="events_01"\n\n[bindings.secretsStore]\nSECRET={storeId="default",secretName="api-key"}\n\n[observability]\nenabled=true\nlogsEnabled=true\nheadSamplingRatePpm=250000\ninvocationLogs=false\n\n[[tailConsumers]]\nservice="tail-target"\n\n[[streamingTailConsumers]]\nservice="stream-target"\n\n[quotas]\ncpuMs=100\nmemoryMb=128\nsubrequests=50\noutboundConnections=8\n\n[bindings.service]\nSVC="tail-target"\nRPC={service="stream-target",entrypoint="Api",props={z=1,region="test"}}\n')
  writeFileSync(join(tmp, 'qc', 'flagship.json'), JSON.stringify({
    checkout: {
      flags: {
        newCheckout: {
          type: 'boolean',
          enabled: true,
          variants: { on: true, off: false },
          defaultVariant: 'off',
        },
      },
    },
  }))
  for (const target of ['tail-target', 'stream-target']) {
    mkdirSync(join(tmp, target))
    writeFileSync(join(tmp, target, 'main.js'), 'export default {}\n')
    writeFileSync(join(tmp, target, 'of.toml'), `name="${target}"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n`)
  }
  mkdirSync(join(tmp, 'wf'))
  writeFileSync(join(tmp, 'wf', 'main.js'), 'import { WorkflowEntrypoint } from "cloudflare:workers";\nexport class OrderFlow extends WorkflowEntrypoint { async run() {} }\nexport default { async fetch() { return new Response("ok") } }\n')
  writeFileSync(join(tmp, 'wf', 'of.toml'), 'name="wf-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[[workflows]]\nname="order-flow"\nbinding="WF"\nclassName="OrderFlow"\nlimitsSteps=10\nadmissionMode="queue"\nqueueDepthLimit=250\n')
  mkdirSync(join(tmp, 'wf-bad'))
  writeFileSync(join(tmp, 'wf-bad', 'main.js'), 'export class OrderFlow { async run() {} }\nexport default {}\n')
  writeFileSync(join(tmp, 'wf-bad', 'of.toml'), 'name="wf-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[[workflows]]\nname="order-flow"\nbinding="WF"\nclassName="OrderFlow"\n')
  mkdirSync(join(tmp, 'wf-missing-target'))
  writeFileSync(join(tmp, 'wf-missing-target', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'wf-missing-target', 'of.toml'), 'name="wf-missing-target-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[[workflows]]\nname="order-flow"\nbinding="WF"\nclassName="OrderFlow"\nscriptName="missing-target"\n')
  mkdirSync(join(tmp, 'wf-collide'))
  writeFileSync(join(tmp, 'wf-collide', 'main.js'), 'import { WorkflowEntrypoint } from "cloudflare:workers";\nexport class OrderFlow extends WorkflowEntrypoint { async run() {} }\nexport default {}\n')
  writeFileSync(join(tmp, 'wf-collide', 'of.toml'), 'name="wf-collide-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[vars]\nWF="x"\n\n[[workflows]]\nname="order-flow"\nbinding="WF"\nclassName="OrderFlow"\n')
  mkdirSync(join(tmp, 'do-provider'))
  writeFileSync(join(tmp, 'do-provider', 'main.js'), `export class ProvidedDO {}
export default {}
`)
  writeFileSync(join(tmp, 'do-provider', 'wrangler.toml'), `name="do-provider"
main="main.js"
compatibility_date="2024-09-25"
no_bundle=true

[[migrations]]
tag="v1"
new_sqlite_classes=["ProvidedDO"]
`)
  mkdirSync(join(tmp, 'do-consumer'))
  writeFileSync(join(tmp, 'do-consumer', 'main.js'), `export default {}
`)
  writeFileSync(join(tmp, 'do-consumer', 'wrangler.toml'), `name="do-consumer"
main="main.js"
compatibility_date="2024-09-25"
no_bundle=true

[durable_objects]
bindings=[{name="PROVIDED",class_name="ProvidedDO",script_name="do-provider"}]
`)
  mkdirSync(join(tmp, 'do-owner'))
  writeFileSync(join(tmp, 'do-owner', 'main.js'), `export class Counter {}
export class KvCounter {}
export default {}
`)
  writeFileSync(join(tmp, 'do-owner', 'wrangler.toml'), `name="do-owner"
main="main.js"
compatibility_date="2024-09-25"
no_bundle=true

[durable_objects]
bindings=[{name="COUNTER",class_name="Counter"}]

[[migrations]]
tag="v1"
new_sqlite_classes=["Counter"]

[[migrations]]
tag="v2"
new_classes=["KvCounter"]
`)
  mkdirSync(join(tmp, 'containersw'))
  writeFileSync(join(tmp, 'containersw', 'main.js'), `export class ContainerActor {}
export default {}
`)
  writeFileSync(join(tmp, 'containersw', 'wrangler.toml'), `name="containers-worker"
main="main.js"
compatibility_date="2026-04-01"
no_bundle=true

[durable_objects]
bindings=[{name="CONTAINER_ACTOR",class_name="ContainerActor"}]

[[migrations]]
tag="v1"
new_sqlite_classes=["ContainerActor"]

[[containers]]
class_name="ContainerActor"
image="nginx@sha256:${'a'.repeat(64)}"
`)
  mkdirSync(join(tmp, 'assetsw'))
  mkdirSync(join(tmp, 'assetsw', 'public'))
  writeFileSync(join(tmp, 'assetsw', 'main.js'), 'export default { async fetch() { return new Response("worker") } }\n')
  writeFileSync(join(tmp, 'assetsw', 'public', 'index.html'), '<h1>asset</h1>\n')
  writeFileSync(join(tmp, 'assetsw', 'public', 'app.js'), 'console.log("asset")\n')
  writeFileSync(join(tmp, 'assetsw', 'of.toml'), 'name="assets-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[assets]\ndir="public"\nbinding="ASSETS"\nassetsFirst=true\nbasePath="/blog/"\nrunWorkerFirst=["/api/*","!/assets/*"]\nhtmlHandling="none"\nnotFoundHandling="404-page"\n')
  mkdirSync(join(tmp, 'assetpre'))
  writeFileSync(join(tmp, 'assetpre', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'assetpre', 'of.toml'), `name="asset-pre-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings.assets]\nPRECOMPUTED="${'d'.repeat(64)}"\n`)
  mkdirSync(join(tmp, 'assetmissing'))
  writeFileSync(join(tmp, 'assetmissing', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'assetmissing', 'of.toml'), `name="asset-missing-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings.assets]\nMISSING="${'e'.repeat(64)}"\n`)
  mkdirSync(join(tmp, 'assetcombo'))
  mkdirSync(join(tmp, 'assetcombo', 'public'))
  writeFileSync(join(tmp, 'assetcombo', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'assetcombo', 'public', 'index.html'), 'combo\n')
  writeFileSync(join(tmp, 'assetcombo', 'of.toml'), `name="asset-combo-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[assets]\ndir="public"\nbinding="ASSETS"\nassetsFirst=true\n\n[bindings.assets]\nPRECOMPUTED="${'d'.repeat(64)}"\n`)
  mkdirSync(join(tmp, 'typedvars'))
  writeFileSync(join(tmp, 'typedvars', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'typedvars', 'wrangler.json'), JSON.stringify({
    name: 'typed-vars',
    main: 'main.js',
    compatibility_date: '2024-09-25',
    no_bundle: true,
    vars: { STR: 'x', NUM: 42, OBJ: { nested: true }, ARR: [1, 'x'], NIL: null },
  }))
  mkdirSync(join(tmp, 'typedvars-bad'))
  writeFileSync(join(tmp, 'typedvars-bad', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'typedvars-bad', 'wrangler.json'), JSON.stringify({
    name: 'typed-vars-bad',
    main: 'main.js',
    compatibility_date: '2024-09-25',
    no_bundle: true,
    vars: { TOO_BIG: { payload: 'x'.repeat(17 * 1024) } },
  }))
  mkdirSync(join(tmp, 'qc-bad'))
  writeFileSync(join(tmp, 'qc-bad', 'main.js'), 'export default {}\n')
  mkdirSync(join(tmp, 'hostw'))
  writeFileSync(join(tmp, 'hostw', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'hostw', 'wrangler.toml'), 'name="host-worker"\nmain="main.js"\ncompatibility_date="2024-09-25"\nno_bundle=true\n')
  mkdirSync(join(tmp, 'hostauto'))
  writeFileSync(join(tmp, 'hostauto', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'hostauto', 'wrangler.toml'), 'name="host-auto-worker"\nmain="main.js"\ncompatibility_date="2024-09-25"\nno_bundle=true\nroutes=[{pattern="first.example.com",custom_domain=true}]\n')
  mkdirSync(join(tmp, 'hostnative'))
  writeFileSync(join(tmp, 'hostnative', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'hostnative', 'of.toml'), 'name="host-native-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\nhostnames=["native.example.com"]\n')
  mkdirSync(join(tmp, 'hostconflict'))
  writeFileSync(join(tmp, 'hostconflict', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'hostconflict', 'wrangler.toml'), 'name="host-conflict-worker"\nmain="main.js"\ncompatibility_date="2024-09-25"\nno_bundle=true\nroutes=[{pattern="first.example.com",custom_domain=true}]\n')
  mkdirSync(join(tmp, 'missing'))
  writeFileSync(join(tmp, 'missing', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'missing', 'of.toml'), 'name="e2e-missing"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[secrets]\nAPI_KEY="API_REF"\n')
  const badToken = 'bad-token-0123456789abcdef0123456789abcdef0123456789'
  await runErr(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'e2e', '--cell', 'local', '--team', 'e2e'], `${badToken}\n`)
  assert.equal(existsSync(join(tmp, 'cfg', 'config.json')), false)
  await run(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'e2e', '--cell', 'local', '--team', 'e2e'], `${token}\n`)
  const configPath = join(tmp, 'cfg', 'config.json')
  assert.equal(statSync(configPath).mode & 0o777, 0o600)
  assert.equal(JSON.parse(readFileSync(configPath, 'utf8')).profiles.e2e.token, token)

  // ── deploy target resolution (milestone 2) ─────────────────────────
  // With no target flags at all, deploy uses the current profile (e2e)
  // rather than falling back to a guessed local or standalone target.
  const defaultDeploy = JSON.parse(await run(['deploy', '--json', join(tmp, 'defaultw')]))
  assert.equal(defaultDeploy.cellId, 'local')
  assert.equal(defaultDeploy.teamId, 'e2e')
  assert.equal(defaultDeploy.worker, 'default-worker')
  // Without --json the same deploy prints a short human summary.
  const humanDeploy = await run(['deploy', join(tmp, 'defaultw')])
  assert.match(humanDeploy, /^✓ Deployed default-worker\n {2}version {4}\S+/)
  assert.doesNotMatch(humanDeploy, /cellId|bundleDigest/)

  // With no profile store, the same invocation fails before any network
  // I/O and points at login plus the fully explicit escape hatch.
  const emptyCfg = join(tmp, 'empty-cfg')
  const requestsBeforeNoProfile = requests.length
  const noProfile = await runErr(['deploy', join(tmp, 'defaultw')], '', undefined, { OF_CONFIG_HOME: emptyCfg, OF_PROFILE: '' })
  assert.match(noProfile, /run `of login` first/)
  assert.match(noProfile, /--site/)
  assert.match(noProfile, /--token-file/)
  assert.match(noProfile, /--cell/)
  assert.match(noProfile, /--team/)
  assert.equal(requests.length, requestsBeforeNoProfile)

  // ── login/profile credential surface (milestone 1) ──────────────────
  // `--site` is the target-site alias of `--url`; the master token gets
  // full identity introspection back in the login output.
  const aliasedLogin = JSON.parse(await run(['login', '--site', `http://127.0.0.1:${port}`, '--profile', 'aliased', '--cell', 'local', '--team', 'alias-team'], `${token}\n`))
  assert.equal(aliasedLogin.identity, 'admin')
  assert.equal(aliasedLogin.credentialShape, 'opaque')
  assert.match(await runErr(['login', '--site', `http://127.0.0.1:${port}`, '--url', 'http://127.0.0.1:1', '--profile', 'x'], `${token}\n`), /disagree/)

  // whoami verifies the master token and reports the honest identity.
  const masterWho = JSON.parse(await run(['whoami', '--profile', 'e2e']))
  assert.equal(masterWho.credential.kind, 'master-token')
  assert.equal(masterWho.credential.valid, true)
  assert.equal(masterWho.credential.identity, 'admin')
  assert.equal(masterWho.credential.introspection, 'full')
  assert.deepEqual(masterWho.cells, ['local'])

  // Selection precedence: the flag beats OF_PROFILE, which beats the
  // config's current profile (whoami reports the profile it used).
  assert.equal(JSON.parse(await run(['whoami'], '', undefined, { OF_PROFILE: 'aliased' })).profile, 'aliased')
  assert.equal(JSON.parse(await run(['whoami', '--profile', 'e2e'], '', undefined, { OF_PROFILE: 'aliased' })).profile, 'e2e')

  // Deploy uses the same profile precedence. The aliased profile points
  // at a different team, so the winning profile is visible in the result.
  const envProfileDeploy = JSON.parse(await run(['deploy', '--json', '--name', 'profile-env-worker', join(tmp, 'defaultw')], '', undefined, { OF_PROFILE: 'aliased' }))
  assert.equal(envProfileDeploy.teamId, 'alias-team')
  const flagProfileDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', '--name', 'profile-flag-worker', join(tmp, 'defaultw')], '', undefined, { OF_PROFILE: 'aliased' }))
  assert.equal(flagProfileDeploy.teamId, 'e2e')

  // Explicit context flags win over the selected profile's login-time
  // defaults without editing the stored profile.
  const teamOverrideDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', '--team', 'override-team', '--name', 'team-override-worker', join(tmp, 'defaultw')]))
  assert.equal(teamOverrideDeploy.cellId, 'local')
  assert.equal(teamOverrideDeploy.teamId, 'override-team')

  // `--url` keeps its documented standalone-management meaning. A plane
  // profile flag in the same invocation is rejected rather than ignored.
  const requestsBeforeMixedMode = requests.length
  assert.match(
    await runErr(['deploy', '--url', 'http://127.0.0.1:9090', '--profile', 'e2e', join(tmp, 'defaultw')]),
    /standalone management endpoint/,
  )
  assert.equal(requests.length, requestsBeforeMixedMode)

  // A wildcard scoped API key logs in normally. Post-openflare-control#228
  // the identity endpoint introspects keys: login already reports the
  // composite key identity, and whoami renders the key row the plane
  // volunteers — label, scopes, and the expiry with its relative rendering.
  const starKey = `ofk_${'a'.repeat(48)}`
  apiKeys.set(starKey, ['*'])
  const starExpires = new Date(Date.now() + (90 * 86_400 + 2 * 3_600) * 1000).toISOString()
  apiKeyDetails.set(starKey, {
    id: 'starkeyid00000001',
    label: 'e2e star key',
    createdAt: '2026-01-02T03:04:05.000Z',
    expiresAt: starExpires,
  })
  const starLogin = JSON.parse(await run(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'starkey', '--cell', 'local', '--team', 'e2e'], `${starKey}\n`))
  assert.equal(starLogin.credentialShape, 'api-key')
  assert.equal(starLogin.identity, 'api-key:e2e star key')
  const starWho = JSON.parse(await run(['whoami', '--profile', 'starkey']))
  assert.equal(starWho.credential.kind, 'api-key')
  assert.equal(starWho.credential.valid, true)
  assert.equal(starWho.credential.identity, 'api-key:e2e star key')
  assert.equal(starWho.credential.introspection, 'full')
  assert.deepEqual(starWho.cells, ['local'])
  assert.equal(starWho.credential.key.id, 'starkeyid00000001')
  assert.equal(starWho.credential.key.label, 'e2e star key')
  assert.deepEqual(starWho.credential.key.scopes, ['*'])
  assert.equal(starWho.credential.key.createdAt, '2026-01-02T03:04:05.000Z')
  assert.equal(starWho.credential.key.expiresAt, starExpires)
  assert.equal(starWho.credential.key.expiresIn, 'in 90 days')
  assert.equal(starWho.credential.key.lastUsedAt, null)

  // A narrow CI-style key (workers:write only) cannot enumerate cells or
  // teams. Without --cell the error names the missing scope; with both
  // explicit the profile is saved with unverified-context warnings —
  // the credential itself is still verified through the identity probe.
  // Introspection is self-knowledge: the narrow key reads its own row
  // although it cannot read a single resource listing. No expiry was
  // minted, and the rendering says exactly that rather than inventing one.
  const narrowKey = `ofk_${'b'.repeat(48)}`
  apiKeys.set(narrowKey, ['workers:write'])
  apiKeyDetails.set(narrowKey, { label: 'e2e narrow ci' })
  assert.match(await runErr(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'narrowkey', '--team', 'e2e'], `${narrowKey}\n`), /cells:read/)
  const narrowLogin = await spawnOf(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'narrowkey', '--cell', 'local', '--team', 'e2e'], `${narrowKey}\n`)
  assert.equal(narrowLogin.status, 0, narrowLogin.stderr)
  assert.match(narrowLogin.stderr, /trusting unverified --cell/)
  assert.match(narrowLogin.stderr, /trusting unverified --team/)
  assert.equal(JSON.parse(readFileSync(configPath, 'utf8')).profiles.narrowkey.cellId, 'local')
  const narrowWho = JSON.parse(await run(['whoami', '--profile', 'narrowkey']))
  assert.equal(narrowWho.credential.valid, true)
  assert.equal(narrowWho.credential.kind, 'api-key')
  assert.equal(narrowWho.cells, null)
  assert.equal(narrowWho.credential.introspection, 'full')
  assert.equal(narrowWho.credential.key.label, 'e2e narrow ci')
  assert.deepEqual(narrowWho.credential.key.scopes, ['workers:write'])
  assert.equal(narrowWho.credential.key.expiresAt, null)
  assert.equal(narrowWho.credential.key.expiresIn, null)

  // Pre-introspection planes refuse keys at the identity endpoint and
  // know nothing of authType. whoami degrades honestly against them: the
  // 403 still proves the credential, the kind falls back to the token
  // shape, and no key object is invented. The master token keeps its
  // login-based classification there as well.
  identityIntrospection = false
  try {
    const legacyKeyWho = JSON.parse(await run(['whoami', '--profile', 'narrowkey']))
    assert.equal(legacyKeyWho.credential.valid, true)
    assert.equal(legacyKeyWho.credential.kind, 'api-key')
    assert.equal(legacyKeyWho.credential.introspection, 'denied')
    assert.equal(legacyKeyWho.credential.identity, null)
    assert.equal(legacyKeyWho.credential.key, null)
    const legacyMasterWho = JSON.parse(await run(['whoami', '--profile', 'e2e']))
    assert.equal(legacyMasterWho.credential.kind, 'master-token')
    assert.equal(legacyMasterWho.credential.identity, 'admin')
    assert.equal(legacyMasterWho.credential.key, null)
  } finally {
    identityIntrospection = true
  }

  // Scoped-key deploy is honest about the exact authorization failure:
  // workers:write alone cannot read the existing-worker state deploy
  // needs. The error names the missing scope and the remediation instead
  // of surfacing a bare 403. Widening the same key makes deploy succeed.
  const missingScope = await runErr(['deploy', '--profile', 'narrowkey', '--name', 'scoped-worker', join(tmp, 'defaultw')])
  assert.match(missingScope, /missing permission/)
  assert.match(missingScope, /workers:read/)
  assert.equal(workers.has('e2e:scoped-worker'), false)
  apiKeys.set(narrowKey, ['workers:read', 'workers:write'])
  const scopedDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'narrowkey', '--name', 'scoped-worker', join(tmp, 'defaultw')]))
  assert.equal(scopedDeploy.worker, 'scoped-worker')
  assert.equal(scopedDeploy.teamId, 'e2e')
  assert.equal(workers.get('e2e:scoped-worker').versions.length, 1)

  // A forged ofk-shaped token never reaches discovery and is never
  // written: the probe's 401 fails the login before any config write.
  const forgedKey = `ofk_${'f'.repeat(48)}`
  assert.match(await runErr(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'forged', '--cell', 'local', '--team', 'e2e'], `${forgedKey}\n`), /rejected/)
  assert.equal(JSON.parse(readFileSync(configPath, 'utf8')).profiles.forged, undefined)

  // Revocation is honest: the key disappears plane-side, whoami reports
  // valid:false in machine-readable form and exits non-zero.
  apiKeys.delete(narrowKey)
  const revokedWho = await spawnOf(['whoami', '--profile', 'narrowkey'])
  assert.notEqual(revokedWho.status, 0)
  assert.equal(JSON.parse(revokedWho.stdout).credential.valid, false)

  // Deploy gets the same honest rejection with a login remediation, and
  // the stored credential is never echoed back. A per-invocation plane
  // token file then overrides that revoked profile credential.
  const revokedDeploy = await runErr(['deploy', '--profile', 'narrowkey', '--name', 'revoked-worker', join(tmp, 'defaultw')])
  assert.match(revokedDeploy, /rejected this credential/)
  assert.match(revokedDeploy, /of login/)
  assert(!revokedDeploy.includes(narrowKey))
  const overrideKey = `ofk_${'c'.repeat(48)}`
  apiKeys.set(overrideKey, ['workers:read', 'workers:write'])
  const overrideKeyPath = join(tmp, 'plane-key.override')
  writeFileSync(overrideKeyPath, `${overrideKey}\n`)
  chmodSync(overrideKeyPath, 0o600)
  const tokenOverrideDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'narrowkey', '--token-file', overrideKeyPath, '--name', 'token-override-worker', join(tmp, 'defaultw')]))
  assert.equal(tokenOverrideDeploy.worker, 'token-override-worker')
  assert.equal(tokenOverrideDeploy.teamId, 'e2e')

  // All four target fields explicit need no profile store at all. This is
  // the CI escape hatch; absent fields still fail closed as tested above.
  const explicitDeploy = JSON.parse(await run(
    ['deploy', '--json', '--site', `http://127.0.0.1:${port}`, '--token-file', overrideKeyPath, '--cell', 'local', '--team', 'explicit-team', '--name', 'explicit-worker', join(tmp, 'defaultw')],
    '',
    undefined,
    { OF_CONFIG_HOME: emptyCfg, OF_PROFILE: '' },
  ))
  assert.equal(explicitDeploy.cellId, 'local')
  assert.equal(explicitDeploy.teamId, 'explicit-team')
  assert.equal(explicitDeploy.worker, 'explicit-worker')

  // An unreachable profile target is a transport error with a checkable
  // site/network remediation, not a credential or validation failure.
  const cfgWithUnreachable = JSON.parse(readFileSync(configPath, 'utf8'))
  cfgWithUnreachable.profiles.unreachable = {
    ...cfgWithUnreachable.profiles.e2e,
    url: 'http://127.0.0.1:1',
  }
  writeFileSync(configPath, JSON.stringify(cfgWithUnreachable))
  const unreachable = await runErr(['deploy', '--profile', 'unreachable', '--name', 'unreachable-worker', join(tmp, 'defaultw')])
  assert.match(unreachable, /could not reach the plane/)
  assert.match(unreachable, /target site and network/)

  // `of profiles` lists what is stored; `of logout` removes exactly one
  // profile and re-login state for the rest is untouched.
  const listing = await run(['profiles'])
  for (const name of ['e2e', 'aliased', 'starkey', 'narrowkey']) assert.match(listing, new RegExp(name))
  await run(['logout', '--profile', 'aliased'])
  assert.equal(JSON.parse(readFileSync(configPath, 'utf8')).profiles.aliased, undefined)
  assert.match(await runErr(['whoami', '--profile', 'aliased']), /does not exist|no profile/)
  const deploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', '--tag', 'release-7', '--secrets-file', join(tmp, 'secrets'), join(tmp, 'w')]))
  assert.equal(deploy.secretsUploaded, 2)
  assert(!JSON.stringify(deploy).includes('super-secret-value'))
  assert(!JSON.stringify(deployBodies.at(-1)).includes('super-secret-value'))
  assert.equal(Object.hasOwn(deployBodies.at(-1), 'quotas'), false)
  assert.equal(deployBodies.at(-1).tag, 'release-7')
  assert.equal(secretPuts.find((x) => x.key === 'API_KEY')?.value, 'super-secret-value')
  assert.equal(secretPuts.find((x) => x.key === 'DIRECT')?.value, 'other-secret')
  await run(['secret', 'put', '--profile', 'e2e', '--worker', 'e2e', 'EXTRA'], 'extra-value\n')
  const keys = JSON.parse(await run(['secret', 'ls', '--profile', 'e2e', '--worker', 'e2e'])).keys
  assert.deepEqual(keys.sort(), ['API_KEY', 'DIRECT', 'EXTRA'].sort())
  await run(['secret', 'rm', '--profile', 'e2e', '--worker', 'e2e', 'EXTRA'])
  assert.deepEqual(JSON.parse(await run(['secret', 'ls', '--profile', 'e2e', '--worker', 'e2e'])).keys.sort(), ['API_KEY', 'DIRECT'].sort())
  // `of secret bulk`: JSON object via stdin, dotenv via file, validation before any write.
  const bulkJson = JSON.parse(await run(
    ['secret', 'bulk', '--profile', 'e2e', '--worker', 'e2e', '-'],
    '{"BULK_A":"va","BULK_B":"vb","DIRECT":null}',
  ))
  assert.deepEqual(bulkJson.created, ['BULK_A', 'BULK_B'])
  assert.deepEqual(bulkJson.deleted, ['DIRECT'])
  assert.equal(secretPuts.find((x) => x.key === 'BULK_A')?.value, 'va')
  assert.equal(secretPuts.find((x) => x.key === 'BULK_B')?.value, 'vb')
  assert(!JSON.stringify(bulkJson).includes('"va"') && !JSON.stringify(bulkJson).includes('"vb"'))
  {
    const keysAfterBulk = JSON.parse(await run(['secret', 'ls', '--profile', 'e2e', '--worker', 'e2e'])).keys
    assert.deepEqual(keysAfterBulk.sort(), ['API_KEY', 'BULK_A', 'BULK_B'].sort())
  }
  // dotenv via a file: quotes, escapes, comments, export prefix, last-wins duplicates.
  const dotenvPath = join(tmp, 'bulk.env')
  writeFileSync(dotenvPath, [
    '# comment line',
    'export DOT_QUOTED="line\\nwith\\ttab"',
    "DOT_SINGLE='raw \\n literal'",
    'DOT_INLINE=value  # trailing comment',
    'DOT_DUP=first',
    'DOT_DUP=second',
    '',
  ].join('\n'))
  const bulkDotenv = JSON.parse(await run(['secret', 'bulk', '--profile', 'e2e', '--worker', 'e2e', dotenvPath]))
  assert.deepEqual(bulkDotenv.created, ['DOT_QUOTED', 'DOT_SINGLE', 'DOT_INLINE', 'DOT_DUP'])
  assert.deepEqual(bulkDotenv.deleted, [])
  assert.equal(secretPuts.find((x) => x.key === 'DOT_QUOTED')?.value, 'line\nwith\ttab')
  assert.equal(secretPuts.find((x) => x.key === 'DOT_SINGLE')?.value, 'raw \\n literal')
  assert.equal(secretPuts.find((x) => x.key === 'DOT_INLINE')?.value, 'value')
  assert.equal(secretPuts.find((x) => x.key === 'DOT_DUP')?.value, 'second')
  // validation happens before ANY write: one bad key means zero writes.
  const putsBeforeBadBulk = secretPuts.length
  assert.match(
    await runErr(['secret', 'bulk', '--profile', 'e2e', '--worker', 'e2e', '-'], '{"NEVER_WRITTEN":"v","1BADKEY":"x"}'),
    /invalid secret name/,
  )
  assert.equal(secretPuts.length, putsBeforeBadBulk)
  // malformed dotenv input fails before any write.
  assert.match(
    await runErr(['secret', 'bulk', '--profile', 'e2e', '--worker', 'e2e', '-'], 'NOEQUALS'),
    /expected KEY=VALUE/,
  )
  // empty input and oversized inputs fail closed.
  assert.match(await runErr(['secret', 'bulk', '--profile', 'e2e', '--worker', 'e2e', '-'], ''), /no secrets found/)
  const tooMany = JSON.stringify(Object.fromEntries(Array.from({ length: 101 }, (_, i) => [`K${i}`, 'v'])))
  assert.match(await runErr(['secret', 'bulk', '--profile', 'e2e', '--worker', 'e2e', '-'], tooMany), /per-run limit is 100/)
  // mid-run failure: stop at the first failure, report created/failed/skipped, exit non-zero.
  {
    const before = secretPuts.length
    const r = await spawnOf(
      ['secret', 'bulk', '--profile', 'e2e', '--worker', 'e2e', '-'],
      '{"AAAA_FIRST":"first-secret-value","E2E_MOCK_FAIL":"x","ZZZ_LAST":"zzz-secret-value"}',
    )
    assert.notEqual(r.status, 0)
    assert.match(r.stderr, /stopped at the first failure/)
    const report = JSON.parse(r.stdout)
    assert.deepEqual(report.created, ['AAAA_FIRST'])
    assert.deepEqual(report.deleted, [])
    assert.equal(report.failed.key, 'E2E_MOCK_FAIL')
    assert.match(report.failed.error, /injected secret write failure|500/)
    assert.deepEqual(report.skipped, ['ZZZ_LAST'])
    assert.equal(secretPuts.find((x) => x.key === 'AAAA_FIRST')?.value, 'first-secret-value')
    assert.equal(secretPuts.filter((x) => x.key === 'ZZZ_LAST').length, 0)
    assert.equal(secretPuts.length, before + 1)
    assert(!r.stdout.includes('first-secret-value') && !r.stdout.includes('zzz-secret-value'))
    assert(!r.stderr.includes('first-secret-value') && !r.stderr.includes('zzz-secret-value'))
    await run(['secret', 'rm', '--profile', 'e2e', '--worker', 'e2e', 'AAAA_FIRST'])
  }
  // non-string non-null JSON values are rejected.
  assert.match(await runErr(['secret', 'bulk', '--profile', 'e2e', '--worker', 'e2e', '-'], '{"NUM":42}'), /must be a string or null/)
  // clean up the bulk-created keys.
  await run(['secret', 'bulk', '--profile', 'e2e', '--worker', 'e2e', '-'], '{"BULK_A":null,"BULK_B":null,"DOT_QUOTED":null,"DOT_SINGLE":null,"DOT_INLINE":null,"DOT_DUP":null}')
  assert.deepEqual(JSON.parse(await run(['secret', 'ls', '--profile', 'e2e', '--worker', 'e2e'])).keys, ['API_KEY'])
  await run(['deploy', '--profile', 'e2e', '--tag', 'release-8', join(tmp, 'w')])
  const versions = JSON.parse(await run(['versions', 'list', '--profile', 'e2e', '--worker', 'e2e'])).versions
  const release7 = versions.find((x) => x.tag === 'release-7')
  const release8 = versions.find((x) => x.tag === 'release-8')
  assert(release7 && release8 && release7.versionId !== release8.versionId)
  assert.equal(JSON.parse(await run(['status', '--profile', 'e2e', '--name', 'e2e'])).worker.activeVersionId, release8.versionId)
  const deployBodiesBeforeBadTag = deployBodies.length
  assert.match(await runErr(['deploy', '--profile', 'e2e', '--tag', 'x'.repeat(129), join(tmp, 'w')]), /--tag must be at most 128 UTF-16 code units/)
  assert.equal(deployBodies.length, deployBodiesBeforeBadTag)
  const requestsBeforeContainerDeploy = requests.length
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'containersw')]), /does not support worker container declarations/)
  assert.match(await runErr(['deploy', '--profile', 'e2e', '--dry-run', join(tmp, 'containersw')]), /does not support worker container declarations/)
  assert.equal(requests.length, requestsBeforeContainerDeploy)
  assert.equal(workers.has('e2e:containers-worker'), false)
  const rb = JSON.parse(await run(['rollback', '--profile', 'e2e', '--worker', 'e2e', release7.versionId]))
  assert.equal(rb.activated, true)
  await run(['hostnames', 'add', '--profile', 'e2e', '--worker', 'e2e', 'e2e.example.com'])
  assert.equal(JSON.parse(await run(['hostnames', 'ls', '--profile', 'e2e', '--worker', 'e2e'])).hostnames.length, 1)
  await run(['hostnames', 'rm', '--profile', 'e2e', '--worker', 'e2e', 'e2e.example.com'])
  assert.equal(JSON.parse(await run(['logs', '--profile', 'e2e', '--worker', 'e2e', '--json'])).logs[0].workerId, 'e2e:e2e')
  assert.equal((await run(['logs', '--profile', 'e2e', '--worker', 'e2e'])).trim(), 'GET /probe (200)')
  assert.equal(JSON.parse(await run(['status', '--profile', 'e2e', '--name', 'e2e'])).worker.activeVersionId, release7.versionId)
  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'e2e'])).deleted, true)

  // Analytics Engine SQL query: enqueue → generic op wait → inline rows.
  const aeOut = JSON.parse(await run(['analytics', 'query', 'weather', '--sql', 'SELECT blob1, avg(double1) FROM weather GROUP BY 1', '--profile', 'e2e']))
  assert.equal(aeOut.truncated, false)
  assert.equal(aeOut.rows.length, 1)
  assert.equal(aeOut.rows[0].blob1, 'a')
  // dataset charset enforced client-side
  assert.match(await runErr(['analytics', 'query', '../bad', '--sql', 'SELECT 1', '--profile', 'e2e']), /dataset/)
  // failure propagation: forced failure surfaces the op error
  assert.match(await runErr(['analytics', 'query', 'weather', '--sql', 'force-fail', '--profile', 'e2e']), /forced failure/)

  const createdNs = JSON.parse(await run(['kv', 'namespace', 'create', 'cache', '--profile', 'e2e'])).namespace
  assert.equal(createdNs.title, 'cache')
  assert.equal(JSON.parse(await run(['kv', 'namespace', 'list', '--profile', 'e2e'])).namespaces.length, 1)
  assert.equal(
    JSON.parse(await run(['kv', 'key', 'put', 'alpha', 'value-one', '--namespace', 'cache', '--profile', 'e2e', '--ttl', '60', '--metadata', '{"purpose":"e2e"}'])).stored,
    true
  )
  const got = JSON.parse(await run(['kv', 'key', 'get', 'alpha', '--namespace', 'cache', '--profile', 'e2e']))
  assert.equal(got.found, true)
  assert.equal(got.value, 'value-one')
  assert.deepEqual(got.metadata, { purpose: 'e2e' })
  assert.equal(
    JSON.parse(await run(['kv', 'key', 'put', 'beta', '--namespace-id', createdNs.namespace_id, '--profile', 'e2e'], 'stdin-value')).stored,
    true
  )
  const listed = JSON.parse(await run(['kv', 'key', 'list', '--namespace-id', createdNs.namespace_id, '--prefix', 'a', '--limit', '10', '--profile', 'e2e']))
  assert.deepEqual(listed.keys, [{ name: 'alpha' }])
  assert.equal(JSON.parse(await run(['kv', 'key', 'delete', 'alpha', '--namespace', 'cache', '--profile', 'e2e'])).deleted, true)
  assert.equal(JSON.parse(await run(['kv', 'key', 'get', 'alpha', '--namespace', 'cache', '--profile', 'e2e'])).found, false)
  assert.equal(
    JSON.parse(await run(['kv', 'key', 'put', 'gamma', '--namespace', 'cache', '--path', join(tmp, 'kv-file.txt'), '--profile', 'e2e'])).stored,
    true
  )
  const putOps = [...kvOps.values()].filter((x) => x.kind === 'KV_PUT')
  assert.equal(putOps.find((x) => x.payload.key === 'alpha')?.payload.expirationTtl, 60)
  assert.equal(putOps.find((x) => x.payload.key === 'alpha')?.payload.value, 'value-one')
  assert.equal(putOps.find((x) => x.payload.key === 'beta')?.payload.value, 'stdin-value')
  assert.equal(putOps.find((x) => x.payload.key === 'gamma')?.payload.value, 'file-value\n')
  assert.match(await runErr(['kv', 'key', 'get', 'force-fail', '--namespace', 'cache', '--profile', 'e2e']), /kv KV_GET op kv-op-\d+ FAILED: forced failure/)
  assert.match(await runErr(['kv', 'key', 'get', 'force-pending', '--namespace', 'cache', '--profile', 'e2e']), /still PENDING/)
  const opsBeforeValidation = kvOps.size
  assert.match(await runErr(['kv', 'key', 'get', 'alpha', '--profile', 'e2e']), /require --namespace-id/)
  assert.match(await runErr(['kv', 'key', 'put', 'alpha', 'x', '--namespace', 'cache', '--expiration', '9999999999', '--expiration-ttl', '60', '--profile', 'e2e']), /either --expiration or --expiration-ttl/)
  assert.match(await runErr(['kv', 'key', 'put', 'alpha', 'x', '--namespace', 'cache', '--metadata', '[]', '--profile', 'e2e']), /--metadata must be a JSON object/)
  assert.match(await runErr(['kv', 'key', 'get', '.', '--namespace', 'cache', '--profile', 'e2e']), /kv key must be non-empty/)
  assert.match(await runErr(['kv', 'key', 'put', 'alpha', 'x', 'extra', '--namespace', 'cache', '--profile', 'e2e']), /unexpected argument 'extra' for `of kv key put`/)
  assert.equal(kvOps.size, opsBeforeValidation)
  const bulkPutInput = JSON.stringify([
    { key: 'bulk-a', value: 'value-a', expiration_ttl: 60, base64: false, metadata: { batch: 'one' } },
    { key: 'bulk-b', value: 'value-b' },
  ])
  assert.equal(JSON.parse(await run(['kv', 'bulk', 'put', '--namespace', 'cache', '--profile', 'e2e'], bulkPutInput)).stored, 2)
  assert.equal(JSON.parse(await run(['kv', 'key', 'get', 'bulk-a', '--namespace', 'cache', '--profile', 'e2e'])).value, 'value-a')
  assert.equal(JSON.parse(await run(['kv', 'bulk', 'delete', '--namespace', 'cache', '--profile', 'e2e'], '["bulk-a",{"name":"bulk-b"}]')).deleted, 2)
  const bulkPutOp = [...kvOps.values()].find((x) => x.kind === 'KV_BULK_PUT')
  assert.equal(bulkPutOp.payload.entries[0].expirationTtl, 60)
  assert.deepEqual(bulkPutOp.payload.entries[0].metadata, { batch: 'one' })
  const bulkDeleteOp = [...kvOps.values()].find((x) => x.kind === 'KV_BULK_DELETE')
  assert.deepEqual(bulkDeleteOp.payload.keys, ['bulk-a', 'bulk-b'])
  assert.match(await runErr(['kv', 'bulk', 'put', '--namespace', 'cache', '--profile', 'e2e'], JSON.stringify([{ key: 'force-fail', value: 'x' }])), /kv KV_BULK_PUT op kv-op-\d+ FAILED: forced failure/)
  assert.match(await runErr(['kv', 'bulk', 'delete', '--namespace', 'cache', '--profile', 'e2e'], '["force-pending"]'), /still PENDING/)
  const bulkOpsBeforeValidation = kvOps.size
  assert.match(await runErr(['kv', 'bulk', 'put', '--namespace', 'cache', '--profile', 'e2e'], JSON.stringify([{ key: 'x', value: '1' }, { key: 'x', value: '2' }])), /duplicate kv bulk key/)
  assert.match(await runErr(['kv', 'bulk', 'put', '--namespace', 'cache', '--profile', 'e2e'], JSON.stringify([{ key: 'x', value: '1', expiration: 9999999999, expirationTtl: 60 }])), /both expiration and expirationTtl/)
  assert.match(await runErr(['kv', 'bulk', 'put', '--namespace', 'cache', '--profile', 'e2e'], '[{"key":"x"}]'), /value must be a string/)
  assert.match(await runErr(['kv', 'bulk', 'delete', '--namespace', 'cache', '--profile', 'e2e'], '[{"key":"x","extra":true}]'), /may only contain key/)
  assert.match(await runErr(['kv', 'bulk', 'put', '--namespace', 'cache', '--profile', 'e2e'], JSON.stringify([{ key: 'oversize', value: 'x'.repeat(1024 * 1024) }])), /plane JSON body limit/)
  assert.equal(kvOps.size, bulkOpsBeforeValidation)

  // Wrangler-compatible spellings and machine output: --ttl is an alias for
  // the plane's expirationTtl, bulk input accepts expiration_ttl/name, and
  // --json is an explicit opt-in to the same stable JSON stdout shape.
  assert.equal(JSON.parse(await run(['kv', 'namespace', 'list', '--profile', 'e2e', '--json'])).namespaces.length, 1)
  assert.equal(
    JSON.parse(await run(['kv', 'key', 'put', '--namespace', 'cache', '--profile', 'e2e', '--', '--dash-key', 'dash-value'])).stored,
    true,
  )
  assert.equal(JSON.parse(await run(['kv', 'key', 'get', '--namespace', 'cache', '--profile', 'e2e', '--json', '--', '--dash-key'])).value, 'dash-value')

  // Malformed and irrelevant options fail before any op is submitted. The
  // legacy generic parser used to ignore every one of these silently.
  const opsBeforeArgValidation = kvOps.size
  assert.match(await runErr(['kv', 'key', 'get', 'alpha', '--namespace', 'cache', '--namespaec-id', 'x', '--profile', 'e2e']), /unknown option '--namespaec-id' for `of kv key get`/)
  assert.match(await runErr(['kv', 'key', 'get', 'alpha', '--namespace', 'cache', '--expiration', '9999999999', '--profile', 'e2e']), /unknown option '--expiration' for `of kv key get`/)
  assert.match(await runErr(['kv', 'key', 'get', 'alpha', '--namespace', 'cache', '--namespace', 'cache', '--profile', 'e2e']), /duplicate --namespace/)
  assert.match(await runErr(['kv', 'key', 'get', 'alpha', '--namespace', '--profile', 'e2e']), /--namespace requires a value/)
  assert.match(await runErr(['kv', 'key', 'get', 'alpha', '--namespace-id', 'cache', '--profile', 'e2e']), /26-character lowercase id/)
  assert.match(await runErr(['kv', 'namespace', 'create', 'cache', 'extra', '--profile', 'e2e']), /unexpected argument 'extra' for `of kv namespace create`/)
  assert.match(await runErr(['kv', 'namespace', 'list', 'extra', '--profile', 'e2e']), /unexpected argument 'extra' for `of kv namespace list`/)
  assert.equal(kvOps.size, opsBeforeArgValidation)

  // Post-openflare-control#216 scoped keys are kind-aware end to end:
  // KV_PUT submission and polling are kv:write, KV_GET is kv:read, and no
  // blanket cells:read grant participates in unified op polling.
  const kvDataKey = `ofk_${'d'.repeat(48)}`
  apiKeys.set(kvDataKey, ['kv:read', 'kv:write'])
  await run(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'kvdata', '--cell', 'local', '--team', 'e2e'], `${kvDataKey}
`)
  assert.equal(JSON.parse(await run(['kv', 'namespace', 'list', '--profile', 'kvdata'])).namespaces.length, 1)
  assert.equal(JSON.parse(await run(['kv', 'key', 'put', 'scoped-write', 'v', '--namespace', 'cache', '--profile', 'kvdata'])).stored, true)
  assert.equal(JSON.parse(await run(['kv', 'key', 'get', 'scoped-write', '--namespace', 'cache', '--profile', 'kvdata'])).value, 'v')

  const kvReadKey = `ofk_${'e'.repeat(48)}`
  apiKeys.set(kvReadKey, ['kv:read'])
  await run(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'kvread', '--cell', 'local', '--team', 'e2e'], `${kvReadKey}
`)
  assert.equal(JSON.parse(await run(['kv', 'namespace', 'list', '--profile', 'kvread'])).namespaces.length, 1)
  assert.equal(JSON.parse(await run(['kv', 'key', 'get', 'scoped-write', '--namespace', 'cache', '--profile', 'kvread'])).value, 'v')
  assert.match(await runErr(['kv', 'key', 'put', 'read-only-denied', 'x', '--namespace', 'cache', '--profile', 'kvread']), /kv:write/)
  assert.match(await runErr(['kv', 'namespace', 'create', 'read-only-denied', '--profile', 'kvread']), /kv:write/)

  assert.equal(JSON.parse(await run(['kv', 'namespace', 'delete', 'cache', '--profile', 'e2e'])).deleted, true)

  const createdBucket = JSON.parse(await run(['r2', 'bucket', 'create', 'e2e-bucket', '--profile', 'e2e'])).bucket
  assert.equal(createdBucket.bucket_name, 'e2e-bucket')
  assert.equal(JSON.parse(await run(['r2', 'bucket', 'list', '--profile', 'e2e'])).buckets.length, 1)
  assert.equal(
    JSON.parse(await run(['r2', 'object', 'put', 'hello.txt', 'hello-r2', '--bucket', 'e2e-bucket', '--content-type', 'text/plain', '--metadata', '{"source":"e2e"}', '--profile', 'e2e'])).stored,
    true
  )
  const head = JSON.parse(await run(['r2', 'object', 'head', 'hello.txt', '--bucket', 'e2e-bucket', '--profile', 'e2e']))
  assert.equal(head.found, true)
  assert.equal(head.object.httpMetadata.contentType, 'text/plain')
  assert.deepEqual(head.object.customMetadata, { source: 'e2e' })
  const r2Got = JSON.parse(await run(['r2', 'object', 'get', 'hello.txt', '--bucket', 'e2e-bucket', '--profile', 'e2e']))
  assert.equal(r2Got.body, 'hello-r2')
  assert.equal(r2Got.bodyBase64, Buffer.from('hello-r2', 'utf8').toString('base64'))
  assert.equal(
    JSON.parse(await run(['r2', 'object', 'put', 'bin.dat', '--bucket', 'e2e-bucket', '--file', join(tmp, 'r2-binary.bin'), '--profile', 'e2e'])).size,
    4
  )
  const outPath = join(tmp, 'r2-out.bin')
  const outResult = JSON.parse(await run(['r2', 'object', 'get', 'bin.dat', '--bucket', 'e2e-bucket', '--output', outPath, '--profile', 'e2e']))
  assert.equal(outResult.bodyBase64, undefined)
  assert.equal(outResult.bytesWritten, 4)
  assert.deepEqual(readFileSync(outPath), Buffer.from([0, 1, 2, 255]))
  assert.equal(await run(['r2', 'object', 'get', 'hello.txt', '--bucket', 'e2e-bucket', '--output', '-', '--profile', 'e2e']), 'hello-r2')

  // Wrangler object-path form, explicit pipe modes, and `--file` as the get
  // destination alias all preserve the same remote object contract.
  assert.equal(JSON.parse(await run(['r2', 'object', 'put', 'e2e-bucket/pipe.txt', '--pipe', '--profile', 'e2e'], 'pipe-text')).stored, true)
  assert.equal(await run(['r2', 'object', 'get', 'e2e-bucket/pipe.txt', '--pipe', '--profile', 'e2e']), 'pipe-text')
  const aliasOut = join(tmp, 'r2-alias-out.bin')
  JSON.parse(await run(['r2', 'object', 'get', 'e2e-bucket/bin.dat', '--file', aliasOut, '--profile', 'e2e']))
  assert.deepEqual(readFileSync(aliasOut), Buffer.from([0, 1, 2, 255]))

  // Exactly the cell inline maximum crosses the 6 MiB R2 op ingress route and
  // round-trips byte-for-byte, including NUL and non-UTF-8 bytes.
  assert.equal(
    JSON.parse(await run(['r2', 'object', 'put', 'large.bin', '--bucket', 'e2e-bucket', '--file', join(tmp, 'r2-large.bin'), '--content-type', 'application/octet-stream', '--profile', 'e2e'])).size,
    r2Large.length
  )
  const largeOut = join(tmp, 'r2-large-out.bin')
  const largeResult = JSON.parse(await run(['r2', 'object', 'get', 'large.bin', '--bucket', 'e2e-bucket', '--output', largeOut, '--profile', 'e2e']))
  assert.equal(largeResult.bytesWritten, r2Large.length)
  assert.equal(readFileSync(largeOut).equals(r2Large), true)

  // POSIX end-of-options makes hyphen-leading object keys and bodies explicit.
  assert.equal(JSON.parse(await run(['r2', 'object', 'put', '--bucket', 'e2e-bucket', '--profile', 'e2e', '--', '--dash-key', '--dash-value'])).stored, true)
  assert.equal(JSON.parse(await run(['r2', 'object', 'get', '--bucket', 'e2e-bucket', '--profile', 'e2e', '--', '--dash-key'])).body, '--dash-value')
  assert.equal(JSON.parse(await run(['r2', 'object', 'put', 'scoped.txt', 'scoped-value', '--bucket', 'e2e-bucket', '--profile', 'e2e'])).stored, true)

  const r2List = JSON.parse(await run(['r2', 'object', 'list', '--bucket', 'e2e-bucket', '--prefix', 'hello', '--limit', '10', '--profile', 'e2e']))
  assert.deepEqual(r2List.objects.map((x) => x.key), ['hello.txt'])
  const r2PutOps = [...r2Ops.values()].filter((x) => x.kind === 'R2_PUT')
  assert.equal(r2PutOps.find((x) => x.payload.key === 'hello.txt')?.payload.contentType, 'text/plain')
  assert.equal(r2PutOps.find((x) => x.payload.key === 'bin.dat')?.payload.bodyBase64, Buffer.from([0, 1, 2, 255]).toString('base64'))
  assert.equal(r2PutOps.find((x) => x.payload.key === 'large.bin')?.payload.bodyBase64?.length, r2Large.toString('base64').length)

  // Post-openflare-control#216, object-op submission and polling are scoped
  // by the op kind: R2_GET/R2_LIST/R2_HEAD/R2_STATS use r2:read, mutations use
  // r2:write, and cells:read is not part of the polling rule.
  const r2DataKey = `ofk_${'f'.repeat(48)}`
  apiKeys.set(r2DataKey, ['r2:read', 'r2:write'])
  await run(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'r2data', '--cell', 'local', '--team', 'e2e'], `${r2DataKey}\n`)
  assert.equal(JSON.parse(await run(['r2', 'bucket', 'list', '--profile', 'r2data'])).buckets.length, 1)
  assert.equal(JSON.parse(await run(['r2', 'object', 'get', 'scoped.txt', '--bucket', 'e2e-bucket', '--profile', 'r2data'])).body, 'scoped-value')
  const r2ReadKey = `ofk_${'a'.repeat(48)}`
  apiKeys.set(r2ReadKey, ['r2:read'])
  await run(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'r2read', '--cell', 'local', '--team', 'e2e'], `${r2ReadKey}\n`)
  assert.equal(JSON.parse(await run(['r2', 'object', 'get', 'scoped.txt', '--bucket', 'e2e-bucket', '--profile', 'r2read'])).body, 'scoped-value')
  assert.match(await runErr(['r2', 'object', 'put', 'read-only-denied.txt', 'x', '--bucket', 'e2e-bucket', '--profile', 'r2read']), /r2:write/)
  assert.match(await runErr(['r2', 'bucket', 'create', 'read-only-denied', '--profile', 'r2read']), /r2:write/)

  assert.equal(JSON.parse(await run(['r2', 'object', 'delete', '--bucket', 'e2e-bucket', '--profile', 'e2e', '--', 'hello.txt', 'bin.dat', 'pipe.txt', '--dash-key'])).deleted, 4)
  assert.equal(JSON.parse(await run(['r2', 'object', 'head', 'hello.txt', '--bucket', 'e2e-bucket', '--profile', 'e2e'])).found, false)
  assert.match(await runErr(['r2', 'object', 'get', 'force-fail', '--bucket', 'e2e-bucket', '--profile', 'e2e']), /r2 R2_GET op r2-op-\d+ FAILED: forced failure/)
  assert.match(await runErr(['r2', 'object', 'get', 'force-pending', '--bucket', 'e2e-bucket', '--profile', 'e2e']), /still PENDING/)
  const r2OpsBeforeValidation = r2Ops.size
  assert.match(await runErr(['r2', 'object', 'get', 'hello.txt', '--profile', 'e2e']), /require --bucket/)
  assert.match(await runErr(['r2', 'object', 'get', 'a/../b', '--bucket', 'e2e-bucket', '--profile', 'e2e']), /path segments/)
  assert.match(await runErr(['r2', 'object', 'put', 'x', 'x', '--bucket', 'e2e-bucket', '--metadata', '{"n":1}', '--profile', 'e2e']), /--metadata values must be strings/)
  assert.match(await runErr(['r2', 'object', 'put', 'x', 'x', 'extra', '--bucket', 'e2e-bucket', '--profile', 'e2e']), /unexpected argument 'extra' for `of r2 object put`/)
  assert.match(await runErr(['r2', 'object', 'put', 'x', 'x', '--bucket', 'e2e-bucket', '--output', 'out', '--profile', 'e2e']), /unknown option '--output' for `of r2 object put`/)
  assert.match(await runErr(['r2', 'object', 'get', 'x', '--bucket', 'e2e-bucket', '--buckt', 'typo', '--profile', 'e2e']), /unknown option '--buckt' for `of r2 object get`/)
  assert.match(await runErr(['r2', 'object', 'get', 'x', '--bucket', 'e2e-bucket', '--bucket', 'e2e-bucket', '--profile', 'e2e']), /duplicate --bucket/)
  assert.match(await runErr(['r2', 'object', 'delete', 'x', 'x', '--bucket', 'e2e-bucket', '--profile', 'e2e']), /duplicate r2 object key/)
  assert.match(await runErr(['r2', 'object', 'put', 'x', '--bucket', 'e2e-bucket', '--file', join(tmp, 'r2-oversize.bin'), '--profile', 'e2e']), /at most 4 MiB/)
  assert.match(await runErr(['r2', 'bucket', 'create', 'extra-bucket', 'extra', '--profile', 'e2e']), /unexpected argument 'extra' for `of r2 bucket create`/)
  assert.equal(r2Ops.size, r2OpsBeforeValidation)
  assert.equal(JSON.parse(await run(['r2', 'object', 'delete', 'large.bin', 'scoped.txt', '--bucket', 'e2e-bucket', '--profile', 'e2e'])).deleted, 2)
  assert.equal(JSON.parse(await run(['r2', 'bucket', 'delete', 'e2e-bucket', '--profile', 'e2e'])).deleted, true)

  JSON.parse(await run(['r2', 'bucket', 'create', 'proxy-detach', '--profile', 'e2e']))
  assert.equal(JSON.parse(await run(['r2', 'bucket', 'delete', 'proxy-detach', '--wait-ms', '10', '--profile', 'e2e'])).emptyUploads, true)
  assert.equal(JSON.parse(await run(['r2', 'bucket', 'list', '--profile', 'e2e'])).buckets.length, 0)

  const createdDb = JSON.parse(await run(['d1', 'create', 'cli-db', '--profile', 'e2e'])).database
  assert.equal(createdDb.name, 'cli-db')
  assert.equal(JSON.parse(await run(['d1', 'list', '--profile', 'e2e'])).databases.length, 1)
  const query = JSON.parse(await run(['d1', 'query', 'cli-db', '--sql', 'insert into t values (?)', '--params', '["x"]', '--profile', 'e2e']))
  assert.equal(query.results[0].success, true)
  assert.equal(query.results[0].meta.changes, 1)
  const queryFile = JSON.parse(await run(['d1', 'query', '--database-id', createdDb.database_id, '--file', join(tmp, 'query.sql'), '--profile', 'e2e']))
  assert.equal(queryFile.results[0].success, true)
  const executeAlias = JSON.parse(await run(['d1', 'execute', 'cli-db', '--command', 'select 1', '--profile', 'e2e']))
  assert.equal(executeAlias.results[0].success, true)
  const applied = JSON.parse(await run(['d1', 'migrations', 'apply', 'cli-db', '--migration', `001_init=${join(tmp, '001.sql')}`, '--profile', 'e2e']))
  assert.deepEqual(applied.applied, ['001_init'])
  const appliedJson = JSON.parse(await run(['d1', 'migrations', 'apply', '--database-id', createdDb.database_id, '--file', join(tmp, 'migrations.json'), '--profile', 'e2e']))
  assert.deepEqual(appliedJson.applied, ['002_json'])
  const repeatedFlagsNoop = JSON.parse(await run(['d1', 'migrations', 'apply', 'cli-db', '--migration', `001_init=${join(tmp, '001.sql')}`, '--migration', `002_json=${join(tmp, '002.sql')}`, '--profile', 'e2e']))
  assert.equal(repeatedFlagsNoop.status, 'NOOP')
  assert.deepEqual(repeatedFlagsNoop.alreadyApplied, ['001_init', '002_json'])
  const dirApplied = JSON.parse(await run(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e'], '', join(tmp, 'd1proj')))
  assert.deepEqual(dirApplied.applied, ['003_dir.sql'])
  const dirReplay = JSON.parse(await run(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e'], '', join(tmp, 'd1proj')))
  assert.equal(dirReplay.status, 'NOOP')
  assert.deepEqual(dirReplay.alreadyApplied, ['003_dir.sql'])

  const d1OpsBeforeEmptyDiscovery = d1Ops.size
  const emptyDirNoop = JSON.parse(await run(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e'], '', join(tmp, 'd1empty')))
  assert.equal(emptyDirNoop.status, 'NOOP')
  assert.equal(emptyDirNoop.reason, 'no migrations found')
  const whitespaceNoop = JSON.parse(await run(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e'], '', join(tmp, 'd1whitespace')))
  assert.equal(whitespaceNoop.status, 'NOOP')
  assert.equal(whitespaceNoop.reason, 'no migrations found')
  assert.equal(d1Ops.size, d1OpsBeforeEmptyDiscovery)

  const createdMigration = JSON.parse(await run(['d1', 'migrations', 'create', 'cli-db', 'scaffold test'], '', join(tmp, 'd1proj')))
  assert.equal(createdMigration.created, true)
  assert.equal(createdMigration.migration.name, '0004_scaffold_test.sql')
  assert.equal(createdMigration.migration.number, 4)
  assert.match(readFileSync(join(tmp, 'd1proj', 'migrations', '0004_scaffold_test.sql'), 'utf8'), /^-- Migration number: 0004 /)

  mkdirSync(join(tmp, 'd1new'), { recursive: true })
  writeFileSync(join(tmp, 'd1new', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'd1new', 'wrangler.toml'), 'name="d1new"\nmain="main.js"\ncompatibility_date="2024-09-25"\n\n[[d1_databases]]\nbinding="DB"\ndatabase_name="cli-db"\n')
  const freshMigration = JSON.parse(await run(['d1', 'migrations', 'create', 'DB', 'fresh start'], '', join(tmp, 'd1new')))
  assert.equal(freshMigration.migration.name, '0001_fresh_start.sql')
  const dashMigration = JSON.parse(await run(['d1', 'migrations', 'create', '--', 'DB', '--dash message'], '', join(tmp, 'd1new')))
  assert.equal(dashMigration.migration.name, '0002_--dash_message.sql')
  assert.match(readFileSync(join(tmp, 'd1new', 'migrations', '0001_fresh_start.sql'), 'utf8'), /^-- Migration number: 0001 /)

  writeFileSync(join(tmp, 'd1proj', 'wrangler.toml'), 'name="d1proj"\nmain="main.js"\ncompatibility_date="2024-09-25"\n\n[[d1_databases]]\nbinding="DB"\ndatabase_name="cli-db"\nmigrations_dir="migrations"\nmigrations_pattern="migrations/*/migration.sql"\n')
  assert.match(await runErr(['d1', 'migrations', 'create', 'cli-db', 'nested scaffold'], '', join(tmp, 'd1proj')), /does not match migrations_pattern/)
  const nestedApplied = JSON.parse(await run(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e'], '', join(tmp, 'd1proj')))
  assert.deepEqual(nestedApplied.applied, ['9_nested/migration.sql', '10_nested/migration.sql'])
  const nestedReplay = JSON.parse(await run(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e'], '', join(tmp, 'd1proj')))
  assert.equal(nestedReplay.status, 'NOOP')
  assert.deepEqual(nestedReplay.alreadyApplied, ['9_nested/migration.sql', '10_nested/migration.sql'])
  // globstar discovery: ** reaches layouts single-star cannot — the deep
  // files apply in numeric order while the shallow ones replay by ledger name
  writeFileSync(join(tmp, 'd1proj', 'wrangler.toml'), 'name="d1proj"\nmain="main.js"\ncompatibility_date="2024-09-25"\n\n[[d1_databases]]\nbinding="DB"\ndatabase_name="cli-db"\nmigrations_dir="migrations"\nmigrations_pattern="migrations/**/migration.sql"\n')
  const globstarApplied = JSON.parse(await run(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e'], '', join(tmp, 'd1proj')))
  assert.deepEqual(globstarApplied.applied, ['deep/11_deepest/migration.sql', 'deep/12_later/migration.sql'])
  assert.deepEqual(globstarApplied.alreadyApplied, ['9_nested/migration.sql', '10_nested/migration.sql'])
  writeFileSync(join(tmp, 'd1proj', 'wrangler.toml'), 'name="d1proj"\nmain="main.js"\ncompatibility_date="2024-09-25"\n\n[[d1_databases]]\nbinding="DB"\ndatabase_name="cli-db"\nmigrations_dir="migrations"\nmigrations_pattern="other/**/*.sql"\n')
  assert.match(await runErr(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e'], '', join(tmp, 'd1proj')), /must start with 'migrations\/'/)

  const migrationList = JSON.parse(await run(['d1', 'migrations', 'list', 'cli-db', '--profile', 'e2e']))
  assert.deepEqual(migrationList.migrations.map((x) => x.name), ['001_init', '002_json', '003_dir.sql', '9_nested/migration.sql', '10_nested/migration.sql', 'deep/11_deepest/migration.sql', 'deep/12_later/migration.sql'])
  const migrationStatus = JSON.parse(await run(['d1', 'migrations', 'status', 'cli-db', '--profile', 'e2e']))
  assert.deepEqual(migrationStatus.applied.map((x) => x.name), ['001_init', '002_json', '003_dir.sql', '9_nested/migration.sql', '10_nested/migration.sql', 'deep/11_deepest/migration.sql', 'deep/12_later/migration.sql'])
  assert.deepEqual(migrationStatus.pending, [])

  // failure injection on the apply channel: a failed migration op surfaces
  // the error — and must NOT land in the ledger, because a retry that
  // NOOP-skips a never-applied migration strands the schema permanently
  mkdirSync(join(tmp, 'd1fail', 'migrations'), { recursive: true })
  writeFileSync(join(tmp, 'd1fail', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'd1fail', 'wrangler.toml'), 'name="d1fail"\nmain="main.js"\ncompatibility_date="2024-09-25"\n\n[[d1_databases]]\nbinding="DB"\ndatabase_name="cli-db"\nmigrations_dir="migrations"\n')
  writeFileSync(join(tmp, 'd1fail', 'migrations', '001_force-fail.sql'), 'create table never_landed (id integer)')
  assert.match(await runErr(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e'], '', join(tmp, 'd1fail')), /MIGRATIONS_APPLY op d1-op-\d+ FAILED: forced failure/)
  // the retry failing again — rather than returning NOOP — is the proof the
  // failed migration was never ledgered
  assert.match(await runErr(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e'], '', join(tmp, 'd1fail')), /MIGRATIONS_APPLY op d1-op-\d+ FAILED/)
  rmSync(join(tmp, 'd1fail', 'migrations', '001_force-fail.sql'))
  writeFileSync(join(tmp, 'd1fail', 'migrations', '001_commits.sql'), 'create table partial_landed (id integer)')
  writeFileSync(join(tmp, 'd1fail', 'migrations', '002_force-fail.sql'), 'create table partial_never_landed (id integer)')
  const partialFailure = await runErr(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e'], '', join(tmp, 'd1fail'))
  assert.match(partialFailure, /committed migration prefix before failure: \["001_commits\.sql"\]/)
  rmSync(join(tmp, 'd1fail', 'migrations', '001_commits.sql'))
  rmSync(join(tmp, 'd1fail', 'migrations', '002_force-fail.sql'))
  writeFileSync(join(tmp, 'd1fail', 'migrations', '002_force-pending.sql'), 'create table never_done (id integer)')
  assert.match(await runErr(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e'], '', join(tmp, 'd1fail')), /still PENDING/)
  const generation = 'gen-0123456789abcdef-0123456789abcdef.sqlite'
  const promoted = JSON.parse(await run(['d1', 'promote', 'cli-db', '--expected-epoch', '1', '--expected-lsn', '41', '--generation', generation, '--writer-addr', 'http://127.0.0.1:8092', '--reason', 'e2e', '--profile', 'e2e']))
  assert.equal(promoted.promoted, true)
  const promotions = JSON.parse(await run(['d1', 'promotions', 'cli-db', '--profile', 'e2e']))
  assert.equal(promotions.writer.epoch, 2)
  assert.equal(promotions.promotions.length, 1)
  const stats = JSON.parse(await run(['d1', 'stats', '--database-id', createdDb.database_id, '--profile', 'e2e']))
  assert.equal(stats.databaseId, createdDb.database_id)
  assert.equal(stats.tableCount, 1)
  const d1Info = JSON.parse(await run(['d1', 'info', 'cli-db', '--profile', 'e2e']))
  assert.equal(d1Info.database.name, 'cli-db')
  assert.equal(d1Info.database.database_id, createdDb.database_id)
  assert.equal(d1Info.stats.tableCount, 1)
  assert.equal(d1Info.stats.sizeBytes, 4096)
  const executeOps = [...d1Ops.values()].filter((x) => x.kind === 'EXECUTE')
  assert.deepEqual(executeOps.find((x) => x.payload.sql.startsWith('insert'))?.payload.params, ['x'])
  assert.equal(executeOps.find((x) => x.payload.sql === 'select 1')?.payload.params, undefined)
  const promoteOp = [...d1Ops.values()].find((x) => x.kind === 'PROMOTE')
  assert.equal(promoteOp?.payload.expectedEpoch, 1)
  assert.equal(promoteOp?.payload.expectedLsn, 41)
  assert.equal(promoteOp?.payload.generation, generation)

  const tt = JSON.parse(await run(['d1', 'time-travel', 'cli-db', '--at', '1700000000000', '--profile', 'e2e']))
  assert.equal(tt.dryRun, false)
  assert.equal(tt.newBookmark, 'nb-e2e')
  assert.equal(tt.previousBookmark, 'pb-e2e')
  const ttOp = [...d1Ops.values()].find((x) => x.kind === 'TIME_TRAVEL' && x.payload.atMs === 1700000000000)
  assert.equal(ttOp?.kind, 'TIME_TRAVEL')
  const ttTimestamp = JSON.parse(await run(['d1', 'time-travel', 'cli-db', '--timestamp', '2023-11-14T22:13:20Z', '--dry-run', '--profile', 'e2e']))
  assert.equal(ttTimestamp.dryRun, true)
  assert.equal([...d1Ops.values()].filter((x) => x.kind === 'TIME_TRAVEL').find((x) => x.payload.atMs === 1700000000000 && x.payload.dryRun === true)?.kind, 'TIME_TRAVEL')
  const ttDry = JSON.parse(await run(['d1', 'time-travel', 'cli-db', '--bookmark', 'pb-e2e', '--dry-run', '--profile', 'e2e']))
  assert.equal(ttDry.dryRun, true)
  assert.equal(ttDry.newBookmark, null)
  const ttDryOp = [...d1Ops.values()].filter((x) => x.kind === 'TIME_TRAVEL').find((x) => x.payload.dryRun === true && x.payload.bookmark === 'pb-e2e')
  assert.equal(ttDryOp?.payload.bookmark, 'pb-e2e')
  assert.match(await runErr(['d1', 'time-travel', 'cli-db', '--profile', 'e2e']), /exactly one of --at/)
  assert.match(await runErr(['d1', 'time-travel', 'cli-db', '--at', '1', '--bookmark', 'x', '--profile', 'e2e']), /exactly one of --at/)
  assert.match(await runErr(['d1', 'time-travel', 'cli-db', '--at', '0', '--profile', 'e2e']), /--at must be a positive/)
  assert.match(await runErr(['d1', 'time-travel', 'cli-db', '--timestamp', 'not-a-time', '--profile', 'e2e']), /--timestamp must be unix seconds or RFC3339/)
  assert.match(await runErr(['d1', 'query', 'cli-db', '--sql', 'force-fail', '--profile', 'e2e']), /d1 EXECUTE op d1-op-\d+ FAILED: forced failure/)
  assert.match(await runErr(['d1', 'query', 'cli-db', '--sql', 'force-pending', '--profile', 'e2e']), /still PENDING/)
  assert.match(await runErr(['d1', 'execute', 'cli-db', '--command', 'sql-error select missing', '--profile', 'e2e']), /d1 EXECUTE failed \(OF_SQL_ERROR\): near "missing": syntax error/)
  writeFileSync(join(tmp, 'import.csv'), 'id,name\n1,alpha\n2,beta\n')
  const csvImport = JSON.parse(await run(['d1', 'import', 'cli-db', '--file', join(tmp, 'import.csv'), '--format', 'csv', '--table', 'users', '--null-empty', '--profile', 'e2e']))
  assert.equal(csvImport.success, true)
  assert.equal(csvImport.rowsWritten, 2)
  assert.equal(csvImport.csvImport.rows, 2)
  assert.deepEqual(csvImport.csvImport.columns, ['id', 'name'])
  const importOp = [...d1Ops.values()].find((x) => x.kind === 'IMPORT')
  assert.equal(importOp?.payload.bytes > 0, true)
  assert.match(importOp?.payload.sha256 ?? '', /^[0-9a-f]{64}$/)
  const opsBeforeTornCsv = d1Ops.size
  assert.match(await runErr(['d1', 'import', 'cli-db', '--file', join(tmp, 'import.csv'), '--format', 'csv', '--table', 'torn', '--profile', 'e2e']), /CSV conversion input attestation mismatch/)
  assert.equal(d1Ops.size, opsBeforeTornCsv)
  assert.match(await runErr(['d1', 'import', 'cli-db', '--file', join(tmp, 'import.csv'), '--format', 'csv', '--profile', 'e2e']), /requires --table/)

  // D1 scoped data keys need no cells:read after openflare-control#216.
  // Name resolution is d1:read; every execution-channel op, even read-only
  // SQL, is d1:write and polling inherits that originating scope.
  const d1DataKey = `ofk_${'d'.repeat(47)}e`
  apiKeys.set(d1DataKey, ['d1:read', 'd1:write'])
  await run(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'd1data', '--cell', 'local', '--team', 'e2e'], `${d1DataKey}\n`)
  assert.equal(JSON.parse(await run(['d1', 'query', 'cli-db', '--sql', 'select 1', '--profile', 'd1data'])).results[0].success, true)
  const d1ReadKey = `ofk_${'e'.repeat(47)}f`
  apiKeys.set(d1ReadKey, ['d1:read'])
  await run(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'd1read', '--cell', 'local', '--team', 'e2e'], `${d1ReadKey}\n`)
  assert.equal(JSON.parse(await run(['d1', 'list', '--profile', 'd1read'])).databases.length, 1)
  assert.match(await runErr(['d1', 'query', 'cli-db', '--sql', 'select 1', '--profile', 'd1read']), /d1:write/)

  const d1OpsBeforeValidation = d1Ops.size
  assert.match(await runErr(['d1', 'query', 'cli-db', '--sql', 'select 1', '--params', '{}', '--profile', 'e2e']), /--params must be a JSON array/)
  assert.match(await runErr(['d1', 'query', 'cli-db', '--sql', 'select 1', '--params', '[true]', '--profile', 'e2e']), /--params\[0\] must be null, a number, a string, or a byte array/)
  assert.match(await runErr(['d1', 'query', 'cli-db', '--sql', 'select 1', '--params', '[[256]]', '--profile', 'e2e']), /--params\[0\]\[0\] must be an integer byte 0-255/)
  assert.match(await runErr(['d1', 'query', 'cli-db', '--sql', 'select 1', '--sql', 'select 2', '--profile', 'e2e']), /duplicate --sql/)
  assert.match(await runErr(['d1', 'query', 'cli-db', '--sql', 'select 1', '--command', 'select 2', '--profile', 'e2e']), /use either --sql or --command/)
  assert.match(await runErr(['d1', 'query', 'cli-db', '--sql', 'select 1', '--dry-run', '--profile', 'e2e']), /unknown option '--dry-run' for `of d1 query`/)
  assert.match(await runErr(['d1', 'query', 'cli-db', '--sql', 'select 1', '--wat', 'x', '--profile', 'e2e']), /unknown option '--wat' for `of d1 query`/)
  assert.match(await runErr(['d1', 'query', 'cli-db', '--sql', '--profile', 'e2e']), /--sql requires a value/)
  assert.match(await runErr(['d1', 'create', 'extra-db', 'ignored', '--profile', 'e2e']), /unexpected argument 'ignored' for `of d1 create`/)
  assert.match(await runErr(['d1', 'migrations', 'list', 'cli-db', '--sql', 'select 1', '--profile', 'e2e']), /unknown option '--sql' for `of d1 migrations list`/)
  assert.match(await runErr(['d1', 'promote', 'cli-db', '--expected-epoch', '1', '--profile', 'e2e']), /must be supplied together/)
  assert.match(await runErr(['d1', 'promote', 'cli-db', '--generation', 'gen-xyz', '--profile', 'e2e']), /--generation must be/)
  assert.match(await runErr(['d1', 'promote', 'cli-db', '--expected-epoch', '9007199254740992', '--expected-lsn', '1', '--profile', 'e2e']), /JSON safe integers/)
  assert.match(await runErr(['d1', 'migrations', 'apply', 'cli-db', '--file', '-', '--profile', 'e2e'], '[{"name":"x","sql":"select 1"},{"name":"x","sql":"select 2"}]'), /duplicate d1 migration name/)
  assert.match(await runErr(['d1', 'migrations', 'apply', 'cli-db', '--file', '-', '--profile', 'e2e'], '[]'), /accepts 1-512 migrations/)
  assert.match(await runErr(['d1', 'migrations', 'apply', 'cli-db', '--profile', 'e2e']), /run inside a worker project|no wrangler config/)
  assert.match(await runErr(['d1', 'query', 'cli-db', 'extra', '--sql', 'select 1', '--profile', 'e2e']), /unexpected argument 'extra' for `of d1 query`/)
  assert.equal(d1Ops.size, d1OpsBeforeValidation)
  assert.deepEqual(JSON.parse(await run(['d1', 'delete', 'cli-db', '--profile', 'e2e'])), { success: true, dropped: true })

  const createdQueue = JSON.parse(await run(['queues', 'create', 'cli-queue', '--delivery-delay-secs', '2', '--profile', 'e2e'])).queue
  assert.equal(createdQueue.name, 'cli-queue')
  assert.equal(createdQueue.delivery_delay_seconds, 2)
  const createdDlq = JSON.parse(await run(['queues', 'create', 'cli-dlq', '--profile', 'e2e'])).queue
  assert.equal(createdDlq.name, 'cli-dlq')
  const updatedQueue = JSON.parse(await run(['queues', 'update', 'cli-queue', '--delivery-delay-seconds', '7', '--profile', 'e2e'])).queue
  assert.equal(updatedQueue.delivery_delay_seconds, 7)
  assert.equal(JSON.parse(await run(['queues', 'update', 'cli-queue', '--delivery-delay-secs', '8', '--profile', 'e2e'])).queue.delivery_delay_seconds, 8)
  assert.equal(JSON.parse(await run(['queues', 'send', 'cli-queue', 'hello-queue', '--content-type', 'text', '--delay-secs', '3', '--profile', 'e2e'])).sent, 1)
  assert.equal(JSON.parse(await run(['queues', 'send', 'cli-queue', '--content-type', 'json', '--profile', 'e2e'], '{"ok":true}')).sent, 1)
  assert.equal(JSON.parse(await run(['queues', 'send', '--content-type', 'text', '--profile', 'e2e', '--', 'cli-queue', '--dash-body'])).sent, 1)
  const qStats = JSON.parse(await run(['queues', 'stats', 'cli-queue', '--profile', 'e2e']))
  assert.equal(qStats.queueId, createdQueue.queue_id)
  assert.equal(qStats.deliveryDelaySeconds, 8)
  const firstSend = [...queueOps.values()][0]
  assert.equal(firstSend.kind, 'QUEUE_SEND')
  assert.equal(firstSend.payload.messages[0].body, 'hello-queue')
  assert.equal(firstSend.payload.messages[0].contentType, 'text')
  assert.equal(firstSend.payload.messages[0].delaySecs, 3)
  assert.match(await runErr(['queues', 'send', 'cli-queue', 'force-fail', '--profile', 'e2e']), /queues QUEUE_SEND op queue-op-\d+ FAILED: forced failure/)
  assert.match(await runErr(['queues', 'send', 'cli-queue', 'force-pending', '--profile', 'e2e']), /still PENDING/)
  const queueOpsBeforeValidation = queueOps.size
  assert.match(await runErr(['queues', 'send', 'cli-queue', '{bad', '--content-type', 'json', '--profile', 'e2e']), /not valid JSON/)
  assert.match(await runErr(['queues', 'send', 'cli-queue', 'x', '--content-type', 'octet-stream', '--profile', 'e2e']), /--content-type must be/)
  assert.match(await runErr(['queues', 'send', 'cli-queue', 'x', '--delay-secs', '86401', '--profile', 'e2e']), /--delay-secs must be 0-86400/)
  assert.match(await runErr(['queues', 'send', 'cli-queue', 'x', '--content-type', '--profile', 'e2e']), /requires a value/)
  assert.match(await runErr(['queues', 'update', 'cli-queue', '--delivery-delay-seconds', '86401', '--profile', 'e2e']), /0-86400/)
  assert.match(await runErr(['queues', 'update', 'cli-queue', '--delivery-delay-seconds', '1', '--delivery-delay-secs', '1', '--profile', 'e2e']), /not both/)
  assert.match(await runErr(['queues', 'send', 'cli-queue', 'x', 'extra', '--profile', 'e2e']), /unexpected argument 'extra' for `of queues send`/)
  assert.match(await runErr(['queues', 'send', 'cli-queue', '--wat', 'x', '--profile', 'e2e']), /unknown option '--wat' for `of queues send`/)
  assert.match(await runErr(['queues', 'stats', 'cli-queue', '--wait-ms', '1', '--profile', 'e2e']), /unknown option '--wait-ms' for `of queues stats`/)
  const oversizedQueueBody = join(tmp, 'queue-oversized.txt')
  writeFileSync(oversizedQueueBody, 'x'.repeat(128001))
  assert.match(await runErr(['queues', 'send', 'cli-queue', '--file', oversizedQueueBody, '--profile', 'e2e']), /128000-byte input bound/)
  assert.equal(queueOps.size, queueOpsBeforeValidation)

  const httpConsumer = JSON.parse(await run(['queues', 'consumer', 'http', 'add', 'cli-queue', '--message-retries', '2', '--dead-letter-queue', 'cli-dlq', '--profile', 'e2e']))
  assert.deepEqual(httpConsumer, { enabled: true, max_retries: 2, deadLetterQueueId: createdDlq.queue_id })
  const consumerOp = [...queueOps.values()].at(-1)
  assert.equal(consumerOp.kind, 'QUEUE_HTTP_CONFIG')
  assert.deepEqual(consumerOp.payload, { enabled: true, max_retries: 2, dead_letter_queue: 'cli-dlq' })
  const pulled = JSON.parse(await run(['queues', 'pull', createdQueue.queue_id, '--batch-size', '4', '--visibility-timeout-ms', '12000', '--profile', 'e2e']))
  assert.equal(pulled.messages[0].lease_id, 'lease-1')
  assert.equal([...queueOps.values()].at(-1).kind, 'QUEUE_PULL')
  assert.deepEqual([...queueOps.values()].at(-1).payload, { batch_size: 4, visibility_timeout_ms: 12000 })
  await run(['queues', 'pull', 'cli-queue', '--profile', 'e2e'])
  assert.deepEqual([...queueOps.values()].at(-1).payload, { batch_size: 5, visibility_timeout_ms: 30000 })
  const ackFile = join(tmp, 'queue-acks.json')
  const acknowledgements = { acks: [{ lease_id: 'lease-1' }], retries: [{ lease_id: 'lease-2', delay_seconds: 7 }] }
  writeFileSync(ackFile, JSON.stringify(acknowledgements))
  assert.deepEqual(JSON.parse(await run(['queues', 'ack', 'cli-queue', '--file', ackFile, '--profile', 'e2e'])), { ackCount: 1, retryCount: 1 })
  assert.deepEqual([...queueOps.values()].at(-1).payload, acknowledgements)
  assert.deepEqual(JSON.parse(await run(['queues', 'ack', 'cli-queue', '--file', '-', '--profile', 'e2e'], JSON.stringify({ acks: [{ lease_id: 'lease-3' }] }))), { ackCount: 1, retryCount: 0 })
  assert.deepEqual([...queueOps.values()].at(-1).payload, { acks: [{ lease_id: 'lease-3' }], retries: [] })
  assert.match(await runErr(['queues', 'pull', 'cli-queue', '--batch-size', '99', '--profile', 'e2e']), /FAILED: forced HTTP pull failure/)
  assert.match(await runErr(['queues', 'pull', 'cli-queue', '--batch-size', '100', '--wait-ms', '1', '--profile', 'e2e']), /still PENDING/)
  const beforeHttpValidation = queueOps.size
  assert.match(await runErr(['queues', 'ack', 'cli-queue', '--profile', 'e2e']), /requires --file/)
  assert.match(await runErr(['queues', 'pull', 'cli-queue', '--batch-size', 'invalid', '--profile', 'e2e']), /--batch-size/)
  assert.match(await runErr(['queues', 'pull', 'cli-queue', '--batch-size', '0', '--profile', 'e2e']), /--batch-size must be 1-100/)
  assert.match(await runErr(['queues', 'pull', 'cli-queue', '--batch-size', '101', '--profile', 'e2e']), /--batch-size must be 1-100/)
  assert.match(await runErr(['queues', 'pull', 'cli-queue', '--visibility-timeout-ms', '43200001', '--profile', 'e2e']), /--visibility-timeout-ms must be 1-43200000/)
  assert.match(await runErr(['queues', 'consumer', 'http', 'add', 'cli-queue', '--max-retries', '101', '--profile', 'e2e']), /--max-retries\/--message-retries must be 0-100/)
  assert.match(await runErr(['queues', 'consumer', 'http', 'add', 'cli-queue', '--max-retries', '1', '--message-retries', '1', '--profile', 'e2e']), /not both/)
  assert.match(await runErr(['queues', 'consumer', 'http', 'remove', 'cli-queue', '--max-retries', '1', '--profile', 'e2e']), /unknown option '--max-retries' for `of queues consumer http remove`/)
  writeFileSync(ackFile, '{broken')
  assert.match(await runErr(['queues', 'ack', 'cli-queue', '--file', ackFile, '--profile', 'e2e']), /acknowledgements JSON/)
  writeFileSync(ackFile, JSON.stringify({ acks: [{ lease_id: 'lease-1', unexpected: true }] }))
  assert.match(await runErr(['queues', 'ack', 'cli-queue', '--file', ackFile, '--profile', 'e2e']), /unknown field/)
  writeFileSync(ackFile, 'x'.repeat(1024 * 1024 + 1))
  assert.match(await runErr(['queues', 'ack', 'cli-queue', '--file', ackFile, '--profile', 'e2e']), /1048576-byte input bound/)
  assert.equal(queueOps.size, beforeHttpValidation)
  // Scoped queue data keys need no cells:read after openflare-control#216:
  // queues:write submits and polls all four queue op kinds (QUEUE_PULL is a
  // write because it leases messages), while queues:read covers catalog and
  // stats reads but cannot mutate.
  const queueDataKey = `ofk_${'b'.repeat(47)}1`
  apiKeys.set(queueDataKey, ['queues:read', 'queues:write'])
  await run(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'queuedata', '--cell', 'local', '--team', 'e2e'], `${queueDataKey}\n`)
  await run(['queues', 'consumer', 'http', 'add', 'cli-queue', '--profile', 'e2e'])
  assert.equal(JSON.parse(await run(['queues', 'pull', 'cli-queue', '--batch-size', '4', '--profile', 'queuedata'])).messages.length, 1)
  assert.equal(JSON.parse(await run(['queues', 'stats', 'cli-queue', '--profile', 'queuedata'])).queueId, createdQueue.queue_id)
  const queueReadKey = `ofk_${'c'.repeat(47)}2`
  apiKeys.set(queueReadKey, ['queues:read'])
  await run(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'queueread', '--cell', 'local', '--team', 'e2e'], `${queueReadKey}\n`)
  assert.equal(JSON.parse(await run(['queues', 'list', '--profile', 'queueread'])).queues.length, 2)
  assert.equal(JSON.parse(await run(['queues', 'stats', 'cli-queue', '--profile', 'queueread'])).queueId, createdQueue.queue_id)
  assert.match(await runErr(['queues', 'send', 'cli-queue', 'denied', '--profile', 'queueread']), /queues:write/)
  assert.match(await runErr(['queues', 'pull', 'cli-queue', '--profile', 'queueread']), /queues:write/)

  assert.equal(JSON.parse(await run(['queues', 'consumer', 'http', 'remove', 'cli-queue', '--profile', 'e2e'])).enabled, false)


  // ---------------------------------------------------------------- containers
  assert.match(await runErr(['containers', 'create', 'web', '--image', 'nginx:latest', '--profile', 'e2e']), /at least one --port/)
  assert.match(await runErr(['containers', 'create', 'web', '--port', 'http:8080', '--profile', 'e2e']), /requires --image/)
  assert.match(await runErr(['containers', 'create', 'web', '--image', 'nginx:latest', '--port', 'bad', '--profile', 'e2e']), /must be name:containerPort/)
  assert.match(await runErr(['containers', 'create', 'web', '--image', 'nginx:latest', '--port', 'http:99999', '--profile', 'e2e']), /1..=65535/)
  assert.match(await runErr(['containers', 'create', 'web', '--image', 'nginx:latest', '--port', 'http:80:udp', '--profile', 'e2e']), /protocol must be http or tcp/)
  assert.match(await runErr(['containers', 'create', 'web', '--image', 'nginx:latest', '--port', 'http:80', '--restart-policy', 'never', '--profile', 'e2e']), /--restart-policy must be/)
  assert.match(await runErr(['containers', 'create', 'web', '--image', 'nginx:latest', '--port', 'http:80', '--env', 'NOEQUALS', '--profile', 'e2e']), /must be KEY=VALUE/)
  assert.match(await runErr(['containers', 'create', 'web', '--image', 'nginx:latest', '--port', 'http:80', '--volume', 'data', '--profile', 'e2e']), /must be name:mountPath:sizeGb/)

  const containerCreatePostCount = () => requests.filter((line) => line === 'POST /api/v1/cells/local/teams/e2e/containers').length
  const inlineCreateSecret = 'inline-create-secret-9f3e'
  const createPostsBeforeInlineSecret = containerCreatePostCount()
  const createSecretsBeforeInlineSecret = containerCreateSecrets.length
  const inlineSecretError = await runErr(['containers', 'create', 'web', '--image', 'nginx:latest', '--port', 'http:80', '--secret', `TOKEN=${inlineCreateSecret}`, '--profile', 'e2e'])
  assert.match(inlineSecretError, /must not be passed in argv/)
  assert.equal(inlineSecretError.includes(inlineCreateSecret), false)
  assert.equal(containerCreatePostCount(), createPostsBeforeInlineSecret)
  assert.equal(containerCreateSecrets.length, createSecretsBeforeInlineSecret)

  const inlineEqualsSecret = 'inline-equals-secret-b7d2'
  const inlineEqualsSecretError = await runErr(['containers', 'create', 'web', '--image', 'nginx:latest', '--port', 'http:80', `--secret=TOKEN=${inlineEqualsSecret}`, '--profile', 'e2e'])
  assert.match(inlineEqualsSecretError, /must not be passed in argv/)
  assert.equal(inlineEqualsSecretError.includes(inlineEqualsSecret), false)
  assert.equal(containerCreatePostCount(), createPostsBeforeInlineSecret)
  assert.equal(containerCreateSecrets.length, createSecretsBeforeInlineSecret)

  const malformedInlineSecret = 'malformed-inline-secret-4c6a'
  const malformedInlineSecretError = await runErr(['containers', 'create', '--secret', `TOKEN=${malformedInlineSecret}`, '--profile', 'e2e'])
  assert.match(malformedInlineSecretError, /must not be passed in argv/)
  assert.equal(malformedInlineSecretError.includes(malformedInlineSecret), false)
  assert.equal(containerCreatePostCount(), createPostsBeforeInlineSecret)
  assert.equal(containerCreateSecrets.length, createSecretsBeforeInlineSecret)

  {
    const containerCreateSecret = 'create-secret-value-7c1d'
    const createOutput = await run(['containers', 'create', 'web', '--image', 'nginx:latest', '--port', 'http:8080', '--port', 'metrics:9090:tcp', '--env', 'MODE=prod', '--secret-file', '-', '--instance', 'basic', '--replicas', '2', '--volume', 'data:/data:10:ro', '--project', 'site', '--environment', 'prod', '--restart-policy', 'onFailure', '--auto-domain', '--profile', 'e2e'], `TOKEN=${containerCreateSecret}\n`)
    const created = JSON.parse(createOutput)
    assert.equal(createOutput.includes(containerCreateSecret), false)
    assert.deepEqual(containerCreateSecrets.at(-1), {
      team: 'e2e',
      name: 'web',
      secrets: [{ name: 'TOKEN', value: containerCreateSecret }],
    })
    assert.equal(created.container.name, 'web')
    assert.equal(created.replication, undefined)
    const stored = containers.get('e2e/web')
    assert.equal(stored.image, 'nginx:latest')
    assert.deepEqual(stored.ports, [
      { name: 'http', containerPort: 8080, protocol: 'http' },
      { name: 'metrics', containerPort: 9090, protocol: 'tcp' },
    ])
    assert.equal(stored.replicas, 2)
    assert.equal(stored.project, 'site')
    assert.equal(stored.environment, 'prod')
    assert.equal(stored.autoDomain, true)
    // without --instance the CLI sends the default preset
    JSON.parse(await run(['containers', 'create', 'plain', '--image', 'nginx:latest', '--port', 'http:80', '--profile', 'e2e']))
    assert.equal(containers.get('e2e/plain').instance, 'basic')
    containers.delete('e2e/plain')
    assert.match(await runErr(['containers', 'create', 'web', '--image', 'nginx:latest', '--port', 'http:8080', '--profile', 'e2e']), /already exists/)

    const succeededBuildId = `bld_${'a'.repeat(24)}`
    const failedBuildId = `bld_${'b'.repeat(24)}`
    const sourceRef = 'c'.repeat(64)
    const sourceCommit = '0123456789abcdef0123456789abcdef01234567'
    containerBuildDeployments.set('e2e/web', [
      {
        deploymentId: 'dep-web-succeeded', cause: 'DEPLOY', active: true,
        createdAt: '2026-12-10T03:00:00.000Z', status: 'ACTIVE', source: 'github',
        sourceRef, buildId: succeededBuildId, imageDigest: `sha256:${'d'.repeat(64)}`,
        sourceCommit, error: null,
        build: {
          buildId: succeededBuildId, status: 'SUCCEEDED', strategy: 'dockerfile',
          strategyVersion: 'dockerfile-v1', strategyPreference: 'dockerfile',
          sourceKind: 'github', sourceRef, sourceCommit, sourceBytes: 2048,
        },
        stageLogs: [
          { attempt: 1, stage: 'prepare', truncated: false, createdAt: '2026-12-10T03:00:01.000Z', stdout: 'prepared context\n', stderr: '' },
          { attempt: 1, stage: 'build', truncated: true, createdAt: '2026-12-10T03:00:02.000Z', stdout: 'installing dependencies\n\u001b[31mred build output\u001b[0m\nAuthorization: [redacted]\n', stderr: 'warning: cache miss\u0007\n\u009b2Kcleared\n' },
          { attempt: 1, stage: 'push', truncated: false, createdAt: '2026-12-10T03:00:03.000Z', stdout: 'pushed image\n', stderr: '' },
        ],
      },
      {
        deploymentId: 'dep-web-failed', cause: 'DEPLOY', active: false,
        createdAt: '2026-12-09T03:00:00.000Z', status: 'FAILED', source: 'github',
        sourceRef, buildId: failedBuildId, imageDigest: null, sourceCommit,
        error: { code: 'OF_BUILD_FAILED', message: 'build failed' },
        build: {
          buildId: failedBuildId, status: 'FAILED', strategy: 'dockerfile',
          strategyVersion: 'dockerfile-v1', strategyPreference: 'dockerfile',
          sourceKind: 'github', sourceRef, sourceCommit, sourceBytes: 2048,
        },
        stageLogs: [
          { attempt: 1, stage: 'build', truncated: false, createdAt: '2026-12-09T03:00:02.000Z', stdout: '', stderr: 'compiler exited with status 1\n' },
        ],
      },
      {
        deploymentId: 'dep-older', cause: 'CREATE', active: false,
        createdAt: '2026-12-08T03:00:00.000Z', status: 'ACTIVE', source: 'image',
        sourceRef: null, buildId: null, imageDigest: `sha256:${'e'.repeat(64)}`,
        error: null, build: null,
      },
    ])

    const list = JSON.parse(await run(['containers', 'list', '--profile', 'e2e']))
    assert.equal(list.containers.length, 1)
    const info = JSON.parse(await run(['containers', 'info', 'web', '--profile', 'e2e']))
    assert.equal(info.container.name, 'web')

    // --file mode: body passes through, name is filled in, conflicts rejected.
    const createFile = join(tmp, 'container-create.json')
    writeFileSync(createFile, JSON.stringify({ image: 'redis:8', instance: 'lite', ports: [{ name: 'redis', containerPort: 6379, protocol: 'tcp' }], command: ['redis-server', '--appendonly', 'yes'] }))
    const fileCreated = JSON.parse(await run(['containers', 'create', 'cache', '--file', createFile, '--profile', 'e2e']))
    assert.equal(fileCreated.container.name, 'cache')
    assert.match(await runErr(['containers', 'create', 'cache2', '--file', createFile, '--image', 'redis:8', '--profile', 'e2e']), /--file cannot be combined with/)
    writeFileSync(createFile, JSON.stringify({ name: 'other', image: 'redis:8', ports: [{ name: 'redis', containerPort: 6379 }] }))
    assert.match(await runErr(['containers', 'create', 'cache2', '--file', createFile, '--profile', 'e2e']), /does not match/)

    const restart = JSON.parse(await run(['containers', 'restart', 'web', '--profile', 'e2e']))
    assert.equal(restart.deployment.cause, 'RESTART')
    const rollback = JSON.parse(await run(['containers', 'rollback', 'web', '--deployment', 'dep-older', '--profile', 'e2e']))
    assert.equal(rollback.deployment.deploymentId, 'dep-older')
    assert.match(await runErr(['containers', 'rollback', 'web', '--profile', 'e2e']), /requires --deployment/)
    assert.match(await runErr(['containers', 'rollback', 'web', '--deployment', 'missing-dep', '--profile', 'e2e']), /Deployment not found/)
    const deployments = JSON.parse(await run(['containers', 'deployments', 'web', '--profile', 'e2e']))
    assert.equal(deployments.deployments.length, 3)
    const logs = JSON.parse(await run(['containers', 'logs', 'web', '--limit', '5', '--q', 'hello', '--profile', 'e2e']))
    assert.match(logs.logs[0].message, /q=hello/)

    const builds = JSON.parse(await run(['containers', 'builds', 'web', '--profile', 'e2e']))
    assert.equal(builds.builds.length, 2)
    assert.equal(builds.builds[0].buildId, succeededBuildId)
    assert.equal(builds.builds[0].deploymentId, 'dep-web-succeeded')
    assert.equal(builds.builds[0].status, 'SUCCEEDED')
    assert.equal(builds.builds[0].active, true)
    assert.equal(builds.builds[0].sourceKind, 'github')
    assert.equal(builds.builds[0].sourceRef, sourceRef)
    assert.equal(builds.builds[0].sourceCommit, sourceCommit)
    assert.equal(builds.builds[0].createdAt, '2026-12-10T03:00:00.000Z')
    assert.equal(builds.builds[0].imageDigest, `sha256:${'d'.repeat(64)}`)
    assert.equal(builds.builds[1].buildId, failedBuildId)
    assert.equal(builds.builds[1].status, 'FAILED')
    assert.equal(builds.builds[1].error.code, 'OF_BUILD_FAILED')
    const limitedBuilds = JSON.parse(await run(['containers', 'builds', 'web', '--limit', '1', '--profile', 'e2e']))
    assert.equal(limitedBuilds.builds.length, 1)
    assert.equal(limitedBuilds.builds[0].buildId, succeededBuildId)
    assert.match(await runErr(['containers', 'builds', 'web', '--limit', '0', '--profile', 'e2e']), /--limit must be within 1..=100/)
    assert.match(await runErr(['containers', 'builds', 'ghost', '--profile', 'e2e']), /not on this control plane/)

    const buildLog = await run(['containers', 'builds', 'logs', 'web', succeededBuildId, '--profile', 'e2e'])
    assert.match(buildLog, /==> attempt 1 prepare/)
    assert.match(buildLog, /prepared context/)
    assert.match(buildLog, /==> attempt 1 build \(truncated\)/)
    assert.match(buildLog, /installing dependencies/)
    assert.match(buildLog, /warning: cache miss/)
    assert.ok(buildLog.includes('\\u{1b}[31mred build output\\u{1b}[0m'))
    assert.ok(buildLog.includes('warning: cache miss\\u{7}'))
    assert.ok(buildLog.includes('\\u{9b}2Kcleared'))
    assert.ok(!/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/.test(buildLog), JSON.stringify(buildLog))
    assert.match(buildLog, /==> attempt 1 push/)
    assert.match(buildLog, /pushed image/)
    const followedLog = await run(['containers', 'builds', 'logs', 'web', succeededBuildId, '--follow', '--profile', 'e2e'])
    assert.match(followedLog, /==> attempt 1 build \(truncated\)/)
    assert.match(await runErr(['containers', 'builds', 'logs', 'web', 'bld_missing', '--profile', 'e2e']), /was not found under container 'web'/)
    assert.match(await runErr(['containers', 'builds', 'logs', 'web', succeededBuildId, '--limit', '1', '--profile', 'e2e']), /unknown option '--limit' for `of containers builds logs`/)
    assert.match(await runErr(['containers', 'builds', 'logs', 'web', 'bad/id', '--profile', 'e2e']), /build id/)
    const failedLog = await run(['containers', 'builds', 'logs', 'web', failedBuildId, '--profile', 'e2e'])
    assert.match(failedLog, /compiler exited with status 1/)

    // --follow keeps polling a non-terminal build and prints the stages that
    // appear before the build turns SUCCEEDED.
    JSON.parse(await run(['containers', 'create', 'slow', '--image', 'nginx:latest', '--port', 'http:80', '--profile', 'e2e']))
    const followBuildId = `bld_${'f'.repeat(24)}`
    const followStart = Date.now()
    containerBuildDeployments.set('e2e/slow', [{
      deploymentId: 'dep-slow', cause: 'DEPLOY', active: false,
      createdAt: '2026-12-10T04:00:00.000Z', status: 'BUILDING', source: 'github',
      sourceRef, buildId: followBuildId, imageDigest: null, sourceCommit, error: null,
      build: {
        buildId: followBuildId, status: 'BUILDING', strategy: 'dockerfile',
        strategyVersion: 'dockerfile-v1', strategyPreference: 'dockerfile',
        sourceKind: 'github', sourceRef, sourceCommit, sourceBytes: 2048,
      },
      followBuildId,
      followStageLogs: [
        { attempt: 1, stage: 'prepare', truncated: false, createdAt: '2026-12-10T04:00:01.000Z', stdout: 'followed prepare\n', stderr: '' },
        { attempt: 1, stage: 'build', truncated: false, createdAt: '2026-12-10T04:00:02.000Z', stdout: 'followed build output\n', stderr: '' },
      ],
      stageLogs: [],
    }])
    const followedSlow = await run(['containers', 'builds', 'logs', 'slow', followBuildId, '--follow', '--profile', 'e2e'])
    assert.match(followedSlow, /followed prepare/)
    assert.match(followedSlow, /followed build output/)
    assert.ok(Date.now() - followStart >= 900, '--follow should wait for the terminal state')
    const slowBuilds = JSON.parse(await run(['containers', 'builds', 'slow', '--profile', 'e2e']))
    assert.equal(slowBuilds.builds[0].status, 'SUCCEEDED')
    assert.equal(slowBuilds.builds[0].imageDigest, `sha256:${'f'.repeat(64)}`)
    const templates = JSON.parse(await run(['containers', 'templates', '--profile', 'e2e']))
    assert.equal(templates.templates.length, 2)

    const initialBuildEnv = JSON.parse(await run(['containers', 'build-env', 'list', 'web', '--profile', 'e2e']))
    assert.deepEqual(initialBuildEnv.variables, [])
    assert.equal(typeof initialBuildEnv.revision, 'string')
    assert.match(await runErr(['containers', 'build-env', 'list', 'web', '--wat', 'x', '--profile', 'e2e']), /unknown option '--wat' for `of containers build-env list`/)
    assert.match(await runErr(['containers', 'build-env', 'set', 'web', 'OPENFLARE_BAD=1', '--profile', 'e2e']), /reserved build variable name/)
    assert.match(await runErr(['containers', 'build-env', 'set', 'web', 'NPM_TOKEN=inline', '--secret', '--profile', 'e2e']), /must not be passed in argv/)
    assert.equal(containerBuildEnvPuts.length, 0)

    const publicBuildEnv = JSON.parse(await run(['containers', 'build-env', 'set', 'web', 'RELEASE_CHANNEL=stable', '--profile', 'e2e']))
    assert.deepEqual(publicBuildEnv.variables, [{ name: 'RELEASE_CHANNEL', secret: false, value: 'stable' }])
    assert.equal(containerBuildEnvPuts.at(-1).ifMatch, `"${initialBuildEnv.revision}"`)
    assert.deepEqual(containerBuildEnvPuts.at(-1).variables, [{ name: 'RELEASE_CHANNEL', secret: false, value: 'stable' }])

    const buildSecret = 'build-secret-value-9f3e'
    const buildEnvPutsBeforeEmptySecret = containerBuildEnvPuts.length
    assert.match(await runErr(['containers', 'build-env', 'set', 'web', 'NPM_TOKEN', '--secret', '--profile', 'e2e']), /build secret value is empty/)
    assert.equal(containerBuildEnvPuts.length, buildEnvPutsBeforeEmptySecret)
    const secretBuildEnv = JSON.parse(await run(['containers', 'build-env', 'set', 'web', 'NPM_TOKEN', '--secret', '--profile', 'e2e'], `${buildSecret}\n`))
    assert.deepEqual(secretBuildEnv.variables.find((x) => x.name === 'NPM_TOKEN'), { name: 'NPM_TOKEN', secret: true })
    const secretPut = containerBuildEnvPuts.at(-1)
    assert.deepEqual(secretPut.variables.find((x) => x.name === 'NPM_TOKEN'), { name: 'NPM_TOKEN', secret: true, value: buildSecret })
    assert.equal(JSON.stringify(secretBuildEnv).includes(buildSecret), false)

    JSON.parse(await run(['containers', 'build-env', 'set', 'web', 'RELEASE_CHANNEL=beta', '--profile', 'e2e']))
    const updatePut = containerBuildEnvPuts.at(-1)
    assert.deepEqual(updatePut.variables.find((x) => x.name === 'NPM_TOKEN'), { name: 'NPM_TOKEN', secret: true })
    const storedBuildEnv = containerBuildEnvs.get('e2e/web')
    assert.equal(storedBuildEnv.variables.find((x) => x.name === 'NPM_TOKEN').value, buildSecret)
    const listedBuildEnv = JSON.parse(await run(['containers', 'build-env', 'list', 'web', '--profile', 'e2e']))
    assert.deepEqual(listedBuildEnv.variables.find((x) => x.name === 'NPM_TOKEN'), { name: 'NPM_TOKEN', secret: true })
    assert.equal(JSON.stringify(listedBuildEnv).includes(buildSecret), false)

    const beforeBuildEnvDelete = JSON.parse(await run(['containers', 'build-env', 'list', 'web', '--profile', 'e2e']))
    const afterBuildEnvDelete = JSON.parse(await run(['containers', 'build-env', 'delete', 'web', 'RELEASE_CHANNEL', '--profile', 'e2e']))
    assert.deepEqual(afterBuildEnvDelete.variables, [{ name: 'NPM_TOKEN', secret: true }])
    assert.equal(containerBuildEnvDeletes.at(-1).ifMatch, `"${beforeBuildEnvDelete.revision}"`)
    assert.match(await runErr(['containers', 'build-env', 'delete', 'web', 'MISSING', '--profile', 'e2e']), /Build variable not found/)

    containerBuildEnvConflictOnce = true
    const conflict = await runErr(['containers', 'build-env', 'set', 'web', 'RELEASE_CHANNEL=raced', '--profile', 'e2e'])
    assert.match(conflict, /changed concurrently/)
    assert.match(conflict, /no change was made/)

    JSON.parse(await run(['containers', 'create', 'stepapp', '--image', 'nginx:latest', '--port', 'http:80', '--profile', 'e2e']))
    const stepUpError = await runErr(['containers', 'build-env', 'set', 'stepapp', 'KEY=value', '--profile', 'e2e'])
    assert.match(stepUpError, /cannot perform a console second-factor step-up/)
    assert.match(stepUpError, /scoped API key/)

    const containersHelp = await run(['containers', '--help'])
    assert.match(containersHelp, /of containers source show/)
    assert.match(containersHelp, /of containers source connect/)
    assert.match(containersHelp, /of containers source disconnect/)
    assert.match(containersHelp, /--secret-file <path\|->/)
    assert.doesNotMatch(containersHelp, /--secret K=V/)
    assert.match(await runErr(['containers', 'source', 'connect', 'web', '--repo', 'OpenFlare-Test/app-source', '--branch', 'main', '--profile', 'e2e']), /requires --installation/)
    assert.match(await runErr(['containers', 'source', 'connect', 'web', '--installation', '123456789', '--repo', 'bad', '--branch', 'main', '--profile', 'e2e']), /owner\/name/)
    assert.match(await runErr(['containers', 'source', 'connect', 'web', '--installation', '123456789', '--repo', 'OpenFlare-Test/app-source', '--branch', 'main', '--build-arg', '1BAD=x', '--profile', 'e2e']), /must match/)
    assert.match(await runErr(['containers', 'source', 'connect', 'web', '--installation', '123456789', '--repo', 'OpenFlare-Test/app-source', '--branch', 'main', '--target', 'bad target', '--profile', 'e2e']), /--target must match/)
    assert.match(await runErr(['containers', 'source', 'connect', 'web', '--installation', '123456789', '--repo', 'OpenFlare-Test/app-source', '--branch', '-main', '--profile', 'e2e']), /--branch is not a valid/)
    assert.match(await runErr(['containers', 'source', 'connect', 'web', '--installation', '123456789', '--repo', 'OpenFlare-Test/app-source', '--branch=--upload-pack=evil', '--profile', 'e2e']), /--branch is not a valid/)
    assert.match(await runErr(['containers', 'source', 'connect', 'web', '--installation', '123456789', '--repo', 'OpenFlare-Test/app-source', '--branch', 'release/topic.', '--profile', 'e2e']), /--branch is not a valid/)
    assert.equal(containerGitBindingPuts.length, 0, 'invalid branches must not reach the binding API')

    const connected = JSON.parse(await run(['containers', 'source', 'connect', 'web', '--installation', '123456789', '--repo', 'OpenFlare-Test/app-source', '--branch', 'main', '--root', 'apps/web', '--dockerfile', 'apps/web/Dockerfile', '--target', 'production', '--build-arg', 'NODE_ENV=production', '--build-arg=PUBLIC_HINT=yes', '--profile', 'e2e']))
    assert.equal(connected.binding.status, 'ACTIVE')
    assert.equal(connected.binding.repository, 'OpenFlare-Test/app-source')
    assert.equal(connected.binding.rootDirectory, 'apps/web')
    assert.equal(connected.binding.dockerfilePath, 'apps/web/Dockerfile')
    assert.equal(connected.binding.buildTarget, 'production')
    assert.deepEqual(connected.binding.buildArgs, { NODE_ENV: 'production', PUBLIC_HINT: 'yes' })
    assert.deepEqual(containerGitBindingPuts.at(-1), {
      installationId: '123456789',
      repository: 'OpenFlare-Test/app-source',
      branch: 'main',
      rootDirectory: 'apps/web',
      dockerfilePath: 'apps/web/Dockerfile',
      buildTarget: 'production',
      buildArgs: { NODE_ENV: 'production', PUBLIC_HINT: 'yes' },
    })

    const shown = JSON.parse(await run(['containers', 'source', 'show', 'web', '--profile', 'e2e']))
    assert.equal(shown.binding.bindingId, connected.binding.bindingId)
    assert.equal(shown.binding.strategy, 'auto')
    const bindingPath = '/api/v1/cells/local/teams/e2e/containers/web/git-deploy/binding'
    assert.equal(requests.filter((x) => x === `PUT ${bindingPath}`).length, 1)
    assert.equal(requests.filter((x) => x === `GET ${bindingPath}`).length, 1)
    const replaced = JSON.parse(await run(['containers', 'source', 'connect', 'web', '--installation', '123456789', '--repo', 'OpenFlare-Test/app-source', '--branch', 'release', '--profile', 'e2e']))
    assert.equal(replaced.binding.bindingId, connected.binding.bindingId)
    assert.equal(replaced.binding.branch, 'release')
    assert.equal(replaced.binding.dockerfilePath, 'Dockerfile')
    assert.equal(replaced.binding.buildTarget, null)

    assert.match(await runErr(['containers', 'source', 'connect', 'web', '--installation', '111111111', '--repo', 'OpenFlare-Test/app-source', '--branch', 'main', '--profile', 'e2e']), /installation is owned by another team/)
    assert.match(await runErr(['containers', 'source', 'connect', 'web', '--installation', '123456789', '--repo', 'another-owner/app-source', '--branch', 'main', '--profile', 'e2e']), /outside the GitHub installation account/)
    assert.match(await runErr(['containers', 'source', 'connect', 'web', '--installation', '222222222', '--repo', 'OpenFlare-Test/app-source', '--branch', 'main', '--profile', 'e2e']), /image builds are disabled/)
    assert.match(await runErr(['containers', 'source', 'connect', 'web', '--installation', '123456789', '--repo', 'OpenFlare-Test/app-source', '--branch', 'main', '--build-arg', 'BUILD_TOKEN=leak', '--profile', 'e2e']), /sealed build secret/)

    const disconnected = JSON.parse(await run(['containers', 'source', 'disconnect', 'web', '--profile', 'e2e']))
    assert.equal(disconnected.binding.status, 'DISABLED')
    assert.equal(disconnected.binding.repository, 'OpenFlare-Test/app-source')
    const disconnectedAgain = JSON.parse(await run(['containers', 'source', 'disconnect', 'web', '--profile', 'e2e']))
    assert.equal(disconnectedAgain.binding.status, 'DISABLED')
    assert.equal(containerGitBindingPuts.length, 2)
    assert.equal(requests.filter((x) => x === `DELETE ${bindingPath}`).length, 2)
    assert.match(await runErr(['containers', 'source', 'show', 'web', '--wat', 'x', '--profile', 'e2e']), /unknown option '--wat' for `of containers source show`/)

    const deleted = JSON.parse(await run(['containers', 'delete', 'cache', '--purge-volumes', '--profile', 'e2e']))
    assert.equal(deleted.deleted, true)
    assert.equal(deleted.purgedVolumes, true)
    assert.match(await runErr(['containers', 'info', 'cache', '--profile', 'e2e']), /Container not found/)
    assert.match(await runErr(['containers', 'delete', 'web', '--wat', 'x', '--profile', 'e2e']), /unknown option '--wat' for `of containers delete`/)
  }

  const createdIndex = JSON.parse(await run(['vectorize', 'create', 'docs-index', '--dimensions', '3', '--metric', 'cosine', '--profile', 'e2e'])).index
  assert.equal(createdIndex.name, 'docs-index')
  assert.equal(JSON.parse(await run(['vectorize', 'list', '--profile', 'e2e'])).indexes.length, 1)
  assert.match(await runErr(['vectorize', 'create', 'docs-index', '--dimensions', '4', '--metric', 'cosine', '--profile', 'e2e']), /dimensions\/metric are immutable/)
  assert.match(await runErr(['vectorize', 'create', 'Bad', '--dimensions', '3', '--metric', 'cosine', '--profile', 'e2e']), /lowercase kebab-case/)
  assert.match(await runErr(['vectorize', 'create', 'bad-metric', '--dimensions', '3', '--metric', 'l2', '--profile', 'e2e']), /--metric must be/)

  const createdHyperdrive = JSON.parse(await run(['hyperdrive', 'create', 'edge-db', '--origin', 'postgres://db.internal:5432/app', '--user', 'app_user', '--profile', 'e2e'], 'hd-secret\n')).hyperdrive
  assert.equal(createdHyperdrive.name, 'edge-db')
  assert.equal(createdHyperdrive.credentialConfigured, true)
  assert.equal(JSON.stringify(createdHyperdrive).includes('hd-secret'), false)
  assert.equal(JSON.parse(await run(['hyperdrive', 'list', '--profile', 'e2e'])).hyperdrives.length, 1)
  assert.equal(JSON.parse(await run(['hyperdrive', 'get', 'edge-db', '--profile', 'e2e'])).hyperdrive.hyperdrive_id, createdHyperdrive.hyperdrive_id)
  const rotatedCredential = JSON.parse(await run(['hyperdrive', 'credential', 'edge-db', '--user', 'app_user2', '--profile', 'e2e'], 'hd-secret-2\n'))
  assert.equal(rotatedCredential.credentialConfigured, true)
  assert.equal(JSON.stringify(rotatedCredential).includes('hd-secret-2'), false)
  assert.equal(hyperdriveCredentialPuts.at(-1).user, 'app_user2')
  JSON.parse(await run(['hyperdrive', 'create', 'scratch-db', '--origin', 'postgres://db.internal:5432/scratch', '--user', 'scratch_user', '--profile', 'e2e'], 'scratch-pass\n'))
  assert.equal(JSON.parse(await run(['hyperdrive', 'delete', 'scratch-db', '--profile', 'e2e'])).deleted, true)
  // A TLS-requiring sslmode survives validation and is forwarded verbatim;
  // the old CLI rejected every query parameter, which left `prefer` (the
  // plaintext-fallback default) as the only reachable upstream posture.
  const tlsOrigin = 'postgres://db.example.com:5432/app?sslmode=verify-full'
  const createdTls = JSON.parse(await run(['hyperdrive', 'create', 'tls-db', '--origin', tlsOrigin, '--user', 'app_user', '--profile', 'e2e'], 'tls-secret\n')).hyperdrive
  assert.equal(createdTls.origin, tlsOrigin)
  assert.equal(JSON.stringify(createdTls).includes('tls-secret'), false)
  const requestsBeforeInvalidOrigins = requests.length
  assert.match(await runErr(['hyperdrive', 'create', 'plain-db', '--origin', 'postgres://db.internal:5432/app?sslmode=disable', '--user', 'app_user', '--profile', 'e2e'], 'x'), /requires upstream TLS/)
  assert.match(await runErr(['hyperdrive', 'create', 'unknown-db', '--origin', 'postgres://db.internal:5432/app?connect_timeout=10', '--user', 'app_user', '--profile', 'e2e'], 'x'), /query parameter "connect_timeout" is not supported/)
  assert.match(await runErr(['hyperdrive', 'create', 'dup-db', '--origin', 'postgres://db.internal:5432/app?sslmode=disable&sslmode=verify-full', '--user', 'app_user', '--profile', 'e2e'], 'x'), /sslmode twice/)
  assert.match(await runErr(['hyperdrive', 'create', 'pin-db', '--origin', 'postgres://db.internal:5432/app?sslmode=verify-full&sslrootcert=/etc/ssl/ca.crt', '--user', 'app_user', '--profile', 'e2e'], 'x'), /PEM certificate content/)
  assert.equal(requests.length, requestsBeforeInvalidOrigins, 'a rejected origin must not reach the plane')
  const noCredentialResponse = await fetch(`http://127.0.0.1:${port}/api/v1/cells/local/hyperdrive`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ teamId: 'e2e', name: 'no-credential-db', origin: 'postgres://db.internal:5432/app' }),
  })
  assert.equal(noCredentialResponse.status, 201)
  assert.match(await runErr(['hyperdrive', 'create', 'edge-db', '--origin', 'postgres://db.internal:5432/app', '--user', 'app_user', '--profile', 'e2e'], 'another-pass'), /Hyperdrive already exists/)
  assert.match(await runErr(['hyperdrive', 'create', 'edge-db', '--origin', 'postgres://user:pw@db.internal/app', '--user', 'app_user', '--profile', 'e2e'], 'x'), /must not embed credentials/)
  assert.match(await runErr(['hyperdrive', 'create', 'Bad', '--origin', 'postgres://db.internal/app', '--user', 'app_user', '--profile', 'e2e'], 'x'), /plane id shape/)

  const createdPg = JSON.parse(await run(['pg', 'create', 'edge-pg', '--endpoint', 'https://pg.example.com', '--tenant-slug', 'tenant-edge', '--profile', 'e2e'], 'pg-secret\n')).pgTenant
  assert.equal(createdPg.name, 'edge-pg')
  assert.equal(createdPg.credentialConfigured, true)
  assert.equal(JSON.stringify(createdPg).includes('pg-secret'), false)
  assert.equal(JSON.parse(await run(['pg', 'list', '--profile', 'e2e'])).pgTenants.length, 1)
  assert.equal(JSON.parse(await run(['pg', 'get', 'edge-pg', '--profile', 'e2e'])).pgTenant.pg_id, createdPg.pg_id)
  const rotatedPgCredential = JSON.parse(await run(['pg', 'credential', 'edge-pg', '--profile', 'e2e'], 'pg-secret-2\n'))
  assert.equal(rotatedPgCredential.credentialConfigured, true)
  assert.equal(JSON.stringify(rotatedPgCredential).includes('pg-secret-2'), false)
  assert.equal(pgCredentialPuts.at(-1).token, 'pg-secret-2')
  const updatedPg = JSON.parse(await run(['pg', 'update', 'edge-pg', '--endpoint', 'https://pg2.example.com', '--tenant-slug', 'tenant-edge-2', '--read-only', '--profile', 'e2e']))
  assert.equal(updatedPg.pgTenant.endpoint, 'https://pg2.example.com')
  assert.equal(updatedPg.pgTenant.tenant_slug, 'tenant-edge-2')
  assert.equal(updatedPg.pgTenant.read_only, true)
  assert.equal(updatedPg.pgTenant.credential_version, undefined)
  assert.equal(JSON.stringify(updatedPg).includes('pg-secret-2'), false)
  assert.match(await runErr(['pg', 'update', 'edge-pg', '--read-only', '--read-write', '--profile', 'e2e']), /only one of --read-only or --read-write/)
  assert.match(await runErr(['pg', 'update', 'edge-pg', '--profile', 'e2e']), /requires at least one/)
  assert.equal(pgCredentialPuts.at(-1).token, 'pg-secret-2')
  JSON.parse(await run(['pg', 'create', 'scratch-pg', '--endpoint', 'https://pg.example.com/scratch', '--tenant-slug', 'tenant-scratch', '--profile', 'e2e'], 'scratch-pg-secret\n'))
  assert.equal(JSON.parse(await run(['pg', 'delete', 'scratch-pg', '--profile', 'e2e'])).deleted, true)
  const noCredentialPgResponse = await fetch(`http://127.0.0.1:${port}/api/v1/cells/local/pg`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify({ teamId: 'e2e', name: 'no-credential-pg', endpoint: 'https://pg.example.com', tenantSlug: 'tenant-none' }),
  })
  assert.equal(noCredentialPgResponse.status, 201)
  assert.match(await runErr(['pg', 'create', 'edge-pg', '--endpoint', 'https://pg.example.com', '--tenant-slug', 'tenant-edge', '--profile', 'e2e'], 'another-secret'), /PG tenant already exists/)
  assert.match(await runErr(['pg', 'create', 'bad-endpoint', '--endpoint', 'https://user:pw@pg.example.com/query', '--tenant-slug', 'tenant-x', '--profile', 'e2e'], 'x'), /must not embed credentials/)
  assert.match(await runErr(['pg', 'create', 'query-endpoint', '--endpoint', 'https://pg.example.com?x=1', '--tenant-slug', 'tenant-x', '--profile', 'e2e'], 'x'), /query or fragment/)
  assert.match(await runErr(['pg', 'create', 'bad-slug', '--endpoint', 'https://pg.example.com', '--tenant-slug', 'bad.slug', '--profile', 'e2e'], 'x'), /tenant slug/)

  const createdK2 = JSON.parse(await run(['k2', 'create', 'events_01', '--profile', 'e2e'])).stream
  assert.equal(createdK2.name, 'events_01')
  assert.match(createdK2.stream_id, /^[0-9a-f]{32}$/)
  assert.equal(JSON.parse(await run(['k2', 'create', 'events_01', '--profile', 'e2e'])).stream.stream_id, createdK2.stream_id)
  assert.equal(JSON.parse(await run(['k2', 'list', '--profile', 'e2e'])).streams.length, 1)
  assert.equal(JSON.parse(await run(['k2', 'get', 'events_01', '--profile', 'e2e'])).stream.stream_id, createdK2.stream_id)
  assert.match(await runErr(['k2', 'create', 'bad/name', '--profile', 'e2e']), /K2 stream name/)
  const scratchK2 = JSON.parse(await run(['k2', 'create', 'scratch-stream', '--profile', 'e2e'])).stream
  const scratchK2Delete = JSON.parse(await run(['k2', 'delete', 'scratch-stream', '--profile', 'e2e']))
  assert.deepEqual(scratchK2Delete, { success: true, dropped: true })
  const recreatedK2 = JSON.parse(await run(['k2', 'create', 'scratch-stream', '--profile', 'e2e'])).stream
  assert.notEqual(recreatedK2.stream_id, scratchK2.stream_id)

  // K2 mutation/read commands must have the same documented output whether
  // the plane finishes the cell op inline or answers 202 and the CLI polls
  // the completed op. The mock applies the mutation at submission time; the
  // poll is read-only, so a correct CLI never submits the mutation twice.
  const subscribeArgs = ['k2', 'subscribe', 'events_01', 'sub-e2e', '--start-at', 'earliest', '--profile', 'e2e']
  k2Return202 = false
  const subscribeInline = await run(subscribeArgs)
  k2Return202 = true
  const subscribeAsync = await run(subscribeArgs)
  assert.equal(subscribeAsync, subscribeInline)
  const subscription = JSON.parse(subscribeInline).subscription
  assert.match(subscription.id, /^[0-9a-f]{32}$/)

  const subscriptionsArgs = ['k2', 'subscriptions', 'events_01', '--profile', 'e2e']
  k2Return202 = false
  const subscriptionsInline = await run(subscriptionsArgs)
  k2Return202 = true
  const subscriptionsAsync = await run(subscriptionsArgs)
  assert.equal(subscriptionsAsync, subscriptionsInline)

  const consumeArgs = ['k2', 'consume', 'events_01', subscription.id, '--worker', 'cli-worker', '--profile', 'e2e']
  k2Return202 = false
  const consumeInline = await run(consumeArgs)
  k2Return202 = true
  const consumeAsync = await run(consumeArgs)
  assert.equal(consumeAsync, consumeInline)
  const consumed = JSON.parse(consumeInline)
  assert.equal(typeof consumed.batchId, 'string')
  assert.equal(consumed.records.length, 2)
  assert.equal(consumed.records[0].content, 'aGVsbG8=')
  assert.deepEqual(consumed.records[0].headers, { kind: 'e2e' })
  assert.equal(consumed.records[1].content, 'AP8=')

  const extendArgs = ['k2', 'extend', 'events_01', subscription.id, consumed.batchId, '--worker', 'cli-worker', '--profile', 'e2e']
  k2Return202 = false
  const extendInline = await run(extendArgs)
  k2Return202 = true
  const extendAsync = await run(extendArgs)
  assert.equal(extendAsync, extendInline)
  assert.deepEqual(JSON.parse(extendInline), { leasedUntilMs: 1766000300000 })

  const ackArgs = ['k2', 'ack', 'events_01', subscription.id, consumed.batchId, '--profile', 'e2e']
  const ackPath = `/api/v1/cells/local/k2/streams/${createdK2.stream_id}/subscriptions/${subscription.id}/batches/${consumed.batchId}/ack`
  const ackRequestsBefore = requests.length
  const ackAsync = await run(ackArgs)
  const ackPosts = requests.slice(ackRequestsBefore).filter((x) => x.startsWith(`POST ${ackPath}`))
  assert.equal(ackPosts.length, 1, 'polling a completed K2 op must not resubmit the ack')
  k2Return202 = false
  const ackInline = await run(ackArgs)
  assert.equal(ackAsync, ackInline)
  assert.deepEqual(JSON.parse(ackInline), { batchId: consumed.batchId, acked: true })

  const emptyConsumeInline = await run(consumeArgs)
  assert.deepEqual(JSON.parse(emptyConsumeInline), { batchId: null, leasedUntilMs: null, records: [] })
  k2Return202 = true
  const emptyConsumeAsync = await run(consumeArgs)
  assert.equal(emptyConsumeAsync, emptyConsumeInline)

  const oversizedConsumeArgs = ['k2', 'consume', 'events_01', subscription.id, '--worker', 'oversized-worker', '--profile', 'e2e']
  k2Return202 = false
  const oversizedInlineResult = await spawnOf(oversizedConsumeArgs)
  k2Return202 = true
  const oversizedAsyncResult = await spawnOf(oversizedConsumeArgs)
  assert.equal(oversizedInlineResult.status, 1)
  assert.equal(oversizedAsyncResult.status, oversizedInlineResult.status)
  assert.equal(oversizedInlineResult.stdout, '')
  assert.equal(oversizedAsyncResult.stdout, oversizedInlineResult.stdout)
  assert.equal(oversizedAsyncResult.stderr, oversizedInlineResult.stderr)
  assert.match(oversizedAsyncResult.stderr, /OF_K2_TOO_LARGE/)
  assert.match(oversizedAsyncResult.stderr, /ack the batch/)
  assert.match(oversizedAsyncResult.stderr, new RegExp('9'.repeat(32)))
  k2Return202 = false

  const releasedBatch = '2'.repeat(32)
  const nackArgs = ['k2', 'nack', 'events_01', subscription.id, releasedBatch, '--profile', 'e2e']
  k2Return202 = false
  const nackInline = await run(nackArgs)
  k2Return202 = true
  const nackAsync = await run(nackArgs)
  assert.equal(nackAsync, nackInline)
  assert.deepEqual(JSON.parse(nackInline), { batchId: releasedBatch, released: true })

  const configureByName = ['k2', 'configure', 'events_01', '--retention-seconds', '7200', '--profile', 'e2e']
  const configureById = ['k2', 'configure', createdK2.stream_id, '--retention-seconds', '7200', '--profile', 'e2e']
  k2Return202 = false
  const configureInline = await run(configureByName)
  k2Return202 = true
  const configureAsync = await run(configureById)
  assert.equal(configureAsync, configureInline)
  assert.deepEqual(JSON.parse(configureInline), { config: { name: 'events_01', retentionSeconds: 7200 } })

  const configArgs = ['k2', 'config', createdK2.stream_id, '--profile', 'e2e']
  k2Return202 = false
  const configInline = await run(configArgs)
  k2Return202 = true
  const configAsync = await run(configArgs)
  assert.equal(configAsync, configInline)

  const missingSubscription = '0'.repeat(32)
  const missingUnsubscribeArgs = ['k2', 'unsubscribe', 'events_01', missingSubscription, '--profile', 'e2e']
  k2Return202 = false
  const missingInlineResult = await spawnOf(withConfirmation(missingUnsubscribeArgs))
  k2Return202 = true
  const missingAsyncResult = await spawnOf(withConfirmation(missingUnsubscribeArgs))
  assert.equal(missingInlineResult.status, 1)
  assert.equal(missingAsyncResult.status, missingInlineResult.status)
  assert.equal(missingInlineResult.stdout, '')
  assert.equal(missingAsyncResult.stdout, missingInlineResult.stdout)
  assert.equal(missingAsyncResult.stderr, missingInlineResult.stderr)
  assert.match(missingAsyncResult.stderr, /OF_K2_SUBSCRIPTION_NOT_FOUND/)

  const failedBatch = 'f'.repeat(32)
  const failedAckArgs = ['k2', 'ack', 'events_01', subscription.id, failedBatch, '--profile', 'e2e']
  k2Return202 = false
  const failedInlineResult = await spawnOf(failedAckArgs)
  k2Return202 = true
  const failedAsyncResult = await spawnOf(failedAckArgs)
  assert.equal(failedInlineResult.status, 1)
  assert.equal(failedAsyncResult.status, failedInlineResult.status)
  assert.equal(failedInlineResult.stdout, '')
  assert.equal(failedAsyncResult.stdout, failedInlineResult.stdout)
  assert.equal(failedAsyncResult.stderr, failedInlineResult.stderr)
  assert.match(failedAsyncResult.stderr, /OF_K2_LEASE_LOST/)
  k2Return202 = false

  await run(['deploy', '--profile', 'e2e', join(tmp, 'tail-target')])
  await run(['deploy', '--profile', 'e2e', join(tmp, 'stream-target')])
  const storePut = JSON.parse(await run(['secrets-store', 'put', 'default', 'api-key', '--profile', 'e2e'], 'store-secret\n'))
  assert.equal(storePut.published, true)
  assert.equal(JSON.stringify(storePut).includes('store-secret'), false)
  assert.equal(secretsStorePuts.at(-1).value, 'store-secret')
  assert.ok(JSON.parse(await run(['secrets-store', 'list', '--profile', 'e2e'])).secrets.some((x) => x.store_id === 'default' && x.secret_name === 'api-key'))
  const secretPutsBeforeInvalid = secretsStorePuts.length
  assert.match(await runErr(['secrets-store', 'put', 'default', 'empty', '--profile', 'e2e'], '\n'), /1 byte to 64 KiB/)
  assert.match(await runErr(['secrets-store', 'put', 'bad/store', 'x', '--profile', 'e2e'], 'x'), /store-id and secret-name/)
  assert.equal(secretsStorePuts.length, secretPutsBeforeInvalid)
  const wfDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'wf')]))
  assert.equal(wfDeploy.workflowsSynced, 1)
  assert.equal(workflowPosts.at(-1).body.name, 'order-flow')
  assert.equal(workflowPosts.at(-1).body.limitsSteps, 10)
  assert.equal(workflowPosts.at(-1).body.admissionMode, 'queue')
  assert.equal(workflowPosts.at(-1).body.queueDepthLimit, 250)
  assert.equal((deployBodies.at(-1).bindings ?? []).some((x) => x.name === 'WF'), false)
  assert.equal(JSON.parse(await run(['workflows', 'list', '--worker', 'wf-worker', '--profile', 'e2e'])).workflows.length, 1)
  const wfUpsert = JSON.parse(await run(['workflows', 'upsert', 'order-flow', '--worker', 'wf-worker', '--class-name', 'OrderFlow', '--binding', 'WF', '--limits-steps', '20', '--admission-mode', 'queue', '--queue-depth-limit', '300', '--profile', 'e2e']))
  assert.equal(wfUpsert.workflow.limits_steps, 20)
  assert.equal(wfUpsert.workflow.admission_mode, 'queue')
  assert.equal(wfUpsert.workflow.queue_depth_limit, 300)
  writeFileSync(join(tmp, 'wf', 'of.toml'), 'name="wf-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[vars]\nWF="conflict"\n')
  const wfDeployBodiesBeforeConflict = deployBodies.length
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'wf')]), /existing workflow declaration 'order-flow' uses binding 'WF'/)
  assert.equal(deployBodies.length, wfDeployBodiesBeforeConflict)
  writeFileSync(join(tmp, 'wf', 'of.toml'), 'name="wf-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n')
  assert.equal(JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'wf')])).workflowsSynced, 0)
  assert.equal(JSON.parse(await run(['workflows', 'list', '--worker', 'wf-worker', '--profile', 'e2e'])).workflows.length, 1)
  const wfStats = JSON.parse(await run(['workflows', 'stats', 'order-flow', '--worker', 'wf-worker', '--profile', 'e2e']))
  assert.equal(wfStats.workflow, 'order-flow')
  assert.equal(wfStats.className, 'OrderFlow')
  assert.equal(wfStats.instances, 2)
  assert.equal(wfStats.storageBytes, 8192)
  const wfInstances = JSON.parse(await run(['workflows', 'instances', 'order-flow', '--profile', 'e2e']))
  assert.equal(wfInstances.workflow, 'order-flow')
  assert.equal(wfInstances.total, 1)
  assert.equal(wfInstances.instances[0].id, 'inst-1')
  assert.match(await runErr(['workflows', 'instances', 'missing-wf', '--profile', 'e2e']), /404|Workflow not found/)
  assert.match(await runErr(['workflows', 'stats', 'order-flow', '--profile', 'e2e']), /requires --worker/)
  const wfCreate = JSON.parse(await run(['wfop', '--worker', 'wf-worker', '--workflow', 'order-flow', '--op', 'create', '--instance', 'inst-created', '--params', '{"order":1}', '--profile', 'e2e']))
  assert.equal(wfCreate.kind, 'WF_CREATE')
  assert.equal(wfCreate.instanceId, 'inst-created')
  assert.deepEqual(wfCreate.params, { order: 1 })
  const wfEvent = JSON.parse(await run(['wfop', '--worker', 'wf-worker', '--workflow', 'order-flow', '--op', 'sendEvent', '--instance', 'inst-1', '--event-type', 'paid', '--payload', '{"amount":2}', '--profile', 'e2e']))
  assert.equal(wfEvent.kind, 'WF_EVENT')
  assert.deepEqual(wfEvent.payloadEcho, { amount: 2 })
  const wfOpsBeforeInvalid = workflowOps.size
  assert.match(await runErr(['wfop', '--worker', 'wf-worker', '--workflow', 'order-flow', '--op', 'get', '--profile', 'e2e']), /requires --instance/)
  assert.match(await runErr(['wfop', '--worker', 'wf-worker', '--workflow', 'order-flow', '--op', 'action', '--instance', 'inst-1', '--action', 'bad', '--profile', 'e2e']), /--action must be/)
  assert.equal(workflowOps.size, wfOpsBeforeInvalid)
  assert.equal(JSON.parse(await run(['workflows', 'delete', 'order-flow', '--worker', 'wf-worker', '--profile', 'e2e'])).deleted, true)
  assert.equal(JSON.parse(await run(['workflows', 'list', '--worker', 'wf-worker', '--profile', 'e2e'])).workflows.length, 0)
  const wfPostsBeforeInvalid = workflowPosts.length
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'wf-bad')]), /does not extend WorkflowEntrypoint/)
  assert.equal(workers.has('e2e:wf-bad-worker'), false)
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'wf-collide')]), /workflow binding 'WF' conflicts/)
  assert.equal(workers.has('e2e:wf-collide-worker'), false)
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'wf-missing-target')]), /scriptName worker 'missing-target' is not an active/)
  assert.equal(workers.has('e2e:wf-missing-target-worker'), false)
  assert.match(await runErr(['workflows', 'upsert', 'bad space', '--worker', 'wf-worker', '--class-name', 'OrderFlow', '--binding', 'WF', '--profile', 'e2e']), /workflow name must match/)
  assert.equal(workflowPosts.length, wfPostsBeforeInvalid)

  const providerDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'do-provider')]))
  assert.equal(providerDeploy.durableObjectClassesDeclared, 1)
  assert.deepEqual(deployBodies.at(-1).durableObjectClasses, [{ className: 'ProvidedDO', enableSql: true }])
  const ownerDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'do-owner')]))
  assert.equal(ownerDeploy.durableObjectClassesDeclared, 2)
  assert.deepEqual(deployBodies.at(-1).durableObjectClasses, [
    { className: 'Counter', enableSql: true },
    { className: 'KvCounter', enableSql: false },
  ])
  assert.deepEqual(deployBodies.at(-1).bindings, [
    { name: 'COUNTER', type: 'DO', resourceId: 'e2e:do-owner:Counter', permissionRead: true, permissionWrite: true },
  ])
  const consumerDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'do-consumer')]))
  assert.equal(consumerDeploy.durableObjectClassesDeclared, 0)
  assert.equal(Object.hasOwn(deployBodies.at(-1), 'durableObjectClasses'), false)
  assert.deepEqual(deployBodies.at(-1).bindings, [
    { name: 'PROVIDED', type: 'DO', resourceId: 'e2e:do-provider:ProvidedDO', permissionRead: true, permissionWrite: true },
  ])
  // Existing plane rows remain authoritative on redeploy: keeping the binding
  // while omitting the additive migration does not delete or recreate state.
  writeFileSync(join(tmp, 'do-owner', 'wrangler.toml'), `name="do-owner"
main="main.js"
compatibility_date="2024-09-25"
no_bundle=true

[durable_objects]
bindings=[{name="COUNTER",class_name="Counter"}]
`)
  const ownerRedeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'do-owner')]))
  assert.equal(ownerRedeploy.durableObjectClassesDeclared, 0)
  assert.equal(Object.hasOwn(deployBodies.at(-1), 'durableObjectClasses'), false)
  assert.deepEqual(deployBodies.at(-1).bindings, [
    { name: 'COUNTER', type: 'DO', resourceId: 'e2e:do-owner:Counter', permissionRead: true, permissionWrite: true },
  ])
  // A different storage mode for an existing class is never an additive
  // deploy mutation; it fails before a new version is written.
  writeFileSync(join(tmp, 'do-owner', 'wrangler.toml'), `name="do-owner"
main="main.js"
compatibility_date="2024-09-25"
no_bundle=true

[durable_objects]
bindings=[{name="COUNTER",class_name="Counter"}]

[[migrations]]
tag="v1"
new_classes=["Counter"]
`)
  const bodiesBeforeDoModeConflict = deployBodies.length
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'do-owner')]), /already exists with enableSql=true/)
  assert.equal(deployBodies.length, bodiesBeforeDoModeConflict)
  const ownerClassesBeforeTransfer = JSON.parse(await run(['durable-objects', 'list', '--worker', 'do-owner', '--profile', 'e2e'])).classes
  const kvCounter = ownerClassesBeforeTransfer.find((row) => row.className === 'KvCounter')
  assert(kvCounter && kvCounter.enableSql === false && kvCounter.transferFromWorkerId === null)
  assert.match(
    await runErr(['durable-objects', 'transfer', '--worker', 'do-provider', '--from-script', 'do-owner', '--from', 'Counter', '--to', 'MovedCounter', '--profile', 'e2e']),
    /referenced by an active version/
  )
  assert.match(
    await runErr(['durable-objects', 'transfer', '--worker', 'do-provider', '--from-script', 'do-owner', '--from', 'KvCounter', '--to', 'ProvidedDO', '--profile', 'e2e']),
    /already exists/
  )
  assert.match(
    await runErr(['durable-objects', 'transfer', '--worker', 'do-provider', '--from-script', 'do-provider', '--from', 'KvCounter', '--to', 'MovedCounter', '--profile', 'e2e']),
    /source and destination workers must differ/
  )
  assert.match(
    await runErr(['durable-objects', 'transfer', '--worker', 'do-provider', '--from-script', 'do-owner', '--from', 'kvCounter', '--to', 'MovedCounter', '--profile', 'e2e']),
    /must match \[A-Z\]/
  )
  const transfer = JSON.parse(await run(['durable-objects', 'transfer', '--worker', 'do-provider', '--from-script', 'do-owner', '--from', 'KvCounter', '--to', 'MovedCounter', '--profile', 'e2e']))
  assert.equal(transfer.applied, true)
  const ownerClassesAfterTransfer = JSON.parse(await run(['durable-objects', 'list', '--worker', 'do-owner', '--profile', 'e2e'])).classes
  assert.equal(ownerClassesAfterTransfer.some((row) => row.className === 'KvCounter'), false)
  const providerClassesAfterTransfer = JSON.parse(await run(['durable-objects', 'list', '--worker', 'do-provider', '--profile', 'e2e'])).classes
  assert.deepEqual(
    providerClassesAfterTransfer.find((row) => row.className === 'MovedCounter'),
    {
      className: 'MovedCounter',
      uniqueKey: kvCounter.uniqueKey,
      enableSql: false,
      transferFromWorkerId: 'e2e:do-owner',
    }
  )
  assert.match(
    await runErr(['durable-objects', 'transfer', '--worker', 'do-consumer', '--from-script', 'do-provider', '--from', 'MovedCounter', '--to', 'ChainedCounter', '--profile', 'e2e']),
    /already has transfer lineage/
  )
  const doStats = JSON.parse(await run(['durable-objects', 'stats', 'MovedCounter', '--profile', 'e2e']))
  assert.equal(doStats.className, 'MovedCounter')
  assert.equal(doStats.instances, 1)
  assert.equal(doStats.storageBytes, 2048)
  const doInstances = JSON.parse(await run(['durable-objects', 'instances', 'MovedCounter', '--profile', 'e2e']))
  assert.equal(doInstances.className, 'MovedCounter')
  assert.equal(doInstances.total, 1)
  assert.equal(doInstances.instances[0].id, 'do-inst-1')
  assert.match(await runErr(['durable-objects', 'instances', 'MissingClass', '--profile', 'e2e']), /404|Durable Object class not found/)

  assert.match(
    await runErr(['durable-objects', 'delete', '--worker', 'do-owner', '--class', 'Counter', '--profile', 'e2e']),
    /referenced by a version/
  )
  const renamed = JSON.parse(await run(['durable-objects', 'rename', '--worker', 'do-provider', '--from', 'MovedCounter', '--to', 'RenamedCounter', '--profile', 'e2e']))
  assert.equal(renamed.applied, true)
  const providerClassesAfterRename = JSON.parse(await run(['durable-objects', 'list', '--worker', 'do-provider', '--profile', 'e2e'])).classes
  assert.deepEqual(
    providerClassesAfterRename.find((row) => row.className === 'RenamedCounter'),
    {
      className: 'RenamedCounter',
      uniqueKey: kvCounter.uniqueKey,
      enableSql: false,
      transferFromWorkerId: 'e2e:do-owner',
    }
  )
  const deleted = JSON.parse(await run(['durable-objects', 'delete', '--worker', 'do-provider', '--class', 'RenamedCounter', '--profile', 'e2e']))
  assert.equal(deleted.deleted, true)
  const providerClassesAfterDelete = JSON.parse(await run(['durable-objects', 'list', '--worker', 'do-provider', '--profile', 'e2e'])).classes
  assert.equal(providerClassesAfterDelete.some((row) => row.className === 'RenamedCounter'), false)
  assert.match(
    await runErr(['durable-objects', 'delete', '--worker', 'do-provider', '--class', 'RenamedCounter', '--profile', 'e2e']),
    /Durable Object class not found/
  )
  // Native camelCase arrays are the normalized input shape; use wrangler form
  // below for the user-facing negative cases.
  writeFileSync(join(tmp, 'qc-bad', 'wrangler.toml'), `name="qc-bad-worker"
main="main.js"
compatibility_date="2024-09-25"
no_bundle=true

[durable_objects]
bindings=[{name="MISSING",class_name="MissingDO"}]
`)
  const bodiesBeforeMissingDo = deployBodies.length
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /class 'MissingDO' is not declared/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  assert.equal(deployBodies.length, bodiesBeforeMissingDo)
  writeFileSync(join(tmp, 'qc-bad', 'wrangler.toml'), `name="qc-bad-worker"
main="main.js"
compatibility_date="2024-09-25"
no_bundle=true

[durable_objects]
bindings=[{name="MISSING",class_name="MissingDO",script_name="do-provider"}]
`)
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /scriptName worker 'do-provider'/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'wrangler.toml'), `name="qc-bad-worker"
main="main.js"
compatibility_date="2024-09-25"
no_bundle=true

[[migrations]]
tag="v2"
renamed_classes=[{from="OldDO",to="NewDO"}]
`)
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /additive durable-object migrations only/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'wrangler.toml'), `name="qc-bad-worker"
main="main.js"
compatibility_date="2024-09-25"
no_bundle=true

[[migrations]]
tag="v2"
deleted_classes=["OldDO"]
`)
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /additive durable-object migrations only/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  rmSync(join(tmp, 'qc-bad', 'wrangler.toml'), { force: true })

  const qcDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'qc')]))
  assert.equal(qcDeploy.worker, 'qc-worker')
  assert.equal(qcDeploy.flagshipAppsSynced, 1)
  assert.equal(flagshipPuts.at(-1).appId, 'checkout')
  assert.equal(flagshipPuts.at(-1).config.appId, 'checkout')
  assert.equal(flagshipPuts.at(-1).config.flags.newCheckout.defaultVariant, 'off')
  assert.equal(JSON.stringify(deployBodies.at(-1)).includes('store-secret'), false)
  assert.ok(JSON.parse(await run(['flagship', 'list', '--profile', 'e2e'])).apps.some((app) => app.appId === 'checkout'))
  assert.equal(JSON.parse(await run(['flagship', 'publish', '--profile', 'e2e'])).published, true)
  writeFileSync(join(tmp, 'flagship-checkout.json'), JSON.stringify({
    flags: {
      newCheckout: {
        type: 'boolean',
        enabled: true,
        variants: { on: true, off: false },
        defaultVariant: 'on',
      },
    },
  }))
  const flagshipPut = JSON.parse(await run(['flagship', 'put', 'checkout', join(tmp, 'flagship-checkout.json'), '--profile', 'e2e']))
  assert.equal(flagshipPut.published, true)
  assert.equal(typeof flagshipPut.revision, 'number')
  assert.ok(publishCauses.includes('FLAGSHIP'))
  assert.equal(JSON.parse(await run(['flagship', 'get', 'checkout', '--profile', 'e2e'])).config.flags.newCheckout.defaultVariant, 'on')
  const putsBeforeInvalid = flagshipPuts.length
  writeFileSync(join(tmp, 'flagship-invalid.json'), JSON.stringify({ flags: {}, extra: true }))
  assert.match(await runErr(['flagship', 'put', 'scratch', join(tmp, 'flagship-invalid.json'), '--profile', 'e2e']), /invalid Flagship config/)
  assert.equal(flagshipPuts.length, putsBeforeInvalid)
  writeFileSync(join(tmp, 'flagship-scratch.json'), JSON.stringify({ flags: { empty: { type: 'boolean', enabled: true, variants: { on: true }, defaultVariant: 'on' } } }))
  JSON.parse(await run(['flagship', 'put', 'scratch', join(tmp, 'flagship-scratch.json'), '--profile', 'e2e']))
  assert.equal(JSON.parse(await run(['flagship', 'delete', 'scratch', '--profile', 'e2e'])).deleted, true)
  assert.match(await runErr(['flagship', 'delete', 'checkout', '--profile', 'e2e']), /referenced by a version/)
  const qcBody = deployBodies.at(-1)
  assert.equal(Object.hasOwn(qcBody, 'tag'), false)
  assert.deepEqual(qcBody.queueConsumers, [{
    queueId: createdQueue.queue_id,
    queueName: 'cli-queue',
    deadLetterQueueId: createdDlq.queue_id,
    maxBatchSize: 5,
    maxBatchTimeoutMs: 1000,
    maxRetries: 2,
    retryDelaySeconds: 3,
    maxConcurrency: 4,
  }])
  assert.equal(qcBody.versionMetadata, 'CF_VERSION_METADATA')
  assert.deepEqual(qcBody.observability, { enabled: true, logsEnabled: true, headSamplingRatePpm: 250000, invocationLogs: false })
  assert.deepEqual(qcBody.quotas, { cpuMs: 100, memoryMb: 128, subrequests: 50, outboundConnections: 8 })
  assert.deepEqual(qcBody.tailConsumers, ['e2e:tail-target'])
  assert.deepEqual(qcBody.streamingTailConsumers, ['e2e:stream-target'])
  assert.deepEqual(qcBody.bindings, [
    { name: 'AE', type: 'ANALYTICS_ENGINE', resourceId: 'weather' },
    { name: 'BROWSER', type: 'BROWSER', resourceId: 'browser' },
    { name: 'DB', type: 'HYPERDRIVE', resourceId: `ofdb:${createdHyperdrive.hyperdrive_id}`, permissionRead: true, permissionWrite: true },
    { name: 'EMAIL', type: 'SEND_EMAIL', resourceId: 'EMAIL', allowedDestinationAddresses: ['a@example.com', 'b@example.com'], allowedSenderAddresses: ['ops@example.com'] },
    { name: 'FLAGS', type: 'FLAGSHIP', resourceId: 'checkout' },
    { name: 'IMAGES', type: 'IMAGES', resourceId: 'images' },
    { name: 'LOADER', type: 'WORKER_LOADER', resourceId: 'loader' },
    { name: 'PG', type: 'PG', resourceId: `ofpg:${createdPg.pg_id}`, permissionRead: true, permissionWrite: true },
    { name: 'PIN', type: 'SEND_EMAIL', resourceId: 'PIN', destinationAddress: 'test@example.com' },
    { name: 'RL', type: 'RATELIMIT', resourceId: '1001:1500:60' },
    { name: 'RPC', type: 'SERVICE', resourceId: 'e2e:stream-target', entrypoint: 'Api', props: '{"region":"test","z":1}' },
    { name: 'SECRET', type: 'SECRETS_STORE', resourceId: 'secrets-store:default:api-key', storeId: 'default', secretName: 'api-key' },
    { name: 'STREAM', type: 'K2', resourceId: createdK2.stream_id, permissionRead: true, permissionWrite: true },
    { name: 'SVC', type: 'SERVICE', resourceId: 'e2e:tail-target' },
    { name: 'UNSAFE', type: 'UNSAFE_EVAL', resourceId: 'unsafe-eval' },
    { name: 'VECTORIZE', type: 'VECTORIZE', resourceId: createdIndex.index_id, indexName: 'docs-index', dimensions: 3, metric: 'cosine' },
  ])
  assert.match(await runErr(['vectorize', 'delete', 'docs-index', '--profile', 'e2e']), /referenced by a version/)
  assert.match(await runErr(['hyperdrive', 'delete', 'edge-db', '--profile', 'e2e']), /referenced by a version/)
  assert.match(await runErr(['pg', 'delete', 'edge-pg', '--profile', 'e2e']), /referenced by a version/)
  assert.match(await runErr(['k2', 'delete', 'events_01', '--profile', 'e2e']), /referenced by a version/)
  JSON.parse(await run(['vectorize', 'create', 'scratch-index', '--dimensions', '2', '--metric', 'euclidean', '--profile', 'e2e']))
  assert.equal(JSON.parse(await run(['vectorize', 'delete', 'scratch-index', '--profile', 'e2e'])).purged, true)
  assert.match(await runErr(['secrets-store', 'delete', 'default', 'api-key', '--profile', 'e2e']), /referenced by a version/)
  JSON.parse(await run(['secrets-store', 'put', 'default', 'scratch-key', '--profile', 'e2e'], 'scratch-secret'))
  assert.equal(JSON.parse(await run(['secrets-store', 'delete', 'default', 'scratch-key', '--profile', 'e2e'])).deleted, true)
  assert.equal(JSON.parse(await run(['secrets-store', 'publish', '--profile', 'e2e'])).published, true)
  await run(['deploy', '--profile', 'e2e', join(tmp, 'typedvars')])
  assert.deepEqual(deployBodies.at(-1).vars, { STR: 'x', NUM: 42, OBJ: { nested: true }, ARR: [1, 'x'], NIL: null })
  await run(['deploy', '--profile', 'e2e', '--var', 'NUM:override', join(tmp, 'typedvars')])
  assert.deepEqual(deployBodies.at(-1).vars, { STR: 'x', NUM: 'override', OBJ: { nested: true }, ARR: [1, 'x'], NIL: null })
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'typedvars-bad')]), /exceeds the plane 16 KiB JSON binding limit/)
  assert.equal(workers.has('e2e:typed-vars-bad'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[[queueConsumers]]\nqueue="cli-queue"\ndeadLetterQueue="cli-queue"\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /deadLetterQueue must differ/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[[queueConsumers]]\nqueue="cli-queue"\nmaxBatchTimeoutMs=1500\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /maxBatchTimeoutMs must be whole seconds/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[[queueConsumers]]\nqueue="missing-queue"\n')
  // A consumer naming a queue that does not exist yet auto-provisions it
  // under the configured name instead of failing the deploy.
  await run(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')])
  const autoQueues = [...queues.values()].filter((x) => x.name === 'missing-queue')
  assert.equal(autoQueues.length, 1)
  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'qc-bad-worker'])).deleted, true)
  for (const q of autoQueues) queues.delete(q.queue_id)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings]\nversionMetadata="1BAD"\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /valid env identifier/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings.k2]\nSTREAM="stream"\n')
  const deployBodiesBeforeMissingK2 = deployBodies.length
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /stream 'stream' not found/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  assert.equal(deployBodies.length, deployBodiesBeforeMissingK2)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings.hyperdrive]\nDB="no-credential-db"\n')
  const deployBodiesBeforeNoCredential = deployBodies.length
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /has no credential/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  assert.equal(deployBodies.length, deployBodiesBeforeNoCredential)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings.pg]\nPG="no-credential-pg"\n')
  const deployBodiesBeforeNoPgCredential = deployBodies.length
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /has no credential/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  assert.equal(deployBodies.length, deployBodiesBeforeNoPgCredential)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings.ratelimit]\nRL={namespaceId="1001",limit=1500,period=30}\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /period must be 10 or 60/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings.vectorize]\nVECTORIZE={index_name="docs-index",dimensions=4,metric="cosine"}\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /immutable dimensions\/metric/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings.flagship]\nFLAGS="missing-app"\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /Flagship app 'missing-app' is not declared/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings.sendEmail]\nEMAIL={destinationAddress="not-an-email"}\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /invalid email address/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[observability]\nenabled=true\nlogsEnabled=true\ninvocationLogs=true\nheadSamplingRatePpm=1000001\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /headSamplingRatePpm must be at most/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[quotas]\ncpuMs=0\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /quotas.cpuMs must be within/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings.service]\nSVC="missing-service"\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /target worker 'missing-service' not found/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings.service]\nSVC={service="tail-target",entrypoint="default"}\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /invalid entrypoint/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[[tailConsumers]]\nservice="missing-tail"\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /target worker 'missing-tail' not found/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  writeFileSync(join(tmp, 'qc-bad', 'of.toml'), 'name="qc-bad-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[[tailConsumers]]\nservice="tail-target"\n\n[[streamingTailConsumers]]\nservice="tail-target"\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'qc-bad')]), /cannot be both a tail consumer and a streaming tail consumer/)
  assert.equal(workers.has('e2e:qc-bad-worker'), false)
  const assetsDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'assetsw')]))
  assert.equal(typeof assetsDeploy.assetManifest, 'string')
  const assetsBody = deployBodies.at(-1)
  const assetsBinding = assetsBody.bindings.find((x) => x.type === 'ASSETS')
  assert.equal(assetsBinding.name, 'ASSETS')
  assert.equal(assetsBinding.resourceId, assetsDeploy.assetManifest)
  assert.equal(assetsBody.assetsRouting, 'ASSETS_FIRST')
  assert.deepEqual(assetsBody.assetsRunWorkerFirst, ['/api/*', '!/assets/*'])
  assert.equal(assetsBody.assetsBasePath, '/blog/')
  assert.equal(assetManifests.has(assetsDeploy.assetManifest), true)
  assert.equal(assetsBinding.permissionRead, true)
  assert.equal(assetsBinding.permissionWrite, false)
  const uploadedManifest = JSON.parse(assetManifests.get(assetsDeploy.assetManifest).toString('utf8'))
  assert.deepEqual(uploadedManifest.files.map((x) => x.path), ['/app.js', '/index.html'])
  for (const file of uploadedManifest.files) {
    assert.equal(assetObjects.has(file.sha256), true)
    assert.equal(assetObjects.get(file.sha256).length, file.size)
  }
  writeFileSync(join(tmp, 'assetpre', 'of.toml'), `name="asset-pre-worker"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[bindings.assets]\nPRECOMPUTED="${assetsDeploy.assetManifest}"\n`)
  const assetObjectUploadsBeforePrecomputed = assetObjectUploads
  const assetManifestUploadsBeforePrecomputed = assetManifestUploads
  await run(['deploy', '--profile', 'e2e', join(tmp, 'assetpre')])
  assert.equal(assetObjectUploads, assetObjectUploadsBeforePrecomputed)
  assert.equal(assetManifestUploads, assetManifestUploadsBeforePrecomputed)
  const precomputedBinding = deployBodies.at(-1).bindings.find((x) => x.name === 'PRECOMPUTED')
  assert.deepEqual(precomputedBinding, {
    name: 'PRECOMPUTED',
    type: 'ASSETS',
    resourceId: assetsDeploy.assetManifest,
    permissionRead: true,
    permissionWrite: false,
  })
  const deployBodiesBeforeMissingAsset = deployBodies.length
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'assetmissing')]), /Asset manifest is not uploaded/)
  assert.equal(deployBodies.length, deployBodiesBeforeMissingAsset + 1)
  assert.equal(workers.get('e2e:asset-missing-worker').versions.length, 0)
  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'asset-missing-worker'])).deleted, true)
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'assetcombo')]), /cannot combine precomputed asset bindings/)
  assert.equal(workers.has('e2e:asset-combo-worker'), false)

  writeFileSync(join(tmp, 'hostw', 'wrangler.toml'), 'name="host-worker"\nmain="main.js"\ncompatibility_date="2024-09-25"\nno_bundle=true\nroutes=[{pattern="routehost.example.com/*",zone_name="example.com"},{pattern="auto.example.com",custom_domain=true}]\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'hostw')]), /route hostnames require an existing worker attachment/)
  assert.equal(workers.has('e2e:host-worker'), false)
  writeFileSync(join(tmp, 'hostw', 'wrangler.toml'), 'name="host-worker"\nmain="main.js"\ncompatibility_date="2024-09-25"\nno_bundle=true\n')
  await run(['deploy', '--profile', 'e2e', join(tmp, 'hostw')])
  workers.get('e2e:host-worker').hostnames.push({ hostname: 'host-worker.managed.example.com', status: 'VERIFIED', kind: 'MANAGED' })
  await run(['hostnames', 'add', '--profile', 'e2e', '--worker', 'host-worker', 'routehost.example.com'])
  writeFileSync(join(tmp, 'hostw', 'wrangler.toml'), 'name="host-worker"\nmain="main.js"\ncompatibility_date="2024-09-25"\nno_bundle=true\nroutes=[{pattern="routehost.example.com/*",zone_name="example.com"},{pattern="auto.example.com",custom_domain=true}]\n')
  const hostDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'hostw')]))
  assert.equal(hostDeploy.hostnamesAttached, 1)
  assert.deepEqual(
    JSON.parse(await run(['hostnames', 'ls', '--profile', 'e2e', '--worker', 'host-worker'])).hostnames.map((x) => `${x.kind}:${x.hostname}`).sort(),
    ['CUSTOM:auto.example.com', 'CUSTOM:routehost.example.com', 'MANAGED:host-worker.managed.example.com']
  )
  const hostRedeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'hostw')]))
  assert.equal(hostRedeploy.hostnamesAttached, 0)
  const autoDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'hostauto')]))
  assert.equal(autoDeploy.hostnamesAttached, 1)
  const nativeDeploy = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'hostnative')]))
  assert.equal(nativeDeploy.hostnamesAttached, 1)
  const deployBodiesBeforeHostnameConflict = deployBodies.length
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'hostconflict')]), /Hostname already claimed/)
  assert.equal(deployBodies.length, deployBodiesBeforeHostnameConflict)
  assert.equal(workers.get('e2e:host-conflict-worker').versions.length, 0)
  await run(['hostnames', 'add', '--profile', 'e2e', '--worker', 'host-worker', 'manual.example.com'])
  const deployBodiesBeforeHostnameDrift = deployBodies.length
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'hostw')]), /custom hostnames not declared in config/)
  assert.equal(deployBodies.length, deployBodiesBeforeHostnameDrift)
  await run(['hostnames', 'rm', '--profile', 'e2e', '--worker', 'host-worker', 'manual.example.com'])
  writeFileSync(join(tmp, 'hostw', 'wrangler.toml'), 'name="host-worker"\nmain="main.js"\ncompatibility_date="2024-09-25"\nno_bundle=true\nroutes=[{pattern="routehost.example.com/*",zone_name="example.com"}]\n')
  assert.match(await runErr(['deploy', '--profile', 'e2e', join(tmp, 'hostw')]), /custom hostnames not declared in config/)
  await run(['hostnames', 'rm', '--profile', 'e2e', '--worker', 'host-worker', 'auto.example.com'])
  const hostConverged = JSON.parse(await run(['deploy', '--json', '--profile', 'e2e', join(tmp, 'hostw')]))
  assert.equal(hostConverged.hostnamesAttached, 0)
  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'host-worker'])).deleted, true)
  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'host-auto-worker'])).deleted, true)
  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'host-native-worker'])).deleted, true)
  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'host-conflict-worker'])).deleted, true)

  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'asset-pre-worker'])).deleted, true)
  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'assets-worker'])).deleted, true)
  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'qc-worker'])).deleted, true)
  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'tail-target'])).deleted, true)
  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'stream-target'])).deleted, true)
  assert.deepEqual(JSON.parse(await run(['queues', 'delete', 'cli-queue', '--profile', 'e2e'])), { success: true, dropped: true })
  assert.deepEqual(JSON.parse(await run(['queues', 'delete', 'cli-dlq', '--profile', 'e2e'])), { success: true, dropped: true })

  const missing = await runErr(['deploy', '--profile', 'e2e', join(tmp, 'missing')])
  assert.match(missing, /secret binding 'API_KEY' has no control-plane value/)
  assert.equal(workers.has('e2e:e2e-missing'), false)
  const beforeFollow = requests.length
  assert.match(await runErr(['logs', '--profile', 'e2e', '--worker', 'e2e', '--follow']), /do not support --follow/)
  assert.equal(requests.length, beforeFollow)
  assert(!requests.some((x) => x.includes('super-secret-value')))
  const allCliOutput = cliOutput.join('')
  for (const credential of [token, badToken, starKey, narrowKey, forgedKey, overrideKey]) {
    assert(!allCliOutput.includes(credential), 'CLI output must not echo a credential')
  }
  assert(!allCliOutput.includes('super-secret-value'), 'CLI output must not echo secret values')
  assert(!allCliOutput.includes('build-secret-value-9f3e'), 'CLI output must not echo build secret values')
  assert(!allCliOutput.includes('create-secret-value-7c1d'), 'CLI output must not echo container create secret values')
  assert(!allCliOutput.includes('inline-create-secret-9f3e'), 'CLI output must not echo rejected argv secret values')
  assert(!allCliOutput.includes('inline-equals-secret-b7d2'), 'CLI output must not echo rejected inline argv secret values')
  assert(!allCliOutput.includes('malformed-inline-secret-4c6a'), 'CLI output must not echo rejected malformed argv secret values')
  console.log(`control-plane CLI contract e2e ok (${requests.length} requests)`)
} finally {
  server.close()
  rmSync(tmp, { recursive: true, force: true })
}
