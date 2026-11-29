#!/usr/bin/env node
// Contract e2e for the control-plane CLI: real `of` binary against an
// in-process plane-shaped HTTP API. This checks CLI auth, paths, argument
// parsing, JSON unwrapping, and secret redaction without needing Docker.
import http from 'node:http'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'

const token = 'e2e-token-0123456789abcdef0123456789abcdef0123456789abcdef'
const workers = new Map()
const namespaces = new Map()
const kvOps = new Map()
const buckets = new Map()
const r2Ops = new Map()
const requests = []
const secretPuts = []
const deployBodies = []
const cliOutput = []
let revision = 0
const json = (res, status, data) => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(status >= 400 ? { error: { code: 'E2E', message: data } } : { data }))
}
const wid = (team, name) => `${team}:${name}`
const workerOf = (parts) => {
  const i = parts.indexOf('workers')
  return workers.get(wid(parts[parts.indexOf('teams') + 1], decodeURIComponent(parts[i + 1] ?? '')))
}
const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x')
  const parts = u.pathname.split('/').filter(Boolean)
  requests.push(`${req.method} ${u.pathname}${u.search}`)
  if (req.headers.authorization !== `Bearer ${token}`) return json(res, 401, 'bad token')
  let body = ''
  req.on('data', (c) => (body += c))
  req.on('end', () => {
    const b = body ? JSON.parse(body) : {}
    if (req.method === 'GET' && u.pathname === '/api/v1/cells') return json(res, 200, { cells: [{ cellId: 'local' }] })
    if (req.method === 'GET' && u.pathname === '/api/v1/teams') return json(res, 200, { teams: [] })
    if (req.method === 'POST' && u.pathname === '/api/v1/teams') return json(res, 201, { team: { teamId: b.teamId } })
    if (req.method === 'POST' && u.pathname === '/api/v1/cells/local/workers') {
      const w = { name: b.name, team: b.teamId, secrets: new Map(), hostnames: [], versions: [], activeVersionId: null }
      workers.set(wid(b.teamId, b.name), w)
      return json(res, 201, { worker: { name: b.name, activeVersionId: null } })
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
        } else {
          return json(res, 400, 'unsupported kv op')
        }
        const opId = `kv-op-${kvOps.size + 1}`
        const status = payload.key === 'force-fail' ? 'FAILED' : payload.key === 'force-pending' ? 'PENDING' : 'DONE'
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
    if (parts[3] === 'local' && parts[4] === 'r2' && parts[5] === 'buckets') {
      const bucketName = parts[6] ? decodeURIComponent(parts[6]) : null
      if (!bucketName && req.method === 'GET') {
        const team = u.searchParams.get('teamId')
        return json(res, 200, { buckets: [...buckets.values()].filter((x) => !team || x.team_id === team).map((x) => ({ bucket_name: x.bucket_name, bucket_id: x.bucket_id, team_id: x.team_id })) })
      }
      if (!bucketName && req.method === 'POST') {
        const bucket = { bucket_name: b.bucketName, bucket_id: `vrt-${b.bucketName}`, team_id: b.teamId, data: new Map() }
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
        buckets.delete(bucketName)
        return json(res, 200, { deleted: true })
      }
    }
    if (parts[3] === 'local' && parts[4] === 'ops' && req.method === 'GET') {
      const opId = decodeURIComponent(parts[5] ?? '')
      const op = kvOps.get(opId) ?? r2Ops.get(opId)
      if (!op) return json(res, 404, 'Op not found')
      return json(res, 200, { channel: 'cell', op })
    }
    if (parts.includes('workers')) {
      const w = workerOf(parts)
      if (!w) return json(res, 404, 'Worker not found')
      const tail = parts.slice(parts.indexOf('workers') + 2)
      if (!tail.length && req.method === 'GET') return json(res, 200, { worker: { activeVersionId: w.activeVersionId }, versions: w.versions, vars: [], secretKeys: [...w.secrets.keys()], hostnames: w.hostnames })
      if (!tail.length && req.method === 'DELETE') { workers.delete(wid(w.team, w.name)); return json(res, 200, { deleted: true, revision: ++revision }) }
      if (tail[0] === 'secrets') {
        if (req.method === 'GET') return json(res, 200, { keys: [...w.secrets.keys()] })
        const key = decodeURIComponent(tail[1] ?? '')
        if (req.method === 'PUT') { w.secrets.set(key, b.value); secretPuts.push({ key, value: b.value }); return json(res, 200, { key, revision: ++revision }) }
        if (req.method === 'DELETE') { w.secrets.delete(key); return json(res, 200, { deleted: true, revision: ++revision }) }
      }
      if (tail[0] === 'deploy-source' && req.method === 'POST') {
        deployBodies.push(b)
        const v = { versionId: b.versionId, bundleSha256: 'e2e-digest', status: 'ACTIVE' }
        if (!w.versions.some((x) => x.versionId === v.versionId)) w.versions.unshift(v)
        w.activeVersionId = v.versionId
        return json(res, 200, { version: v, bundleDigest: 'e2e-digest', activated: true, revision: ++revision })
      }
      if (tail[0] === 'versions' && req.method === 'GET') return json(res, 200, { versions: w.versions })
      if (tail[0] === 'versions' && tail[2] === 'activate' && req.method === 'POST') { w.activeVersionId = decodeURIComponent(tail[1]); return json(res, 200, { workerId: wid(w.team, w.name), versionId: w.activeVersionId, activated: true, revision: ++revision }) }
      if (tail[0] === 'hostnames') {
        if (req.method === 'POST') { w.hostnames.push({ hostname: b.hostname, status: 'VERIFIED', kind: 'CUSTOM' }); return json(res, 201, { hostname: b.hostname, revision: ++revision }) }
        if (req.method === 'DELETE') { const h = decodeURIComponent(tail[1] ?? ''); w.hostnames = w.hostnames.filter((x) => x.hostname !== h); return json(res, 200, { deleted: true, revision: ++revision }) }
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
const of = process.env.OF_BIN || join(target, 'debug', exe)
const spawnOf = (args, input = '') => new Promise((resolve, reject) => {
  const child = spawn(of, args, { env })
  let stdout = ''
  let stderr = ''
  child.stdout.on('data', (c) => (stdout += c))
  child.stderr.on('data', (c) => (stderr += c))
  child.on('error', reject)
  child.on('close', (status) => {
    cliOutput.push(stdout, stderr)
    resolve({ status, stdout, stderr })
  })
  child.stdin.end(input)
})
const run = async (args, input = '') => {
  const r = await spawnOf(args, input)
  if (r.status !== 0) {
    throw new Error(`of ${args.join(' ')} failed\nstdout:${r.stdout}\nstderr:${r.stderr}`)
  }
  return r.stdout
}
const runErr = async (args, input = '') => {
  const r = await spawnOf(args, input)
  if (r.status === 0) throw new Error(`of ${args.join(' ')} unexpectedly succeeded\nstdout:${r.stdout}`)
  return r.stderr || r.stdout
}

try {
  mkdirSync(join(tmp, 'w'))
  writeFileSync(join(tmp, 'w', 'main.js'), 'export default { async fetch() { return new Response("ok") } }\n')
  writeFileSync(join(tmp, 'w', 'vrt.toml'), 'name="e2e"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[secrets]\nAPI_KEY="API_REF"\n')
  writeFileSync(join(tmp, 'secrets'), 'API_REF=super-secret-value\nDIRECT=other-secret\n')
  writeFileSync(join(tmp, 'kv-file.txt'), 'file-value\n')
  writeFileSync(join(tmp, 'r2-binary.bin'), Buffer.from([0, 1, 2, 255]))
  mkdirSync(join(tmp, 'missing'))
  writeFileSync(join(tmp, 'missing', 'main.js'), 'export default {}\n')
  writeFileSync(join(tmp, 'missing', 'vrt.toml'), 'name="e2e-missing"\nmainModule="main.js"\ncompatibilityDate="2024-09-25"\n\n[secrets]\nAPI_KEY="API_REF"\n')
  const badToken = 'bad-token-0123456789abcdef0123456789abcdef0123456789'
  await runErr(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'e2e', '--cell', 'local', '--team', 'e2e'], `${badToken}\n`)
  assert.equal(existsSync(join(tmp, 'cfg', 'config.json')), false)
  await run(['login', '--url', `http://127.0.0.1:${port}`, '--profile', 'e2e', '--cell', 'local', '--team', 'e2e'], `${token}\n`)
  const configPath = join(tmp, 'cfg', 'config.json')
  assert.equal(statSync(configPath).mode & 0o777, 0o600)
  assert.equal(JSON.parse(readFileSync(configPath, 'utf8')).profiles.e2e.token, token)
  const deploy = JSON.parse(await run(['deploy', '--profile', 'e2e', '--secrets-file', join(tmp, 'secrets'), join(tmp, 'w')]))
  assert.equal(deploy.secretsUploaded, 2)
  assert(!JSON.stringify(deploy).includes('super-secret-value'))
  assert(!JSON.stringify(deployBodies.at(-1)).includes('super-secret-value'))
  assert.equal(secretPuts.find((x) => x.key === 'API_KEY')?.value, 'super-secret-value')
  assert.equal(secretPuts.find((x) => x.key === 'DIRECT')?.value, 'other-secret')
  await run(['secret', 'put', '--profile', 'e2e', '--worker', 'e2e', 'EXTRA'], 'extra-value\n')
  const keys = JSON.parse(await run(['secret', 'ls', '--profile', 'e2e', '--worker', 'e2e'])).keys
  assert.deepEqual(keys.sort(), ['API_KEY', 'DIRECT', 'EXTRA'].sort())
  await run(['secret', 'rm', '--profile', 'e2e', '--worker', 'e2e', 'EXTRA'])
  assert.deepEqual(JSON.parse(await run(['secret', 'ls', '--profile', 'e2e', '--worker', 'e2e'])).keys.sort(), ['API_KEY', 'DIRECT'].sort())
  const versions = JSON.parse(await run(['versions', 'list', '--profile', 'e2e', '--worker', 'e2e'])).versions
  const rb = JSON.parse(await run(['rollback', '--profile', 'e2e', '--worker', 'e2e', versions[0].versionId]))
  assert.equal(rb.activated, true)
  await run(['hostnames', 'add', '--profile', 'e2e', '--worker', 'e2e', 'e2e.example.com'])
  assert.equal(JSON.parse(await run(['hostnames', 'ls', '--profile', 'e2e', '--worker', 'e2e'])).hostnames.length, 1)
  await run(['hostnames', 'rm', '--profile', 'e2e', '--worker', 'e2e', 'e2e.example.com'])
  assert.equal(JSON.parse(await run(['logs', '--profile', 'e2e', '--worker', 'e2e'])).logs[0].workerId, 'e2e:e2e')
  assert.equal(JSON.parse(await run(['status', '--profile', 'e2e', '--name', 'e2e'])).worker.activeVersionId, versions[0].versionId)
  assert.equal(JSON.parse(await run(['delete', '--profile', 'e2e', '--worker', 'e2e'])).deleted, true)

  const createdNs = JSON.parse(await run(['kv', 'namespace', 'create', 'cache', '--profile', 'e2e'])).namespace
  assert.equal(createdNs.title, 'cache')
  assert.equal(JSON.parse(await run(['kv', 'namespace', 'list', '--profile', 'e2e'])).namespaces.length, 1)
  assert.equal(
    JSON.parse(await run(['kv', 'key', 'put', 'alpha', 'value-one', '--namespace', 'cache', '--profile', 'e2e', '--expiration-ttl', '60', '--metadata', '{"purpose":"e2e"}'])).stored,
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
  assert.match(await runErr(['kv', 'key', 'put', 'alpha', 'x', 'extra', '--namespace', 'cache', '--profile', 'e2e']), /usage: of kv key list\|get\|put\|delete/)
  assert.equal(kvOps.size, opsBeforeValidation)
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
  const r2List = JSON.parse(await run(['r2', 'object', 'list', '--bucket', 'e2e-bucket', '--prefix', 'hello', '--limit', '10', '--profile', 'e2e']))
  assert.deepEqual(r2List.objects.map((x) => x.key), ['hello.txt'])
  const r2PutOps = [...r2Ops.values()].filter((x) => x.kind === 'R2_PUT')
  assert.equal(r2PutOps.find((x) => x.payload.key === 'hello.txt')?.payload.contentType, 'text/plain')
  assert.equal(r2PutOps.find((x) => x.payload.key === 'bin.dat')?.payload.bodyBase64, Buffer.from([0, 1, 2, 255]).toString('base64'))
  assert.equal(JSON.parse(await run(['r2', 'object', 'delete', 'hello.txt', 'bin.dat', '--bucket', 'e2e-bucket', '--profile', 'e2e'])).deleted, 2)
  assert.equal(JSON.parse(await run(['r2', 'object', 'head', 'hello.txt', '--bucket', 'e2e-bucket', '--profile', 'e2e'])).found, false)
  assert.match(await runErr(['r2', 'object', 'get', 'force-fail', '--bucket', 'e2e-bucket', '--profile', 'e2e']), /r2 R2_GET op r2-op-\d+ FAILED: forced failure/)
  assert.match(await runErr(['r2', 'object', 'get', 'force-pending', '--bucket', 'e2e-bucket', '--profile', 'e2e']), /still PENDING/)
  const r2OpsBeforeValidation = r2Ops.size
  assert.match(await runErr(['r2', 'object', 'get', 'hello.txt', '--profile', 'e2e']), /require --bucket/)
  assert.match(await runErr(['r2', 'object', 'get', 'a/../b', '--bucket', 'e2e-bucket', '--profile', 'e2e']), /path segments/)
  assert.match(await runErr(['r2', 'object', 'put', 'x', 'x', '--bucket', 'e2e-bucket', '--metadata', '{"n":1}', '--profile', 'e2e']), /--metadata values must be strings/)
  assert.match(await runErr(['r2', 'object', 'put', 'x', 'x', 'extra', '--bucket', 'e2e-bucket', '--profile', 'e2e']), /usage: of r2 object/)
  assert.match(await runErr(['r2', 'object', 'get', 'hello.txt', '--bucket', 'e2e-bucket', '--file', join(tmp, 'r2-binary.bin'), '--profile', 'e2e']), /--file is only valid for r2 object put/)
  assert.equal(r2Ops.size, r2OpsBeforeValidation)
  assert.equal(JSON.parse(await run(['r2', 'bucket', 'delete', 'e2e-bucket', '--profile', 'e2e'])).deleted, true)

  const missing = await runErr(['deploy', '--profile', 'e2e', join(tmp, 'missing')])
  assert.match(missing, /secret binding 'API_KEY' has no control-plane value/)
  assert.equal(workers.has('e2e:e2e-missing'), false)
  const beforeFollow = requests.length
  assert.match(await runErr(['logs', '--profile', 'e2e', '--worker', 'e2e', '--follow']), /do not support --follow/)
  assert.equal(requests.length, beforeFollow)
  assert(!requests.some((x) => x.includes('super-secret-value')))
  console.log(`control-plane CLI contract e2e ok (${requests.length} requests)`)
} finally {
  server.close()
  rmSync(tmp, { recursive: true, force: true })
}
