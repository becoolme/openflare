import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'

test('control-plane CLI contract e2e is wired into local and CI gates', () => {
  const scriptPath = 'scripts/test/control-plane-cli-e2e.mjs'
  assert.equal(existsSync(scriptPath), true)

  const pkg = JSON.parse(readFileSync('package.json', 'utf8'))
  assert.equal(
    pkg.scripts['test:cli-plane'],
    'cargo build --locked -p vrt-local --bin of && node scripts/test/control-plane-cli-e2e.mjs'
  )
  assert.match(pkg.scripts.test, /npm run test:cli-plane/)

  const ci = readFileSync('.github/workflows/ci.yml', 'utf8')
  assert.match(ci, /control-plane CLI contract e2e/)
  assert.match(ci, /node scripts\/test\/control-plane-cli-e2e\.mjs/)

  const script = readFileSync(scriptPath, 'utf8')
  for (const required of [
    'deploy-source',
    'secretPuts',
    'do not support --follow',
    'super-secret-value',
    'kv key',
    'KV_BULK_PUT',
    'r2 object',
    'd1 query',
    'QUEUE_SEND',
    'queueConsumers',
    'versionMetadata',
    'observability',
    'tailConsumers',
    'streamingTailConsumers',
    'SERVICE',
    'ASSETS',
    'hostnames',
    'rollback',
  ]) {
    assert.match(script, new RegExp(required.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
  }
})

test('control-plane CLI runtime e2e is discoverable but opt-in', () => {
  const scriptPath = 'scripts/test/control-plane-runtime-e2e.mjs'
  assert.equal(existsSync(scriptPath), true)

  const pkg = JSON.parse(readFileSync('package.json', 'utf8'))
  assert.equal(
    pkg.scripts['test:cli-runtime'],
    'cargo build --locked -p vrt-local --bin of && node scripts/test/control-plane-runtime-e2e.mjs'
  )
  assert.doesNotMatch(pkg.scripts.test, /test:cli-runtime/, 'runtime e2e needs an external all-in-one plane')

  const script = readFileSync(scriptPath, 'utf8')
  for (const required of [
    'PLANE_ADMIN_TOKEN is required',
    'OF_CONFIG_HOME',
    'deploy',
    'secret-ok',
    'hostnames',
    'versions',
    'logs',
    'delete',
    'must not leak the secret value',
  ]) {
    assert.ok(script.includes(required), required)
  }
})
