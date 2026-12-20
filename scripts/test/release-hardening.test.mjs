import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'

const root = new URL('../../', import.meta.url)
const read = (path) => fs.readFileSync(new URL(path, root), 'utf8')

test('workspace package versions stay aligned', () => {
  const workspace = read('Cargo.toml')
  const membersBlock = workspace.match(/members\s*=\s*\[([\s\S]*?)\]/)?.[1]
  assert.ok(membersBlock, 'workspace member inventory missing')
  const members = [...membersBlock.matchAll(/"([^"]+)"/g)].map(([, dir]) => dir)
  assert.ok(members.length > 0)
  const versions = members.map((dir) => {
    const manifest = read(`${dir}/Cargo.toml`)
    const version = manifest.match(/^version\s*=\s*"([^"]+)"/m)?.[1]
    assert.ok(version, `package version missing: ${dir}`)
    return version
  })
  assert.equal(
    new Set(versions).size,
    1,
    `workspace package versions diverge: ${members.map((dir, i) => `${dir}=${versions[i]}`).join(', ')}`
  )
})

test('audited production mutex acquisitions recover from poisoning', () => {
  const files = [
    'of-host/src/edge_security.rs',
    'of-host/src/do_migration.rs',
    'of-host/src/wc.rs',
    'of-host/src/wc_shared.rs',
    'cell-controller/src/ae_query.rs',
    'cell-controller/src/d1ops.rs',
    'of-sql/src/engine.rs',
  ]
  for (const file of files) {
    const production = read(file).split('#[cfg(test)]', 1)[0]
    assert.doesNotMatch(
      production,
      /\.lock\(\)\s*\.unwrap\(\)/,
      `${file} has a poison-propagating production mutex acquisition`
    )
  }
})
