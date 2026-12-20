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
  const versions = new Map(members.map((dir) => {
    const manifest = read(`${dir}/Cargo.toml`)
    const packageBlock = manifest.split(/^\[/m).find((section) => section.startsWith('package]'))
    assert.ok(packageBlock, `package section missing: ${dir}`)
    const version = packageBlock.match(/^version\s*=\s*"([^"]+)"/m)?.[1]
    assert.ok(version, `package version missing: ${dir}`)
    return [dir, version]
  }))
  assert.equal(
    new Set(versions.values()).size,
    1,
    `workspace package versions diverge: ${[...versions].map(([dir, version]) => `${dir}=${version}`).join(', ')}`
  )
  const locked = read('Cargo.lock').match(/^name = "of-sql"\nversion = "([^"]+)"/m)?.[1]
  assert.equal(locked, versions.get('of-sql'), 'Cargo.lock disagrees with the of-sql manifest version')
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
