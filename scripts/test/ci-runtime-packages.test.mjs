import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
const root = new URL('../../', import.meta.url)
const manifest = fs.readFileSync(new URL('Cargo.toml', root), 'utf8')
const members = manifest.match(/members\s*=\s*\[([^\]]+)\]/)?.[1]
assert.ok(members, 'workspace member inventory missing')
const packages = new Set([...members.matchAll(/"([^"]+)"/g)].map(([, dir]) => {
  const text = fs.readFileSync(new URL(`${dir}/Cargo.toml`, root), 'utf8')
  const name = text.match(/^name\s*=\s*"([^"]+)"/m)?.[1]
  assert.ok(name, `package name missing: ${dir}`)
  return name
}))
const script = fs.readFileSync(new URL('scripts/ci-real-workerd.sh', root), 'utf8')
const used = text => [...text.matchAll(/-p\s+([a-z][a-z0-9_-]+)/g)].map(([, name]) => name)
test('real-workerd CI selects only declared workspace packages', () => {
  assert.ok(used(script).length > 0)
  assert.deepEqual(used(script).filter(name => !packages.has(name)), [])
  assert.deepEqual(used('cargo test -p nonexistent-runtime-package').filter(name => !packages.has(name)), ['nonexistent-runtime-package'])
})
