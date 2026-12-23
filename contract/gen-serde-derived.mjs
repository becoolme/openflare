#!/usr/bin/env node
/** Extracts an approved-review snapshot of serde-visible Rust contract types.
 * This is intentionally mechanical: names, fields, enum variants, Option/nullability
 * and serde rename/default attributes are surfaced without inventing semantics.
 */
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'

const root = process.cwd()
// The wire schema lives in `compute_desired.rs` (and its submodules) plus the
// binding modules it re-exports; the snapshot covers all of them so a type
// moved into its own module stays in the reviewed surface.
const sourceFiles = [
  'snapshot-protocol/src/compute_desired.rs',
  'snapshot-protocol/src/compute_desired/bindings.rs',
  'snapshot-protocol/src/compute_desired/worker_items.rs',
  'snapshot-protocol/src/compute_desired/error.rs',
  'snapshot-protocol/src/compute_desired/verify.rs',
  'snapshot-protocol/src/compute_desired/validate_worker.rs',
  'snapshot-protocol/src/compute_desired/validators.rs',
  'snapshot-protocol/src/container_service_binding.rs',
  'snapshot-protocol/src/mtls_binding.rs',
]
const sources = sourceFiles.map((file) => fs.readFileSync(path.join(root, file), 'utf8'))
const source = sources.join('\n')
function blocks(kind) {
  const out = []
  const re = new RegExp(`((?:\\s*#\\[[\\s\\S]*?\\]\\s*)*)pub\\s+${kind}\\s+([A-Za-z0-9_]+)[^{]*\\{`, 'g')
  let match
  while ((match = re.exec(source))) {
    const attrs = match[1] ?? ''
    const name = match[2]
    let depth = 1, i = re.lastIndex
    const start = i
    while (i < source.length && depth) {
      if (source[i] === '{') depth++
      else if (source[i] === '}') depth--
      i++
    }
    out.push({ name, attrs, body: source.slice(start, i - 1) })
    re.lastIndex = i
  }
  return out
}
function serdeAttrs(prefix) {
  return {
    renames: [...prefix.matchAll(/serde\(rename\s*=\s*"([^"]+)"/g)].map((m) => m[1]),
    defaults: /serde\([^\n]*default/.test(prefix),
    skipSerializingIf: [...prefix.matchAll(/skip_serializing_if\s*=\s*"([^"]+)"/g)].map((m) => m[1]),
    denyUnknownFields: /deny_unknown_fields/.test(prefix),
    tag: prefix.match(/serde\([^\n]*tag\s*=\s*"([^"]+)"/)?.[1] ?? null,
  }
}

function camelCase(value) {
  return value.replace(/_([a-z0-9])/g, (_, ch) => ch.toUpperCase())
}
function structWireName(attrs, field) {
  if (field.serde.renames[0]) return field.serde.renames[0]
  return /rename_all\s*=\s*"camelCase"/.test(attrs) ? camelCase(field.name) : field.name
}

const structs = blocks('struct').map(({ name, attrs, body }) => ({
  name,
  fields: [...body.matchAll(/((?:\s*#\[[^\n]+\]\s*)*)\s*pub\s+([A-Za-z0-9_]+)\s*:\s*([^,\n]+)/g)].map((m) => ({
    name: m[2],
    wireName: structWireName(attrs, { name: m[2], serde: serdeAttrs(m[1]) }),
    type: m[3].trim(),
    optional: /Option\s*</.test(m[3]),
    serde: serdeAttrs(m[1]),
  })),
}))
const enums = blocks('enum').map(({ name, attrs, body }) => ({
  serde: serdeAttrs(attrs),
  name,
  variants: [...body.matchAll(/^\s*(?:#\[[^\n]+\]\s*)*([A-Z][A-Za-z0-9_]*)/gm)].map((m) => m[1]),
}))
const snapshot = {
  schemaVersion: 1,
  source: sourceFiles.join(', '),
  sourceSha256: createHash('sha256').update(source).digest('hex'),
  structs: structs.sort((a, b) => a.name.localeCompare(b.name)),
  enums: enums.sort((a, b) => a.name.localeCompare(b.name)),
}
const json = `${JSON.stringify(snapshot, null, 2)}\n`
const generated = path.join(root, 'contract/generated/rust-serde-derived.json')
fs.mkdirSync(path.dirname(generated), { recursive: true })
const approved = path.join(root, 'contract/derived/rust-serde-approved.v1.json')
if (process.argv.includes('--approve') || !fs.existsSync(approved)) fs.writeFileSync(approved, json)
fs.writeFileSync(generated, json)
if (process.argv.includes('--check') && fs.readFileSync(approved, 'utf8') !== json) {
  console.error('rust serde derived snapshot differs from approved snapshot; review or run contract/gen-serde-derived.mjs --approve')
  process.exit(1)
}
console.log(`rust serde derived snapshot structs=${structs.length} enums=${enums.length}`)
