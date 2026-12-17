#!/usr/bin/env node
/** Generates executable serde parser corpus cases from the approved Rust
 * derived snapshot. Cases carry concrete JSON inputs; expectations therefore
 * come from the reviewed snapshot/corpus rather than the deserialization run.
 */
import fs from 'node:fs'

const approved = JSON.parse(fs.readFileSync('contract/derived/rust-serde-approved.v1.json', 'utf8'))
const variantTypes = {
  AnalyticsEngineBinding: 'analyticsEngine',
  AssetsBinding: 'assets',
  BrowserBinding: 'browser',
  D1Binding: 'd1',
  DoBindingDesired: 'durableObject',
  FlagshipBinding: 'flagship',
  HyperdriveBinding: 'hyperdrive',
  ImagesBinding: 'images',
  JsonBinding: 'json',
  K2Binding: 'k2',
  KvBinding: 'kv',
  PgBinding: 'pg',
  QueueBinding: 'queue',
  R2Binding: 'r2',
  RatelimitBinding: 'ratelimit',
  SecretBinding: 'secret',
  SecretsStoreBinding: 'secretsStore',
  SendEmailBinding: 'sendEmail',
  ServiceBinding: 'service',
  UnsafeEvalBinding: 'unsafeEval',
  VarBinding: 'var',
  VectorizeBinding: 'vectorize',
  VersionMetadataBinding: 'versionMetadata',
  WorkerLoaderBinding: 'workerLoader',
}
function validValue(field) {
  const type = field.type.replace(/\s+/g, '')
  if (type === 'String') return 'valid'
  if (type === 'bool') return true
  if (/^u(32|64)$/.test(type)) return 1
  if (type === 'BindingPermissions') return { read: true, write: true }
  if (type === 'Option<String>') return 'optional-valid'
  if (type === 'Option<bool>') return true
  if (type === 'Vec<String>') return ['valid']
  if (type === 'Option<Value>') return { probe: true }
  return undefined
}
function wrongValue(field) {
  const type = field.type.replace(/\s+/g, '')
  if (type === 'Option<Value>' || type === 'Value') return null
  if (/^(Option<)?(u32|u64|bool)>?$/.test(type)) return 'wrong'
  return 1
}
function clone(value) { return JSON.parse(JSON.stringify(value)) }
const cases = []
const missing = []
for (const [structName, wireType] of Object.entries(variantTypes)) {
  const struct = approved.structs.find((row) => row.name === structName)
  if (!struct) {
    missing.push({ structName, reason: 'struct absent from approved serde snapshot' })
    continue
  }
  const base = { type: wireType }
  let constructible = true
  for (const field of struct.fields) {
    const value = validValue(field)
    if (value === undefined && !field.optional && !field.serde.defaults) constructible = false
    if (value !== undefined) base[field.wireName] = value
  }
  if (!constructible) {
    missing.push({ structName, reason: 'no generated valid fixture for required field type' })
    continue
  }
  cases.push({
    id: `serde.binding.${wireType}.valid-fixture`, structName, input: base, expect: 'accept',
    basis: 'contract/derived/rust-serde-approved.v1.json', owner: 'derived-rust-serde',
  })
  cases.push({
    id: `serde.binding.${wireType}.unknown-field`, structName, input: { ...clone(base), contractUnknownField: true }, expect: 'reject',
    basis: 'deny_unknown_fields in approved serde snapshot', owner: 'derived-rust-serde',
  })
  for (const field of struct.fields) {
    const key = field.wireName
    const omitted = clone(base)
    delete omitted[key]
    cases.push({
      id: `serde.binding.${wireType}.${key}.omit`, structName, field: key, input: omitted,
      expect: field.optional || field.serde.defaults ? 'accept' : 'reject',
      basis: 'approved serde optional/default metadata', owner: 'derived-rust-serde',
    })
    const nulled = clone(base)
    nulled[key] = null
    cases.push({
      id: `serde.binding.${wireType}.${key}.null`, structName, field: key, input: nulled,
      expect: field.optional ? 'accept' : 'reject',
      basis: 'approved serde Option metadata', owner: 'derived-rust-serde',
    })
    const wrong = clone(base)
    wrong[key] = wrongValue(field)
    if (wrong[key] !== null) {
      cases.push({
        id: `serde.binding.${wireType}.${key}.wrong-type`, structName, field: key, input: wrong,
        expect: 'reject', basis: 'approved serde field type', owner: 'derived-rust-serde',
      })
    }
  }
}
const report = {
  schemaVersion: 1,
  generatedAt: 'deterministic-generated-artifact',
  source: 'contract/derived/rust-serde-approved.v1.json',
  cases,
  missing,
}
const output = `${JSON.stringify(report, null, 2)}\n`
const file = 'contract/generated/rust-serde-parser-cases.json'
if (process.argv.includes('--check')) {
  if (!fs.existsSync(file) || fs.readFileSync(file, 'utf8') !== output) {
    console.error('rust serde parser corpus is stale; run node contract/gen-serde-parser-cases.mjs')
    process.exit(1)
  }
} else {
  fs.mkdirSync('contract/generated', { recursive: true })
  fs.writeFileSync(file, output)
}
console.log(`serde parser corpus cases=${cases.length} missing=${missing.length}`)
if (missing.length && process.argv.includes('--require-complete')) process.exit(1)
