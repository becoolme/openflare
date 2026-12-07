#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { loadCases } from '../conformance/run.mjs'

const root = process.cwd()
const check = process.argv.includes('--check')

function stableStringify(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableStringify(value[key])}`).join(',')}}`
}
function digest(value) {
  return createHash('sha256').update(stableStringify(value)).digest('hex')
}

const definitionFiles = fs.readdirSync(path.join(root, 'contract/definitions')).filter((file) => file.endsWith('.json')).sort()
if (definitionFiles.length === 0) throw new Error('no runtime contract definitions')
const definitions = definitionFiles.map((file) => ({ file, ...JSON.parse(fs.readFileSync(path.join(root, 'contract/definitions', file), 'utf8')) }))
const inventory = JSON.parse(fs.readFileSync(path.join(root, 'contract/binding-inventory.v1.json'), 'utf8'))
const conformance = loadCases(path.join(root, 'conformance/cases')).filter((entry) => entry.ok)

const cases = []
for (const binding of inventory.bindings) {
  cases.push({
    id: `binding.${binding.id}.smoke`,
    kind: 'binding-smoke-obligation',
    layer: 'runtime-conformance',
    status: binding.smoke.state === 'covered' ? 'supported' : binding.smoke.state,
    obligation: binding.obligation,
    evidenceCases: binding.smoke.cases ?? [],
    blockedReason: binding.smoke.reason ?? null,
    owner: binding.smoke.owner ?? binding.id,
    basis: { kind: 'reviewed-product-contract' },
  })
}
for (const entry of conformance) {
  for (const step of entry.case.steps) {
    cases.push({
      id: `conformance.${entry.id}.${step.id}`,
      kind: 'conformance-step',
      layer: 'runtime-conformance',
      binding: entry.case.binding,
      caseId: entry.id,
      stepId: step.id,
      name: step.name,
      defaultAssertions: step.restart
        ? ['restart hook succeeds', 'readiness probe passes']
        : ['HTTP status is 2xx unless explicitly declared', 'JSON response has no top-level error unless explicitly declared'],
      basis: { kind: 'golden-conformance', evidence: entry.case.evidence },
      owner: entry.case.binding,
      status: 'supported',
    })
  }
}
for (const definition of definitions) {
  for (const row of [...(definition.cases ?? []), ...(definition.queueCases ?? [])]) cases.push({
    ...row, id: `${definition.id}.${row.id}`, kind:row.steps?'state-sequence':'serde-wire-input',layer:'rust-unit',
    adapter:definition.adapter,evidenceTest:definition.evidenceTest,basis:row.basis??definition.basis,owner:definition.owner,status:'supported'
  })

  for (const row of definition.activityCases ?? []) cases.push({
    ...row, id: `${definition.id}.${row.id}`, kind:'state-sequence',layer:'node-unit',
    evidenceTest:'scripts/test/workflow-activity.test.mjs',basis:definition.basis,owner:definition.owner,status:'supported'
  })

  for (const item of definition.entries ?? []) {
    for (const value of [0, 1, 86399, 86400, -1, 86401, 1.5, '0']) {
      cases.push({
        id: `${item.id}.${typeof value === 'number' && Number.isInteger(value) ? value : typeof value === 'number' ? 'fraction' : 'string-zero'}`,
        kind: 'config-field-input',
        layer: item.layer,
        adapter: item.adapter,
        input: value,
        expect: value >= 0 && value <= 86400 && Number.isInteger(value) ? 'accept-and-preserve' : item.invalid,
        evidenceTest: item.evidenceTest,
        basis: item.basis,
        owner: item.owner,
        status: 'supported',
      })
    }
  }
  for (const relation of definition.relations ?? []) {
    for (const row of relation.cases ?? []) {
      cases.push({
        id: `${relation.id}.${row.id}`,
        kind: 'precedence',
        layer: 'runtime-conformance',
        messageDelay: row.messageDelay,
        bindingDelay: row.bindingDelay,
        expectedEffectiveDelay: row.expected,
        conformanceStep: row.conformanceStep,
        basis: relation.basis,
        owner: relation.owner,
        status: 'supported',
      })
    }
  }
}
cases.sort((a, b) => a.id.localeCompare(b.id))
const core = { schemaVersion: 1, definitions, inventoryVersion: inventory.version, cases }
const plan = { ...core, planDigest: digest(core) }
const text = `${JSON.stringify(plan, null, 2)}\n`
const file = path.join(root, 'contract/generated/runtime-plan.json')
if (check) {
  const current = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : ''
  if (current !== text) {
    console.error('contract/generated/runtime-plan.json is stale; run node contract/gen-contract-matrix.mjs')
    process.exit(1)
  }
} else {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  fs.writeFileSync(file, text)
}
console.log(`runtime contract matrix digest ${plan.planDigest} cases=${cases.length}`)
