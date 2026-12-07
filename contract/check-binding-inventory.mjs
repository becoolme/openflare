#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'
import { loadCases } from '../conformance/run.mjs'

const root = process.cwd()
const inventory = JSON.parse(fs.readFileSync(path.join(root, 'contract/binding-inventory.v1.json'), 'utf8'))
const errors = []
const cases = loadCases(path.join(root, 'conformance/cases'))
const invalidCases = cases.filter((entry) => !entry.ok)
for (const entry of invalidCases) errors.push(`invalid conformance case ${entry.id}: ${entry.errors.join('; ')}`)
const caseIds = new Set(cases.filter((entry) => entry.ok).map((entry) => entry.id))
const casesByBinding = new Map()
for (const entry of cases.filter((entry) => entry.ok)) {
  if (!casesByBinding.has(entry.case.binding)) casesByBinding.set(entry.case.binding, [])
  casesByBinding.get(entry.case.binding).push(entry.id)
  for (const step of entry.case.steps) {
    if (!step.id) errors.push(`${entry.id}: step ${step.name} lacks a stable id`)
  }
}

let covered = 0
let blocked = 0
let unverified = 0
for (const binding of inventory.bindings) {
  if (!binding.id || !binding.status || !binding.obligation || !binding.smoke?.state) {
    errors.push(`binding inventory row incomplete: ${JSON.stringify(binding)}`)
    continue
  }
  if (!['drop-in', 'partial'].includes(binding.status)) {
    errors.push(`${binding.id}: unexpected support status ${binding.status}`)
  }
  if (binding.smoke.state === 'covered') {
    covered++
    const declared = binding.smoke.cases ?? []
    if (declared.length === 0) errors.push(`${binding.id}: covered smoke declares no cases`)
    for (const id of declared) if (!caseIds.has(id)) errors.push(`${binding.id}: smoke case missing: ${id}`)
  } else if (binding.smoke.state === 'blocked') {
    blocked++
    if (!binding.smoke.owner || !binding.smoke.reason) errors.push(`${binding.id}: blocked smoke lacks owner/reason`)
  } else if (binding.smoke.state === 'unverified') {
    unverified++
    if (!binding.smoke.owner || !binding.smoke.reason) errors.push(`${binding.id}: unverified smoke lacks owner/reason`)
  } else {
    errors.push(`${binding.id}: unknown smoke state ${binding.smoke.state}`)
  }
}

const unverifiedText = fs.readFileSync(path.join(root, 'conformance/UNVERIFIED.md'), 'utf8')
for (const binding of inventory.bindings.filter((row) => row.smoke.state === 'blocked' && row.smoke.unverifiedRef)) {
  const needle = `| ${binding.smoke.unverifiedRef} |`
  if (!unverifiedText.includes(needle)) {
    errors.push(`${binding.id}: UNVERIFIED.md row ${binding.smoke.unverifiedRef} not found`)
  }
}

const docs = fs.readFileSync(path.join(root, 'docs/bindings/README.md'), 'utf8')
for (const unsupported of inventory.unsupported ?? []) {
  for (const key of unsupported.keys ?? []) {
    if (!docs.includes(key)) errors.push(`unsupported capability ${unsupported.id}: key ${key} absent from binding support docs`)
  }
}

const denominator = inventory.bindings.length
const report = {
  schemaVersion: 1,
  ok: errors.length === 0,
  denominator,
  bindingIds: inventory.bindings.map((row) => row.id),
  covered,
  blocked,
  unverified,
  coverageRatio: denominator === 0 ? 0 : covered / denominator,
  casesByBinding: Object.fromEntries([...casesByBinding.entries()].sort()),
  unsupportedCapabilities: (inventory.unsupported ?? []).map((row) => row.id),
  errors,
}
const out = path.join(root, 'contract/binding-inventory-report.json')
fs.writeFileSync(out, `${JSON.stringify(report, null, 2)}\n`)
console.log(JSON.stringify(report, null, 2))
if (errors.length > 0) process.exit(1)
