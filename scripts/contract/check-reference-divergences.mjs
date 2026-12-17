#!/usr/bin/env node
/* Regression visibility check: declared bundled-workerd divergences must
 * remain present as failing steps in the latest bundled reference report. */
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(fileURLToPath(new URL('../..', import.meta.url)))
const registry = JSON.parse(fs.readFileSync(path.join(root, 'conformance/reference-divergences.v1.json'), 'utf8'))
const report = JSON.parse(fs.readFileSync(path.join(root, 'conformance/results/bundled.json'), 'utf8'))
const failures = []
for (const divergence of registry.divergences) {
  const entry = report.cases.find((row) => row.id === divergence.caseId)
  if (!entry) {
    failures.push(`${divergence.id}: case ${divergence.caseId} absent from bundled report`)
    continue
  }
  for (const stepId of divergence.steps) {
    const step = entry.steps.find((row) => row.id === stepId)
    if (!step) failures.push(`${divergence.id}: step ${stepId} absent`)
    else if (step.status !== 'failed') {
      failures.push(`${divergence.id}: step ${stepId} is ${step.status}; update the explicit divergence registry instead of hiding the change`)
    }
  }
}
const out = { ok: failures.length === 0, checked: registry.divergences.length, failures }
console.log(JSON.stringify(out, null, 2))
if (!out.ok) process.exit(1)
