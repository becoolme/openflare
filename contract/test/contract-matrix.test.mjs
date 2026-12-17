import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { execFileSync } from 'node:child_process'

const root = process.cwd()
const plan = JSON.parse(fs.readFileSync(new URL('../generated/runtime-plan.json', import.meta.url), 'utf8'))

test('runtime matrix generation is deterministic', () => {
  execFileSync(process.execPath, ['contract/gen-contract-matrix.mjs', '--check'], { cwd: root })
  assert.match(plan.planDigest, /^[0-9a-f]{64}$/)
})

test('queue delay precedence expands all required layers including explicit zero', () => {
  const rows = plan.cases.filter((testCase) => testCase.kind === 'precedence')
  assert.deepEqual(
    rows.map((row) => row.id).sort(),
    [
      'queue.delay.send-over-binding.binding-inherited',
      'queue.delay.send-over-binding.explicit-one-wins',
      'queue.delay.send-over-binding.explicit-zero-wins',
      'queue.delay.send-over-binding.fallback-zero',
    ].sort(),
  )
  const zero = rows.find((row) => row.id.endsWith('explicit-zero-wins'))
  assert.equal(zero.messageDelay, 0)
  assert.equal(zero.bindingDelay, 5)
  assert.equal(zero.expectedEffectiveDelay, 0)
})

test('smoke obligations never count blocked or unverified capabilities as passed', () => {
  const smoke = plan.cases.filter((testCase) => testCase.kind === 'binding-smoke-obligation')
  assert.ok(smoke.length >= 20)
  assert.ok(smoke.some((testCase) => testCase.status === 'blocked'))
  assert.ok(smoke.some((testCase) => testCase.status === 'unverified'))
  for (const row of smoke.filter((testCase) => testCase.status !== 'supported')) {
    assert.equal(row.evidenceCases.length, 0, `${row.id} must not carry passing evidence`)
    assert.ok(row.blockedReason, `${row.id} must explain the gap`)
  }
})

test('conformance steps carry stable ids and default probe assertions', () => {
  const steps = plan.cases.filter((testCase) => testCase.kind === 'conformance-step')
  assert.ok(steps.length > 80)
  for (const step of steps) {
    assert.match(step.stepId, /^[a-z0-9][a-z0-9-]{0,63}$/)
    assert.ok(step.defaultAssertions.some((assertion) => assertion.includes('2xx') || assertion.includes('readiness')))
    assert.ok(step.defaultAssertions.some((assertion) => assertion.includes('error') || assertion.includes('readiness')))
  }
})

test('config boundary expansion includes boundaries, type errors, and fractions', () => {
  const rows = plan.cases.filter((testCase) => testCase.kind === 'config-field-input')
  for (const value of [0, 1, 86399, 86400, -1, 86401, 1.5, '0']) {
    assert.ok(rows.some((row) => row.input === value), `missing ${value}`)
  }
  assert.equal(rows.find((row) => row.input === 86400).expect, 'accept-and-preserve')
  assert.match(rows.find((row) => row.input === 86401).expect, /reject/)
})
