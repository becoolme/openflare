#!/usr/bin/env node
/* Control-vs-runtime Hyperdrive connection-string validator differential.
 * The target expectations are the independently approved corpus entries; a
 * mismatch is reported as a contract finding, never edited away. */
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(fileURLToPath(new URL('../..', import.meta.url)))
const configuredControlRoot = process.env.OPENFLARE_CONTROL_ROOT
if (!configuredControlRoot) {
  throw new Error('OPENFLARE_CONTROL_ROOT must point at the intended openflare-control checkout')
}
const controlRoot = path.resolve(configuredControlRoot)
const corpus = JSON.parse(fs.readFileSync(path.join(root, 'contract/reference-parser-corpus.v1.json'), 'utf8'))
const cases = corpus.connectionStringCases ?? []
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'conn-diff-'))
try {
  const controlInput = path.join(temp, 'control-input.json')
  const controlOutput = path.join(temp, 'control-output.json')
  fs.writeFileSync(controlInput, JSON.stringify(cases.map((row) => ({ id: row.id, origin: row.origin }))))
  execFileSync(
    'pnpm',
    ['exec', 'tsx', 'scripts/contract-hyperdrive-origin-probe.ts', controlInput],
    { cwd: controlRoot, encoding: 'utf8', stdio: ['ignore', fs.openSync(controlOutput, 'w'), 'pipe'] }
  )
  const controlRows = JSON.parse(fs.readFileSync(controlOutput, 'utf8'))

  const runtimeInput = path.join(temp, 'runtime-input.json')
  const runtimeOutput = path.join(temp, 'runtime-output.json')
  fs.writeFileSync(runtimeInput, JSON.stringify(cases.map((row) => ({ id: row.id, runtimeTcp: row.runtimeTcp ?? null }))))
  execFileSync(
    'cargo',
    ['run', '--quiet', '-p', 'cell-controller', '--example', 'pg_tcp_probe', '--offline', '--', runtimeInput, runtimeOutput],
    { cwd: root, encoding: 'utf8', maxBuffer: 20 * 1024 * 1024 }
  )
  const runtimeRows = JSON.parse(fs.readFileSync(runtimeOutput, 'utf8'))
  const runtimeById = new Map(runtimeRows.map((row) => [row.id, row]))
  const controlById = new Map(controlRows.map((row) => [row.id, row]))

  const comparisons = cases.map((testcase) => {
    const control = controlById.get(testcase.id)
    const runtime = runtimeById.get(testcase.id)
    const problems = []
    if (!control) problems.push('control probe row missing')
    if (!runtime) problems.push('runtime probe row missing')
    if (control) {
      if (control.ok !== testcase.controlExpect.ok) problems.push(`control expected ok=${testcase.controlExpect.ok}, got ${control.ok}`)
      if (testcase.controlExpect.ok && control.ok) {
        const expected = testcase.controlExpect.parts
        if (JSON.stringify(control.parts) !== JSON.stringify(expected)) {
          problems.push(`control parts differ: expected ${JSON.stringify(expected)}, got ${JSON.stringify(control.parts)}`)
        }
      }
      if (!testcase.controlExpect.ok && control.ok === false && testcase.controlExpect.errorContains && !control.error.includes(testcase.controlExpect.errorContains)) {
        problems.push(`control error lacks ${JSON.stringify(testcase.controlExpect.errorContains)}`)
      }
    }
    let runtimeActual = 'not-applicable-control-boundary'
    if (runtime && runtime.accepted !== null) runtimeActual = runtime.accepted ? 'accept' : 'reject'
    if (runtimeActual !== testcase.runtimeExpect) {
      problems.push(`runtime target ${testcase.runtimeExpect}, got ${runtimeActual}${runtime?.error ? ` (${runtime.stage}: ${runtime.error})` : ''}`)
    }
    const controlAccepts = control?.ok === true
    const runtimeAccepts = runtime?.accepted === true
    const bothEvaluate = runtime?.accepted !== null && runtime?.accepted !== undefined
    return {
      id: testcase.id,
      targetBasis: testcase.targetBasis,
      control: control ?? null,
      runtime: runtime ?? null,
      controlAccepts,
      runtimeAccepts: bothEvaluate ? runtimeAccepts : null,
      aligned: bothEvaluate ? controlAccepts === runtimeAccepts : null,
      targetMet: problems.length === 0,
      problems,
    }
  })
  const mismatches = comparisons.filter((row) => !row.targetMet)
  const divergentAlignment = comparisons.filter((row) => row.aligned === false)
  const runtimeSslmodeAccepted = runtimeRows.find((row) => row.id === 'sslmode-require')?.accepted === true
  const report = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    corpus: 'contract/reference-parser-corpus.v1.json#connectionStringCases',
    controlRoot: "<configured-control-root>",
    runtimeEvidence: {
      runtimeAcceptsSslmodeRequire: runtimeSslmodeAccepted,
      note: 'The current runtime worktree rejects sslmode as an unknown tcp field. Commit 798c1ecb exists in repository history with the intended libpq implementation but is not an ancestor of this worktree HEAD; this report does not silently apply that production change.',
    },
    comparisons,
    mismatchCount: mismatches.length,
    divergentAlignmentCount: divergentAlignment.length,
    ok: mismatches.length === 0,
  }
  fs.mkdirSync(path.join(root, 'contract/reports'), { recursive: true })
  fs.writeFileSync(path.join(root, 'contract/reports/connection-string-diff.json'), `${JSON.stringify(report, null, 2)}\n`)
  console.log(JSON.stringify({ ok: report.ok, cases: comparisons.length, mismatchCount: report.mismatchCount, divergentAlignmentCount: report.divergentAlignmentCount, mismatches: mismatches.map((row) => row.id) }, null, 2))
  if (!report.ok) process.exit(1)
} finally {
  fs.rmSync(temp, { recursive: true, force: true })
}
