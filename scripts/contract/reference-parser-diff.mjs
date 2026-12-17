#!/usr/bin/env node
/**
 * Mechanism B reference-parser differential + grow-only corpus guard.
 *
 * The checked-in expectations are compared against the actual reference
 * packages (glob-to-regexp, minimatch, dotenv). Rust unit tests independently
 * evaluate the same corpus through OpenFlare's parsers.
 */
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import dotenv from 'dotenv'
import globToRegexp from 'glob-to-regexp'
import { minimatch } from 'minimatch'
import { stripJsonc } from '../../conformance/reference.mjs'

const root = path.resolve(fileURLToPath(new URL('../..', import.meta.url)))
const corpusPath = path.join(root, 'contract/reference-parser-corpus.v1.json')
const argv = process.argv.slice(2)
const baselineOverride = argv.includes('--baseline') ? argv[argv.indexOf('--baseline') + 1] : null
const selfTest = argv.includes('--self-test')
const corpus = JSON.parse(fs.readFileSync(corpusPath, 'utf8'))
const failures = []
const comparisons = []

function check(id, actual, expected) {
  comparisons.push({ id, actual, expected, equal: actual === expected })
  if (actual !== expected) failures.push(`${id}: expected ${expected}, got ${actual}`)
}

for (const entry of corpus.globToRegexp) {
  const re = globToRegexp(entry.pattern, { globstar: true, extended: false })
  check(entry.id, re.test(entry.path), entry.expect)
}
for (const entry of corpus.minimatch) {
  check(entry.id, minimatch(entry.path, entry.pattern, { dot: false }), entry.expect)
}
for (const entry of corpus.dotenv) {
  const actual = dotenv.parse(entry.input)
  for (const [key, expected] of Object.entries(entry.expect)) {
    check(`${entry.id}.${key}`, actual[key], expected)
  }
  const extras = Object.keys(actual).filter((key) => !(key in entry.expect))
  check(`${entry.id}.no-extra-keys`, extras.length, 0)
}
for (const entry of corpus.legalRealUserInputs.filter((row) => row.kind === 'wrangler-jsonc')) {
  let ok = false
  let keys = []
  try {
    const parsed = JSON.parse(stripJsonc(entry.value))
    ok = true
    keys = Object.keys(parsed).sort()
  } catch {}
  check(`${entry.id}.jsonc-parses`, ok, true)
  if (ok) comparisons.push({ id: `${entry.id}.keys`, keys })
}
for (const entry of corpus.legalRealUserInputs.filter((row) => row.kind === 'postgres-connection-string')) {
  let ok = false
  try {
    const url = new URL(entry.value)
    ok = (url.protocol === 'postgres:' || url.protocol === 'postgresql:') && Boolean(url.hostname)
  } catch {}
  check(`${entry.id}.url-shape`, ok, true)
}

// Grow-only guard: every corpus entry already committed at HEAD must still
// exist byte-identically. Initial introduction has no HEAD baseline.
let baselineCount = 0
try {
  const baselineText = baselineOverride
    ? fs.readFileSync(path.resolve(baselineOverride), 'utf8')
    : execFileSync('git', ['show', 'HEAD:contract/reference-parser-corpus.v1.json'], {
        cwd: root,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      })
  const baseline = JSON.parse(baselineText)
  for (const section of ['globToRegexp', 'minimatch', 'dotenv', 'legalRealUserInputs']) {
    const current = new Map((corpus[section] ?? []).map((entry) => [entry.id, entry]))
    for (const old of baseline[section] ?? []) {
      baselineCount += 1
      const now = current.get(old.id)
      if (!now) failures.push(`grow-only violation: ${section}/${old.id} removed`)
      else if (JSON.stringify(now) !== JSON.stringify(old)) {
        failures.push(`grow-only violation: ${section}/${old.id} changed`)
      }
    }
  }
} catch {
  comparisons.push({ id: 'grow-only-baseline', status: 'absent-initial-corpus' })
}

mkdirSync(path.join(root, 'contract/reports'), { recursive: true })
function mkdirSync(dir) {
  fs.mkdirSync(dir, { recursive: true })
}
const report = {
  schemaVersion: 1,
  generatedAt: new Date().toISOString(),
  corpus: 'contract/reference-parser-corpus.v1.json',
  references: {
    globToRegexp: JSON.parse(fs.readFileSync(path.join(root, 'node_modules/glob-to-regexp/package.json'), 'utf8')).version,
    minimatch: JSON.parse(fs.readFileSync(path.join(root, 'node_modules/minimatch/package.json'), 'utf8')).version,
    dotenv: JSON.parse(fs.readFileSync(path.join(root, 'node_modules/dotenv/package.json'), 'utf8')).version,
  },
  comparisons,
  baselineCount,
  failures,
  ok: failures.length === 0,
}
fs.writeFileSync(
  path.join(root, 'contract/reports/reference-parser-diff.json'),
  `${JSON.stringify(report, null, 2)}\n`
)
console.log(JSON.stringify({ ok: report.ok, comparisons: comparisons.length, baselineCount, failures }, null, 2))
if (!report.ok) process.exit(1)

if (selfTest) {
  const temp = fs.mkdtempSync(path.join(root, '.refdiff-selftest-'))
  try {
    const mutated = JSON.parse(JSON.stringify(corpus))
    mutated.globToRegexp.push({ id: 'removed-negative-control', pattern: 'x', path: 'x', expect: true })
    const baselineFile = path.join(temp, 'baseline.json')
    fs.writeFileSync(baselineFile, JSON.stringify(mutated))
    const child = execFileSync(process.execPath, [fileURLToPath(import.meta.url), '--baseline', baselineFile], {
      cwd: root,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    console.error(`grow-only negative control unexpectedly passed: ${child}`)
    process.exit(1)
  } catch (error) {
    const text = `${error.stdout ?? ''}${error.stderr ?? ''}`
    if (!text.includes('grow-only violation') && !`${error.message}`.includes('Command failed')) {
      throw error
    }
    console.log('grow-only removal negative control failed as expected')
  } finally {
    fs.rmSync(temp, { recursive: true, force: true })
  }
}
