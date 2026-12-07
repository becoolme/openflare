import assert from 'node:assert/strict'
import test from 'node:test'
import { historicalRunPassed, historicalMutationDetected } from '../../scripts/contract/historical-evidence.mjs'
test('historical detection rejects compile failures, missing tests and unrelated assertions', () => {
  assert.equal(historicalRunPassed({ status: 0, stdout: '0 tests' }, 'target'), false)
  assert.equal(historicalRunPassed({ status: 0, stdout: 'test target ... ok' }, 'target'), true)
  for (const run of [
    { status: 101, stderr: 'could not compile' },
    { status: 101, stdout: 'test other ... FAILED marker' },
    { status: 101, stdout: 'test target ... FAILED unrelated assertion' },
    { status: null, stderr: 'marker' },
  ]) assert.equal(historicalMutationDetected(run, 'target', 'marker'), false)
  assert.equal(historicalMutationDetected({ status: 101, stdout: 'test target ... FAILED marker' }, 'target', 'marker'), true)
})
