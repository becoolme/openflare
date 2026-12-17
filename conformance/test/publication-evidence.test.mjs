import assert from 'node:assert/strict'
import test from 'node:test'
import { publicationContainsDeployment } from '../publication-evidence.mjs'
test('a later publication proves only the exact applied worker and version', () => {
  const report = { ackStatus: 'APPLIED', envelope: { payload: { tenants: [{ workers: [{ workerId: 'team:worker', activeVersion: { versionId: 'v1' } }] }] } } }
  assert.equal(publicationContainsDeployment(report, 'team:worker', 'v1'), true)
  assert.equal(publicationContainsDeployment(report, 'team:worker', 'v2'), false)
  assert.equal(publicationContainsDeployment(report, 'other:worker', 'v1'), false)
  assert.equal(publicationContainsDeployment({ ...report, ackStatus: 'PARTIAL' }, 'team:worker', 'v1'), false)
  assert.equal(publicationContainsDeployment({ ackStatus: 'APPLIED' }, 'team:worker', 'v1'), false)
})
