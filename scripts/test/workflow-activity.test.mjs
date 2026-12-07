import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'
const source = readFileSync(new URL('../../of-config/system-workers/workflows/binding.of.worker.js', import.meta.url), 'utf8')
const start = source.indexOf('  ofPendingWaits = 0;')
const end = source.indexOf('  // OF live activity end.', start)
assert.ok(start > 0 && end > start)
const Activity = vm.runInNewContext(`(class { ${source.slice(start, end)} })`, { ENGINE_STATUS_KEY: 'ENGINE_STATUS' })
const semaphoreStart = source.indexOf('GracePeriodSemaphore = class {') + 'GracePeriodSemaphore = '.length
const semaphoreEnd = source.indexOf('}, startGracePeriod =', semaphoreStart) + 1
assert.ok(semaphoreStart > 0 && semaphoreEnd > semaphoreStart)
const Semaphore = vm.runInNewContext(`(${source.slice(semaphoreStart, semaphoreEnd)})`, { latestGracePeriodTimestamp: undefined })
const definitions = JSON.parse(readFileSync(new URL('../../contract/definitions/runtime-live-metrics.v1.json', import.meta.url)))
for (const scenario of definitions.activityCases) test(scenario.id, async () => {
  let status = 1, queue = Promise.resolve()
  const instance = new Activity()
  instance.ctx = { storage: {
    get: async () => status,
    transaction(fn) { const work = queue.then(fn); queue = work.catch(() => {}); return work }
  } }
  instance.timeoutHandler = new Semaphore(() => {}, 300000)
  instance.setStatus = async (_account, _instance, value) => { status = value }
  const pending = new Map()
  for (const action of scenario.actions) {
    if (action.type === 'wait') {
      let resolve, reject, entered
      const started = new Promise(r => { entered = r })
      const input = new Promise((r, j) => { resolve = r; reject = j })
      const completion = instance.ofAwait(() => { entered(); return input }).then(
        value => ({value}), error => ({error: error.message})
      )
      pending.set(action.id, { resolve, reject, completion })
      await started
    } else if (action.type === 'step') {
      if (action.active) await instance.timeoutHandler.acquire(instance)
      else await instance.timeoutHandler.release(instance)
    } else if (action.type === 'status') {
      status = action.status; await instance.ofRefreshActivityStatus()
    } else {
      const wait = pending.get(action.id); assert.ok(wait)
      if (action.type === 'resolve') wait.resolve(42)
      else if (action.type === 'reject') wait.reject(new Error('fixture failure'))
      else assert.fail(`unknown action ${action.type}`)
      const result = await wait.completion
      assert.equal(result.error, action.type === 'reject' ? 'fixture failure' : undefined)
      pending.delete(action.id)
    }
    assert.equal(status, action.expected, JSON.stringify(action))
  }
  assert.equal(pending.size, 0)
  assert.equal(instance.ofPendingWaits, 0)
})
