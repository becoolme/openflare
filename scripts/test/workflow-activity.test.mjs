import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'
const source = readFileSync(new URL('../../of-config/system-workers/workflows/binding.of.worker.js', import.meta.url), 'utf8')
const start = source.indexOf('  ofPendingWaits = 0;')
const end = source.indexOf('  // OF live activity end.', start)
assert.ok(start > 0 && end > start)
const Activity = vm.runInNewContext(`(class { ${source.slice(start, end)} })`, {
  ENGINE_STATUS_KEY: 'ENGINE_STATUS',
  OF_ADMISSION_MODE_KEY: 'OF_ADMISSION_MODE',
  ABORT_REASONS: { USER_TERMINATE: 'user terminate' },
  ofQueuedAdmission: value => value === 'queue',
  setTimeout,
  clearTimeout,
})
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

test('workflow.admission.wait-releases-after-step-and-reacquires-before-resume', async () => {
  let status = 1, queue = Promise.resolve()
  const calls = []
  const reacquireResults = ['queued', 'active']
  const coordinator = {
    releaseForWait: async id => { calls.push(['releaseForWait', id]) },
    reacquire: async id => {
      calls.push(['reacquire', id])
      return reacquireResults.shift() ?? 'active'
    },
  }
  const instance = new Activity()
  instance.ctx = { storage: {
    get: async () => status,
    transaction(fn) { const work = queue.then(fn); queue = work.catch(() => {}); return work }
  } }
  instance.env = {
    WORKFLOW_ADMISSION_MODE: 'queue',
    COORDINATOR: {
      idFromName: () => 'workflow',
      get: () => coordinator,
    },
  }
  instance.instanceId = 'instance-a'
  instance.ofAdmissionMode = 'queue'
  instance.timeoutHandler = new Semaphore(() => {}, 300000)
  instance.setStatus = async (_account, _instance, value) => { status = value }
  instance.getStatus = async () => status
  await instance.timeoutHandler.acquire(instance)

  let entered, resolveInput
  const started = new Promise(resolve => { entered = resolve })
  const input = new Promise(resolve => { resolveInput = resolve })
  const completion = instance.ofAwait(() => { entered(); return input })
  await started
  assert.deepEqual(calls, [])

  await instance.timeoutHandler.release(instance)
  assert.deepEqual(calls, [['releaseForWait', 'instance-a']])

  resolveInput(42)
  await new Promise(resolve => setTimeout(resolve, 0))
  assert.deepEqual(calls, [
    ['releaseForWait', 'instance-a'],
    ['reacquire', 'instance-a'],
  ])
  instance.ofNotifyAdmission()
  assert.equal(await completion, 42)
  assert.deepEqual(calls, [
    ['releaseForWait', 'instance-a'],
    ['reacquire', 'instance-a'],
    ['reacquire', 'instance-a'],
  ])
})

test('workflow.admission.missing-instance-fails-closed', async () => {
  let status = 1, queue = Promise.resolve()
  const coordinator = {
    releaseForWait: async () => {},
    reacquire: async () => 'missing',
  }
  const instance = new Activity()
  instance.ctx = { storage: {
    get: async () => status,
    transaction(fn) { const work = queue.then(fn); queue = work.catch(() => {}); return work }
  } }
  instance.env = {
    WORKFLOW_ADMISSION_MODE: 'queue',
    COORDINATOR: {
      idFromName: () => 'workflow',
      get: () => coordinator,
    },
  }
  instance.instanceId = 'instance-a'
  instance.ofAdmissionMode = 'queue'
  instance.timeoutHandler = new Semaphore(() => {}, 300000)
  instance.setStatus = async (_account, _instance, value) => { status = value }
  instance.getStatus = async () => status

  await assert.rejects(
    instance.ofAwait(async () => 42),
    /user terminate/
  )
})

test('workflow.admission.wait-release-retries-a-transient-rpc-failure', async () => {
  let calls = 0
  const instance = new Activity()
  instance.env = {
    COORDINATOR: {
      idFromName: () => 'workflow',
      get: () => ({
        releaseForWait: async () => {
          calls += 1
          if (calls === 1) throw new Error('transient')
        },
      }),
    },
  }
  instance.instanceId = 'instance-a'
  instance.ofAdmissionMode = 'queue'
  instance.ofPendingWaits = 1
  instance.timeoutHandler = new Semaphore(() => {}, 300000)

  await instance.ofMaybeReleaseConcurrency()
  assert.equal(calls, 2)
})

test('workflow.admission.missing-persisted-mode-keeps-legacy-reject-semantics', async () => {
  const instance = new Activity()
  instance.ctx = { storage: { get: async () => undefined } }
  instance.env = {
    WORKFLOW_ADMISSION_MODE: 'queue',
    COORDINATOR: {
      idFromName: () => 'workflow',
      get: () => ({}),
    },
  }
  await instance.ofLoadAdmissionMode()
  assert.equal(instance.ofAdmissionMode, 'reject')
  assert.equal(instance.ofUsesQueuedAdmission(), false)
})
