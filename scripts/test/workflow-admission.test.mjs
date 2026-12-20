import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'
import { DatabaseSync } from 'node:sqlite'

const source = readFileSync(new URL('../../of-config/system-workers/workflows/binding.of.worker.js', import.meta.url), 'utf8')
const marker = source.indexOf('var Coordinator = class extends DurableObject {')
assert.ok(marker > 0)
const classStart = source.indexOf('class extends DurableObject', marker)
const classEnd = source.indexOf('\nvar Engine = class', classStart)
assert.ok(classStart > marker && classEnd > classStart)
let classSource = source.slice(classStart, classEnd).trimEnd()
if (classSource.endsWith(';')) classSource = classSource.slice(0, -1)
class BaseDurableObject {
  constructor(ctx, env) {
    this.ctx = ctx
    this.env = env
  }
}
const Coordinator = vm.runInNewContext(`(${classSource})`, {
  DurableObject: BaseDurableObject,
  OF_WAKE_RETRY_MS: 1000,
  OF_WAKE_ABANDON_MS: 60000,
  ofConcurrencyLimit(value) {
    const n = Number(value)
    return Number.isSafeInteger(n) && n > 0 ? n : 4500
  },
  ofQueuedAdmission: value => value === 'queue',
  ofQueueDepthLimit(value) {
    const n = Number(value)
    return Number.isSafeInteger(n) && n > 0 ? Math.min(n, 100000) : 10000
  },
  console,
})

function sqlResult(rows) {
  return {
    toArray: () => rows,
    [Symbol.iterator]: rows[Symbol.iterator].bind(rows),
  }
}

function makeCoordinator(env = {}) {
  const db = new DatabaseSync(':memory:')
  let alarm = null
  let alarmSets = 0
  const makeCtx = () => {
    const storage = {
      sql: {
        exec(query, ...params) {
          const statement = db.prepare(query)
          if (/^\s*select/i.test(query)) return sqlResult(statement.all(...params))
          statement.run(...params)
          return sqlResult([])
        },
      },
      transactionSync(fn) {
        db.exec('BEGIN')
        try {
          const result = fn()
          db.exec('COMMIT')
          return result
        } catch (error) {
          db.exec('ROLLBACK')
          throw error
        }
      },
      async setAlarm(timestamp) { alarm = timestamp; alarmSets += 1 },
      async deleteAlarm() { alarm = null },
    }
    const ctx = {
      storage,
      blockConcurrencyWhile(fn) {
        this.initPromise = Promise.resolve().then(fn)
      },
      waitUntil() {},
    }
    return ctx
  }
  const wakes = []
  const engines = {
    idFromName: id => id,
    get: id => ({
      admit: async () => {
        wakes.push(id)
        return env.engineAdmitResult ?? true
      },
    }),
  }
  const start = () => {
    const ctx = makeCtx()
    const coordinator = new Coordinator(ctx, {
      WORKFLOW_CONCURRENCY_LIMIT: '1',
      WORKFLOW_ADMISSION_MODE: 'queue',
      WORKFLOW_QUEUE_DEPTH_LIMIT: '2',
      ENGINE: engines,
      ...env,
    })
    return { coordinator, ready: () => ctx.initPromise }
  }
  const initial = start()
  return {
    coordinator: initial.coordinator,
    db,
    wakes,
    async ready() { await initial.ready() },
    async restart() {
      const next = start()
      await next.ready()
      return next.coordinator
    },
    alarm: () => alarm,
    alarmSets: () => alarmSets,
  }
}

async function acquirePlain(coordinator, id) {
  const result = await coordinator.acquire(id)
  return { admission: result.admission, duplicate: result.duplicate }
}

test('workflow admission queues creates in FIFO order and requeues waiting instances', async () => {
  const h = makeCoordinator()
  await h.ready()
  const c = h.coordinator

  assert.deepEqual(await acquirePlain(c, 'a'), { admission: 'active', duplicate: false })
  assert.deepEqual(await acquirePlain(c, 'b'), { admission: 'queued', duplicate: false })
  assert.deepEqual(await acquirePlain(c, 'c'), { admission: 'queued', duplicate: false })
  assert.deepEqual(await acquirePlain(c, 'd'), { admission: 'full', duplicate: false })
  assert.equal(await c.state('a'), 'active')
  assert.equal(await c.state('b'), 'queued')

  await c.releaseForWait('a')
  assert.equal(await c.state('a'), 'waiting')
  assert.equal(await c.state('b'), 'active')
  assert.deepEqual(h.wakes, ['b'])

  assert.equal(await c.reacquire('a'), 'queued')
  await c.release('b')
  assert.equal(await c.state('c'), 'active')
  assert.deepEqual(h.wakes, ['b', 'c'])

  await c.release('a')
  assert.equal(await c.state('a'), 'missing')
  assert.equal(await c.reacquire('a'), 'missing')
  await c.release('c')
  assert.equal(await c.state('c'), 'missing')
})

test('workflow admission restart promotes queued rows after a lost release wakeup', async () => {
  const h = makeCoordinator()
  await h.ready()
  const c = h.coordinator

  assert.equal((await c.acquire('a')).admission, 'active')
  assert.equal((await c.acquire('b')).admission, 'queued')
  // Simulate a coordinator restart in the narrow releaseForWait window after
  // the active row became waiting but before promotion ran.
  h.db.prepare("UPDATE _of_wf_instances SET state='waiting', wake_pending=0 WHERE id='a'").run()
  h.db.prepare('DELETE FROM _of_wf_active WHERE id=?').run('a')
  h.wakes.length = 0

  const restarted = await h.restart()
  assert.equal(await restarted.state('b'), 'active')
  assert.deepEqual(h.wakes, ['b'])
})

test('workflow admission reacquire does not jump ahead of queued creates', async () => {
  const h = makeCoordinator()
  await h.ready()
  const c = h.coordinator

  assert.equal((await c.acquire('a')).admission, 'active')
  assert.equal((await c.acquire('b')).admission, 'queued')
  h.db.prepare("UPDATE _of_wf_instances SET state='waiting', wake_pending=0 WHERE id='a'").run()
  h.db.prepare('DELETE FROM _of_wf_active WHERE id=?').run('a')
  h.wakes.length = 0

  assert.equal(await c.reacquire('a'), 'queued')
  await new Promise(resolve => setTimeout(resolve, 0))
  assert.equal(await c.state('b'), 'active')
  assert.equal(await c.state('a'), 'queued')
  assert.deepEqual(h.wakes, ['b'])
})

test('workflow admission bounds waking waiters and keeps creates admitted', async () => {
  const h = makeCoordinator()
  await h.ready()
  const c = h.coordinator
  const waiters = Array.from({ length: 10 }, (_, index) => `w${index}`)

  // Fill the waiting state one slot at a time so create-time queue depth is
  // never involved: each instance becomes active, then yields its slot.
  for (const id of waiters) {
    assert.equal((await c.acquire(id)).admission, 'active')
    await c.releaseForWait(id)
    assert.equal(await c.state(id), 'waiting')
    assert.equal((await c.acquire(id)).duplicate, true)
  }

  const results = await Promise.all(waiters.map(id => c.reacquire(id)))
  assert.equal(results.filter(state => state === 'active').length, 1)
  assert.equal(results.filter(state => state === 'queued').length, 2)
  assert.equal(results.filter(state => state === 'waiting').length, 7)

  const count = state => h.db.prepare(
    'SELECT COUNT(*) AS n FROM _of_wf_instances WHERE state=?'
  ).get(state).n
  assert.equal(count('active'), 1)
  assert.equal(count('queued'), 2)
  assert.equal(count('waiting'), 7)

  // Another wake retry cannot grow the queued rows past the configured bound.
  assert.equal(await c.reacquire('w3'), 'waiting')
  assert.equal(count('queued'), 2)

  // Releasing the active slot promotes one queued row, which opens one queue
  // slot: a fresh create is accepted instead of being permanently rejected
  // by the wake wave.
  await c.release('w0')
  assert.equal(count('queued'), 1)
  assert.equal((await c.acquire('fresh')).admission, 'queued')
  assert.equal(count('queued'), 2)
  assert.equal((await c.acquire('overfull')).admission, 'full')

  // Deferred waiters resume entering the queue once depth is available.
  await c.release('w1')
  assert.equal(count('queued'), 1)
  assert.equal(await c.reacquire('w3'), 'queued')
  assert.equal(await c.state('w3'), 'queued')
  assert.equal(count('queued'), 2)

  // Draining the slot reaches the fresh create queued behind the older row,
  // and then the deferred waiter it already requeued.
  await c.release('w2')
  assert.equal(await c.state('fresh'), 'active')
  assert.equal(count('queued'), 1)
  assert.equal(count('active'), 1)
  await c.release('fresh')
  assert.equal(await c.state('w3'), 'active')
  assert.equal(count('queued'), 0)
  assert.equal(count('active'), 1)
})

test('workflow admission creates do not jump ahead of queued instances', async () => {
  const h = makeCoordinator()
  await h.ready()
  const c = h.coordinator

  assert.equal((await c.acquire('a')).admission, 'active')
  assert.equal((await c.acquire('b')).admission, 'queued')
  h.db.prepare("UPDATE _of_wf_instances SET state='waiting', wake_pending=0 WHERE id='a'").run()
  h.db.prepare('DELETE FROM _of_wf_active WHERE id=?').run('a')

  assert.equal((await c.acquire('c')).admission, 'queued')
  assert.equal(await c.state('b'), 'active')
  assert.equal(await c.state('c'), 'queued')
})

test('workflow admission duplicate creates do not consume another slot', async () => {
  const h = makeCoordinator()
  await h.ready()
  const c = h.coordinator

  assert.equal((await c.acquire('a')).admission, 'active')
  const duplicate = await c.acquire('a')
  assert.equal(duplicate.admission, 'active')
  assert.equal(duplicate.duplicate, true)
  assert.equal((await c.acquire('b')).admission, 'queued')
})

test('legacy admission mode still rejects creates at capacity', async () => {
  const h = makeCoordinator({ WORKFLOW_ADMISSION_MODE: 'reject' })
  await h.ready()
  const c = h.coordinator

  assert.equal((await c.acquire('a')).admission, 'active')
  assert.equal((await c.acquire('b')).admission, 'full')
  assert.equal(await c.state('b'), 'missing')
  await c.release('a')
  assert.equal((await c.acquire('b')).admission, 'active')
})

test('workflow admission alarm abandons only durable engine misses', async () => {
  const h = makeCoordinator({ engineAdmitResult: false })
  await h.ready()
  const c = h.coordinator

  assert.equal((await c.acquire('a')).admission, 'active')
  assert.notEqual(h.alarm(), null)
  await c.alarm()
  assert.equal(await c.state('a'), 'active')

  h.db.prepare('UPDATE _of_wf_instances SET updated_at=? WHERE id=?').run(Date.now() - 61000, 'a')
  await c.alarm()
  assert.equal(await c.state('a'), 'missing')
})

test('workflow admission arms a release retry before a queue is visible', async () => {
  const h = makeCoordinator()
  await h.ready()
  const c = h.coordinator

  assert.equal((await c.acquire('a')).admission, 'active')
  await c.admitted('a')
  assert.equal(h.alarm(), null)
  const beforeRelease = h.alarmSets()

  await c.release('a')
  assert.equal(h.alarmSets(), beforeRelease + 1)
})
