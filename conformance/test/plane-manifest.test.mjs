import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import http from 'node:http'
import { spawn } from 'node:child_process'
const hook = new URL('../deploy-plane.mjs', import.meta.url)
async function probe(file, extra = '') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'plane-manifest-'))
  const requests = []
  const server = http.createServer(async (request, response) => {
    let body = ''
    for await (const chunk of request) body += chunk
    requests.push({ path: request.url, body: JSON.parse(body) })
    const deploy = request.url.endsWith('/deploy-source')
    response.writeHead(deploy ? 409 : 201, { 'content-type': 'application/json' })
    response.end(JSON.stringify(deploy ? { error: 'intentional-deploy-probe' } : { data: {} }))
  })
  try {
    fs.writeFileSync(path.join(dir, file), 'name="fixture"\nmainModule="worker.js"\ncompatibilityDate="2024-09-25"\nhostnames=["fixture.of.local"]\n' + extra)
    fs.writeFileSync(path.join(dir, 'worker.js'), 'export default {fetch(){return new Response("fixture")}}')
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
    const child = spawn(process.execPath, [hook.pathname], { env: { ...process.env,
      PLANE_URL: `http://127.0.0.1:${server.address().port}`, PLANE_ADMIN_TOKEN: 'fixture-only',
      OF_CELL_ID: 'fixture', CASE_DIR: dir, CASE_ID: 'manifest-probe'
    } })
    let output = ''
    child.stdout.on('data', chunk => { output += chunk })
    child.stderr.on('data', chunk => { output += chunk })
    const timeout = setTimeout(() => child.kill('SIGKILL'), 10000)
    const code = await new Promise((resolve, reject) => { child.once('error', reject); child.once('close', resolve) })
    clearTimeout(timeout)
    return { code, output, requests }
  } finally {
    await new Promise(resolve => server.close(resolve))
    fs.rmSync(dir, { recursive: true, force: true })
  }
}
for (const file of ['of.toml', 'vrt.toml']) test(`${file} produces the real deploy payload`, async () => {
  const result = await probe(file)
  assert.equal(result.code, 1)
  assert.match(result.output, /intentional-deploy-probe/)
  const deployed = result.requests.find(request => request.path.endsWith('/deploy-source'))
  assert.ok(deployed)
  assert.equal(deployed.body.compatibilityDate, '2024-09-25')
  assert.equal(deployed.body.modules[0].name, 'worker.js')
  assert.match(deployed.body.modules[0].text, /fixture/)
})
test('unsupported TOML keys fail before provisioning resources', async () => {
  const result = await probe('of.toml', 'secret="must-not-be-dropped"\n')
  assert.equal(result.code, 1)
  assert.match(result.output, /unsupported of\.toml keys/)
  assert.equal(result.requests.length, 0)
})
