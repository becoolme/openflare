import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { createHash } from 'node:crypto'
import { execFile } from 'node:child_process'
import { chmodSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'

const execFileP = promisify(execFile)
const assetBytes = Buffer.from('#!/bin/sh\n[ "$1" = "--version" ] && echo of-test-release || exit 1\n')
const goodSha = createHash('sha256').update(assetBytes).digest('hex')

async function serve(routes) {
  const server = http.createServer((req, res) => {
    const body = routes[req.url]
    if (body === undefined) {
      res.writeHead(404)
      res.end('not found')
      return
    }
    res.writeHead(200)
    res.end(body)
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  return { server, base: `http://127.0.0.1:${server.address().port}` }
}

function envFor(tmp, base, extra = {}) {
  return {
    ...process.env,
    OF_VERSION: 'of-v0.0.0-test',
    OF_PLATFORM: 'linux-x64',
    OF_RELEASE_BASE: `${base}/releases/download/of-v0.0.0-test`,
    OF_PREFIX: join(tmp, 'prefix'),
    ...extra,
  }
}

test('install-of verifies checksum and installs executable', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'of-install-test-'))
  const assetPath = '/releases/download/of-v0.0.0-test/of-linux-x64'
  const { server, base } = await serve({
    [assetPath]: assetBytes,
    [`${assetPath}.sha256`]: `${goodSha}  of-linux-x64\n`,
  })
  try {
    const result = await execFileP('sh', ['scripts/install-of.sh'], { env: envFor(tmp, base) })
    assert.match(result.stdout, /installed of-v0\.0\.0-test/)
    const installed = join(tmp, 'prefix', 'of')
    assert.equal(existsSync(installed), true)
    const version = await execFileP(installed, ['--version'])
    assert.equal(version.stdout.trim(), 'of-test-release')
  } finally {
    server.close()
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('install-of accepts uppercase sha256 hex', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'of-install-test-'))
  const assetPath = '/releases/download/of-v0.0.0-test/of-linux-x64'
  const { server, base } = await serve({
    [assetPath]: assetBytes,
    [`${assetPath}.sha256`]: `${goodSha.toUpperCase()}  of-linux-x64\n`,
  })
  try {
    const result = await execFileP('sh', ['scripts/install-of.sh'], { env: envFor(tmp, base) })
    assert.match(result.stdout, /installed of-v0\.0\.0-test/)
    const version = await execFileP(join(tmp, 'prefix', 'of'), ['--version'])
    assert.equal(version.stdout.trim(), 'of-test-release')
  } finally {
    server.close()
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('install-of copy failure leaves an existing installation unchanged', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'of-install-test-'))
  const assetPath = '/releases/download/of-v0.0.0-test/of-linux-x64'
  const { server, base } = await serve({
    [assetPath]: assetBytes,
    [`${assetPath}.sha256`]: `${goodSha}  of-linux-x64\n`,
  })
  try {
    await execFileP('sh', ['scripts/install-of.sh'], { env: envFor(tmp, base) })
    const installed = join(tmp, 'prefix', 'of')
    assert.equal((await execFileP(installed, ['--version'])).stdout.trim(), 'of-test-release')

    // Force the staged copy to fail after writing bytes. A non-atomic
    // installer would expose that partial write at prefix/of; the final
    // rename must never happen and the previous binary must survive.
    const cpShim = join(tmp, 'cp')
    writeFileSync(cpShim, '#!/bin/sh\nprintf partial > "$2"\nexit 1\n')
    chmodSync(cpShim, 0o755)
    const env = envFor(tmp, base, { PATH: `${tmp}:${process.env.PATH}` })
    await assert.rejects(
      execFileP('sh', ['scripts/install-of.sh'], { env }),
      /target was not replaced/
    )
    assert.equal((await execFileP(installed, ['--version'])).stdout.trim(), 'of-test-release')
    const leftovers = readdirSync(join(tmp, 'prefix')).filter((n) => n.includes('.install.'))
    assert.deepEqual(leftovers, [])
  } finally {
    server.close()
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('install-of rejects checksum mismatch before install', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'of-install-test-'))
  const assetPath = '/releases/download/of-v0.0.0-test/of-linux-x64'
  const { server, base } = await serve({
    [assetPath]: assetBytes,
    [`${assetPath}.sha256`]: `${'0'.repeat(64)}  of-linux-x64\n`,
  })
  try {
    await assert.rejects(
      execFileP('sh', ['scripts/install-of.sh'], { env: envFor(tmp, base) }),
      /checksum mismatch/
    )
    assert.equal(existsSync(join(tmp, 'prefix', 'of')), false)
  } finally {
    server.close()
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('install-of latest selection skips drafts and prereleases and uses semver order', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'of-install-test-'))
  const tag = 'of-v0.1.10'
  const assetPath = `/releases/download/${tag}/of-linux-x64`
  const releases = [
    { tag_name: 'of-v0.4.0', draft: true, prerelease: false },
    { tag_name: 'of-v0.3.0', draft: false, prerelease: true },
    { tag_name: 'of-v0.1.9', draft: false, prerelease: false },
    { tag_name: 'of-v0.1.10', draft: false, prerelease: false },
  ]
  const { server, base } = await serve({
    '/api': JSON.stringify(releases),
    [assetPath]: assetBytes,
    [`${assetPath}.sha256`]: `${goodSha}  of-linux-x64\n`,
  })
  try {
    const env = envFor(tmp, base, {
      OF_VERSION: '',
      OF_RELEASES_API_URL: `${base}/api`,
      OF_RELEASE_BASE: `${base}/releases/download/${tag}`,
    })
    const result = await execFileP('sh', ['scripts/install-of.sh'], { env })
    assert.match(result.stdout, /installed of-v0\.1\.10/)
    const version = await execFileP(join(tmp, 'prefix', 'of'), ['--version'])
    assert.equal(version.stdout.trim(), 'of-test-release')
  } finally {
    server.close()
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('install-of rejects invalid release tags before network access', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'of-install-test-'))
  try {
    await assert.rejects(
      execFileP('sh', ['scripts/install-of.sh', '../bad'], {
        env: envFor(tmp, 'http://127.0.0.1:1', { OF_VERSION: '../bad' }),
      }),
      /invalid release tag/
    )
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('installer never uses the unscoped latest-release redirect', () => {
  const script = readFileSync('scripts/install-of.sh', 'utf8')
  assert.doesNotMatch(script, /releases\/latest\/download/)
  assert.match(script, /checksum mismatch/)
  assert.match(script, /--version/)
})

test('installer bounds every curl transfer', () => {
  const script = readFileSync('scripts/install-of.sh', 'utf8')
  const calls = script.split('\n').filter((line) => line.trimStart().startsWith('curl '))
  assert.ok(calls.length > 0, 'installer has no curl transfer calls')
  for (const call of calls) {
    assert.match(call, /--connect-timeout 10(?:\s|$)/)
    const maxTime = Number(call.match(/--max-time (\d+)(?:\s|$)/)?.[1])
    if (call.includes('-o "$tmp/$asset" ')) {
      // A slow but moving download of the binary must not hit a short cap.
      assert.match(call, /--speed-limit 1024 --speed-time 60(?:\s|$)/)
      assert.equal(maxTime, 1800)
    } else {
      assert.equal(maxTime, 120)
    }
  }
})
