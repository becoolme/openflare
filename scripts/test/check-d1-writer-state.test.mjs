import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { execFile, spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'

const execFileP = promisify(execFile)
const SCRIPT = 'scripts/check-d1-writer-state.sh'
const DATABASE_ID = 'a'.repeat(26)
// A dummy credential with characters that need no escaping on a header
// line but would need quoting in a curl config file.
const TOKEN = 'dummy-"token"-with-\\backslash-0123456789abcdef'

const hasJq = spawnSync('jq', ['--version'], { encoding: 'utf8' }).status === 0
const hasCurl = spawnSync('curl', ['--version'], { encoding: 'utf8' }).status === 0
const jqSkip = hasJq ? false : 'jq is required to run check-d1-writer-state.sh'
const realCurlSkip = !hasJq ? jqSkip : hasCurl ? false : 'curl is required for this test'

function baseEnv(extra = {}) {
  return {
    ...process.env,
    CONTROL_PLANE_URL: 'http://127.0.0.1:9/',
    CELL_ID: 'cell-a',
    ADMIN_TOKEN: TOKEN,
    DATABASE_ID,
    EXPECT_EPOCH: '',
    EXPECT_ADDR: '',
    ...extra,
  }
}

// A curl stand-in that records its argv and stdin, then answers with a
// fixed writer-state payload. It lets the test observe exactly what the
// script handed to curl without any network access.
function installFakeCurl(tmp) {
  const bin = join(tmp, 'bin')
  const argvFile = join(tmp, 'curl-argv.txt')
  const stdinFile = join(tmp, 'curl-stdin.txt')
  mkdirSync(bin, { recursive: true })
  // Only consume stdin when the caller asked curl to read from it
  // (`-H @-` or `-K -`): if the script regresses to passing the header as
  // an argument, the shim must fail the assertions below rather than
  // block forever waiting for stdin that never comes.
  const shim = [
    '#!/bin/sh',
    'printf \'%s\\n\' "$@" > "$CURL_ARGV_FILE"',
    'want_stdin=0',
    'prev=',
    'for a in "$@"; do',
    '  if [ "$a" = "@-" ] || { [ "$prev" = "-K" ] && [ "$a" = "-" ]; }; then want_stdin=1; fi',
    '  prev="$a"',
    'done',
    'if [ "$want_stdin" = 1 ]; then cat > "$CURL_STDIN_FILE"; else : > "$CURL_STDIN_FILE"; fi',
    'printf \'%s\\n\' \'{"data":{"database":{"writer_epoch":3,"writer_addr":"writer-a:9000","writer_lsn":"42"}}}\'',
    '',
  ].join('\n')
  writeFileSync(join(bin, 'curl'), shim, { mode: 0o755 })
  chmodSync(join(bin, 'curl'), 0o755)
  return {
    argvFile,
    stdinFile,
    env: baseEnv({
      PATH: `${bin}:${process.env.PATH}`,
      CURL_ARGV_FILE: argvFile,
      CURL_STDIN_FILE: stdinFile,
    }),
  }
}

test('check-d1-writer-state.sh keeps the admin token out of curl argv', { skip: jqSkip }, async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'of-d1-writer-state-test-'))
  try {
    const fake = installFakeCurl(tmp)
    const result = await execFileP('bash', [SCRIPT], { env: fake.env })
    assert.match(
      result.stdout,
      new RegExp(`database=${DATABASE_ID} writer_epoch=3 writer_addr=writer-a:9000 writer_lsn=42`),
    )

    const argvText = readFileSync(fake.argvFile, 'utf8')
    const argv = argvText.trimEnd().split('\n')
    assert.equal(argvText.includes(TOKEN), false, 'admin token must not appear in curl argv')
    assert.equal(argvText.includes('Bearer'), false, 'authorization header must not appear in curl argv')
    assert.equal(argv.includes('@-'), true, 'curl must read the header from stdin')
    assert.equal(
      argv.at(-1),
      `http://127.0.0.1:9/api/v1/cells/cell-a/d1/databases/${DATABASE_ID}`,
      'curl must be asked for the expected database URL',
    )
    assert.equal(readFileSync(fake.stdinFile, 'utf8'), `authorization: Bearer ${TOKEN}\n`)

    // The drill comparison still runs on the response obtained this way.
    await assert.rejects(
      execFileP('bash', [SCRIPT], { env: { ...fake.env, EXPECT_EPOCH: '4' } }),
      (err) => {
        assert.equal(err.code, 1)
        assert.match(err.stderr, /expected writer_epoch=4, got 3/)
        return true
      },
    )
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('check-d1-writer-state.sh rejects CR/LF in the admin token before calling curl', { skip: jqSkip }, async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'of-d1-writer-state-test-'))
  try {
    const fake = installFakeCurl(tmp)
    for (const token of ['bad\ntoken', 'bad\rtoken']) {
      rmSync(fake.argvFile, { force: true })
      await assert.rejects(
        execFileP('bash', [SCRIPT], { env: { ...fake.env, ADMIN_TOKEN: token } }),
        (err) => {
          assert.equal(err.code, 2)
          assert.match(err.stderr, /ADMIN_TOKEN must not contain CR or LF/)
          return true
        },
      )
      assert.equal(existsSync(fake.argvFile), false, 'curl must not be invoked for a CR/LF token')
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
})

test('check-d1-writer-state.sh sends the bearer header through real curl stdin', { skip: realCurlSkip }, async () => {
  const seen = {}
  const server = http.createServer((req, res) => {
    seen.authorization = req.headers.authorization
    seen.path = req.url
    const body = JSON.stringify({
      data: { database: { writer_epoch: 3, writer_addr: 'writer-a:9000', writer_lsn: '42' } },
    })
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(body)
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  try {
    const env = baseEnv({
      CONTROL_PLANE_URL: `http://127.0.0.1:${server.address().port}/`,
      EXPECT_EPOCH: '3',
      EXPECT_ADDR: 'writer-a:9000',
    })
    const result = await execFileP('bash', [SCRIPT], { env })
    assert.match(result.stdout, /writer_epoch=3 writer_addr=writer-a:9000 writer_lsn=42/)
    assert.equal(seen.authorization, `Bearer ${TOKEN}`)
    assert.equal(seen.path, `/api/v1/cells/cell-a/d1/databases/${DATABASE_ID}`)
  } finally {
    server.close()
  }
})

test('check-d1-writer-state.sh never passes the token as a curl header argument', () => {
  const script = readFileSync(SCRIPT, 'utf8')
  assert.doesNotMatch(script, /-H\s+"authorization:/)
  assert.doesNotMatch(script, /Bearer \$\{ADMIN_TOKEN\}/)
  assert.match(script, /-H @-/)
})
