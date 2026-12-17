import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { spawnSync } from 'node:child_process'

const source = fs.readFileSync(new URL('../../of-config/src/waituntil.rs', import.meta.url), 'utf8')
const match = source.match(/pub const DO_METERING_JS: &str = r#"([\s\S]*?)\n"#;/)
assert.ok(match, 'DO_METERING_JS raw string not found')
const metering = match[1].replace('"__OF_DO_USAGE_TOKEN_HASH__"', JSON.stringify('0'.repeat(64)))
// The metering helpers are module-private entry code now (nothing
// exported, no token gate): export them only inside this harness
// module so the driver below can exercise the same-scope code.
const harness = metering + '\nexport { __doEnsure, __doRequest, __doUsage };\n'

test('DO usage snapshot preserves a __proto__ class key', () => {
  const script = `
    const m = await import('data:text/javascript;charset=utf-8,' + encodeURIComponent(${JSON.stringify(harness)}));
    m.__doEnsure('__proto__');
    m.__doRequest('__proto__', 'http');
    const usage = m.__doUsage();
    assert.equal(Object.getPrototypeOf(usage), null);
    assert.equal(Object.prototype.hasOwnProperty.call(usage, '__proto__'), true);
    assert.equal(usage.__proto__.requests.http, 1);
    const wire = await Response.json(usage).text();
    const parsed = JSON.parse(wire);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed, '__proto__'), true);
    assert.equal(parsed.__proto__.requests.http, 1);
  `
  const result = spawnSync(process.execPath, [
    '--input-type=module',
    '--eval',
    `import assert from 'node:assert/strict';\n${script}`,
  ], { encoding: 'utf8' })
  assert.equal(result.status, 0, result.stderr || result.stdout)
})

test('prelude carries no DO metering helpers or token placeholder', () => {
  const prelude = source.match(/pub const PRELUDE_JS: &str = r#"([\s\S]*?)\n"#;/)
  assert.ok(prelude, 'PRELUDE_JS raw string not found')
  assert.doesNotMatch(prelude[1], /__doUsage|__doRequest|__OF_DO_TOKEN__/)
  // The rendered-module absence of the old token header is covered
  // by the Rust unit test (it asserts on generated entry/probe JS,
  // not on this source file, which legitimately names the literal
  // in that assertion).
})

test('entry probe authorizes via binding props hash, not a token literal', () => {
  // The token-derived value baked into tenant-reachable source is
  // only its SHA-256 hex; the probe reads the token itself from
  // ctx.props (delivered by the aggregate probe binding).
  assert.match(source, /const __DO_USAGE_TOKEN_HASH = "__OF_DO_USAGE_TOKEN_HASH__";/)
  assert.match(source, /props\.ofDoUsageToken/)
  assert.match(source, /crypto\.subtle\.digest\("SHA-256"/)
})

test('aggregate DO usage object is null-prototype keyed', () => {
  assert.match(source, /const uout = Object\.create\(null\);/)
})
