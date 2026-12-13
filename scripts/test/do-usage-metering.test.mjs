import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { spawnSync } from 'node:child_process'

const source = fs.readFileSync(new URL('../../of-config/src/waituntil.rs', import.meta.url), 'utf8')
const match = source.match(/pub const PRELUDE_JS: &str = r#"([\s\S]*?)\n"#;/)
assert.ok(match, 'PRELUDE_JS raw string not found')
const prelude = match[1].replace('"__OF_DO_TOKEN__"', JSON.stringify('of-test-do-token'))

test('DO usage snapshot preserves a __proto__ class key', () => {
  const script = `
    const m = await import('data:text/javascript;charset=utf-8,' + encodeURIComponent(${JSON.stringify(prelude)}));
    const token = 'of-test-do-token';
    m.__doEnsure(token, '__proto__');
    m.__doRequest(token, '__proto__', 'http');
    const usage = m.__doUsage(token);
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

test('aggregate DO usage object is null-prototype keyed', () => {
  assert.match(source, /const uout = Object\.create\(null\);/)
})
