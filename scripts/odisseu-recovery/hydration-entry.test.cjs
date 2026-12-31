'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

async function exercise(env, fail = false) {
  const source = ['hydration.cjs', 'hydration-entry.cjs']
    .map(file => fs.readFileSync(path.join(__dirname, file), 'utf8')).join('\n');
  const calls = [];
  let output = '', errors = '', closed = 0;
  const process = {
    env,
    stdout: { write(s) { output += s; return true; } },
    stderr: { write(s) { errors += s; return true; } },
    exitCode: 0
  };
  const client = new Proxy({ close() { closed++; } }, { get(target, key) {
    if (key in target) return target[key];
    return async () => { calls.push(key); if (fail) throw Object.assign(new Error('sensitive text'), { code: 'CONFIG' }); };
  } });
  const requireFixture = name => {
    if (name === 'node:fs') return { readFileSync: () => 'a'.repeat(64) };
    if (name === '/app/src/js/adapters/http/platform-jvm-client.cjs') return { createClient: () => client };
    throw new Error('unexpected dependency');
  };
  vm.runInNewContext(source, { module: { exports: {} }, require: requireFixture, process, URL, setTimeout });
  await new Promise(resolve => setTimeout(resolve, 30));
  return { output, errors, closed, calls, code: process.exitCode };
}

test('sealed probe entry emits only sanitized success evidence and closes client', async () => {
  const result = await exercise({ PLATFORM_JVM_URL: 'http://odisseu-a6-jvm:18090', PLATFORM_JVM_ALLOW_PRIVATE_HOST: 'true' });
  assert.equal(result.code, 0);
  assert.equal(result.closed, 1);
  assert.equal(result.calls.length, 8);
  assert.match(result.output, /NODE_SEQUENTIAL_HYDRATION_CLIENT_PASS/);
  assert.doesNotMatch(result.output, /a{64}|sensitive/);
});

test('wrong target or permanent client error cannot emit success', async () => {
  const wrong = await exercise({ PLATFORM_JVM_URL: 'http://other:18090', PLATFORM_JVM_ALLOW_PRIVATE_HOST: 'true' });
  assert.equal(wrong.code, 2);
  assert.equal(wrong.calls.length, 0);
  assert.doesNotMatch(wrong.output, /CLIENT_PASS/);
  const refused = await exercise({ PLATFORM_JVM_URL: 'http://odisseu-a6-jvm:18090', PLATFORM_JVM_ALLOW_PRIVATE_HOST: 'true' }, true);
  assert.equal(refused.code, 2);
  assert.equal(refused.closed, 1);
  assert.doesNotMatch(refused.output, /sensitive|CLIENT_PASS/);
});
