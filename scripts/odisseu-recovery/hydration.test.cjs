'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { hydrate, METHODS } = require('./hydration.cjs');

test('actual client uses only GET, retries a transient failure and limits concurrency', async t => {
  const source = process.env.ODISSEU_PLATFORM_CLIENT;
  assert.ok(source, 'set ODISSEU_PLATFORM_CLIENT to the reviewed client source');
  const { createClient } = require(source);
  let active = 0, peak = 0, reminderCalls = 0;
  const requests = [];
  const server = http.createServer((req, res) => {
    active++; peak = Math.max(peak, active); requests.push([req.method, req.url]);
    if (req.url === '/v1/platform/reminders' && reminderCalls++ === 0) {
      req.socket.destroy(); active--; return;
    }
    setTimeout(() => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"ok":true,"data":{}}'); active--; }, 10);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const client = createClient({ baseUrl: `http://127.0.0.1:${server.address().port}`, token: 'fixture', timeoutMs: 500, connectTimeoutMs: 200 });
  t.after(() => client.close());
  const events = [];
  assert.equal(await hydrate(client, { retryDelayMs: 1, record: event => events.push(event) }), true);
  assert.equal(peak, 1);
  assert.equal(requests.length, METHODS.length + 1);
  assert.ok(requests.every(([method]) => method === 'GET'));
  assert.deepEqual(events.filter(e => e.result === 'refused'), [{ method: 'getReminders', attempt: 1, result: 'refused', code: 'NETWORK' }]);
  assert.equal(events.filter(e => e.result === 'pass').length, METHODS.length);
});

test('permanent or exhausted failures never report success and redact error text', async () => {
  for (const code of ['UNAUTHORIZED', 'NETWORK']) {
    const events = [];
    const client = Object.fromEntries(METHODS.map(name => [name, async () => { throw Object.assign(new Error('private value'), { code }); }]));
    assert.equal(await hydrate(client, { attempts: 2, retryDelayMs: 0, record: e => events.push(e) }), false);
    assert.equal(events.length, code === 'NETWORK' ? 2 : 1);
    assert.equal(JSON.stringify(events).includes('private value'), false);
  }
});

test('diagnostic recording failure stops the probe', async () => {
  let calls = 0;
  const client = Object.fromEntries(METHODS.map(name => [name, async () => { calls++; }]));
  await assert.rejects(hydrate(client, { record: () => { throw new Error('storage unavailable'); } }), /storage unavailable/);
  assert.equal(calls, 1);
});

test('actual client times out a hanging GET and retries without reporting false success', async t => {
  const { createClient } = require(process.env.ODISSEU_PLATFORM_CLIENT);
  let calls = 0;
  const server = http.createServer((req, res) => {
    calls++;
    if (calls === 1) return; // The client must cancel the hanging request.
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true,"data":{}}');
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const client = createClient({ baseUrl: `http://127.0.0.1:${server.address().port}`, token: 'fixture', timeoutMs: 80, connectTimeoutMs: 40 });
  t.after(() => client.close());
  const events = [];
  assert.equal(await hydrate(client, { retryDelayMs: 0, record: e => events.push(e) }), true);
  assert.equal(calls, METHODS.length + 1);
  assert.equal(events[0].result, 'refused');
  assert.ok(['NETWORK', 'TIMEOUT'].includes(events[0].code));
  assert.equal(events.at(-1).method, 'getParticipants');
});
