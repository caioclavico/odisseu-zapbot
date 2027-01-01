'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {createHistoryWindow, MAX_AGE_MS, MAX_MESSAGES} = require('../../src/js/events/dispatch/history-window.cjs');
const {createGroupPrivacyHandler} = require('../../src/js/events/dispatch/group-privacy.cjs');

test('48h and 1,000 bound, group isolation, discard at boundary', () => {
  let now = 1_800_000_000_000;
  const w = createHistoryWindow({now: () => now});
  const a = w.begin('grupo-a'), b = w.begin('grupo-b');
  for (let i = 0; i <= MAX_MESSAGES; i++) {
    assert.equal(w.append('grupo-a', a, {id:i, em:now, corpo:`fake-${i}`}), true);
  }
  w.append('grupo-b', b, {em:now, corpo:'other-chat'});
  assert.equal(w.read('grupo-a').length, MAX_MESSAGES);
  assert.equal(w.read('grupo-a')[0].id,1);
  assert.deepEqual(w.read('grupo-b').map(m => m.corpo),['other-chat']);
  now += MAX_AGE_MS;
  assert.deepEqual(w.read('grupo-a'),[]);
  assert.equal(w.append('grupo-a', a, {em:now-MAX_AGE_MS, corpo:'expired queued message'}),false);
  w.sweep();
  assert.equal(w.current('grupo-a'),null);
  assert.equal(w.current('grupo-b'),null);
});

test('blocking clears immediately, rejects previously queued writes and in-flight summary after reenable', () => {
  const now = 1_800_000_000_000, w = createHistoryWindow({now:()=>now});
  const old = w.begin('a');
  w.append('a',old,{em:now,corpo:'discarded'});
  w.clear('a');
  assert.deepEqual(w.read('a'),[]);
  const fresh = w.begin('a');
  assert.notEqual(fresh,old);
  assert.equal(w.valid('a',old),false);
  assert.equal(w.append('a',old,{em:now,corpo:'stale queued text'}),false);
  assert.equal(w.append('a',fresh,{em:now,corpo:'new'}),true);
  assert.deepEqual(w.read('a').map(m=>m.corpo),['new']);
});

test('global chat bound evicts and invalidates old token', () => {
  const w = createHistoryWindow({maxChats:2});
  const old = w.begin('a'); w.begin('b'); w.begin('c');
  assert.equal(w.current('a'),null);
  assert.equal(w.valid('a',old),false);
});

const own = '555123456789@c.us', other = '555987654321@c.us', group = '123456789@g.us';
const make = ( overrides = {}) => {
  const now = 1_800_000_000_000, sends = [], clears = []; let begins=0, ends=0;
  const event = {chatId:group,type:'add',recipientIds:[own],timestamp:now/1000};
  const handler = createGroupPrivacyHandler({client:{info:{wid:{_serialized:own}}}, ready:()=>true, authorized:()=>true,
    enter:()=>{begins++; return true;},leave:()=>{ends++;},send:async (id,text)=>sends.push([id,text]), clear:id=>clears.push(id), notice:()=> 'privacy notice', now:()=>now,...overrides});
  return {handler,event,sends,clears,counts:()=>[begins,ends]};
};

test('only confirmed self addition sends once; duplicate, other participant, replay and private chat ignored', async () => {
  const x=make();
  assert.equal(await x.handler.joined({...x.event,recipientIds:[other]}),false);
  assert.equal(await x.handler.joined({...x.event,chatId:own}),false);
  assert.equal(await x.handler.joined({...x.event,timestamp:x.event.timestamp-301}),false);
  assert.equal(await x.handler.joined(x.event),true);
  assert.equal(await x.handler.joined(x.event),false);
  assert.equal(await x.handler.joined({...x.event,timestamp:x.event.timestamp+1}),false);
  assert.deepEqual(x.sends,[[group,'privacy notice']]);
  assert.deepEqual(x.counts(),[1,1]);
  assert.equal(x.handler.departed({...x.event,type:'remove',timestamp:x.event.timestamp+1,recipientIds:[other]}),false);
  assert.equal(x.handler.departed({...x.event,type:'remove',timestamp:x.event.timestamp+1}),true);
  assert.deepEqual(x.clears,[group]);
  assert.equal(await x.handler.joined({...x.event,timestamp:x.event.timestamp+2}),true);
});

test('not-ready and unauthorized refuse; failed sends do not retry or leave maintenance admitted', async () => {
  for (const options of [{ready:()=>false},{authorized:()=>false},{enter:()=>false}]) {
    const x=make(options); assert.equal(await x.handler.joined(x.event),false); assert.deepEqual(x.sends,[]);
  }
  let sends=0; const x=make({send:async()=>{sends++; throw Error('ambiguous');}});
  assert.equal(await x.handler.joined(x.event),false);
  assert.equal(await x.handler.joined(x.event),false);
  assert.equal(sends,1); assert.deepEqual(x.counts(),[1,1]);
});
