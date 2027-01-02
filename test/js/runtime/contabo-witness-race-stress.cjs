'use strict';
// Actual Linux metadata stress, only synthetic files in a disposable directory.
// No app launcher, secrets, external services, sessions, or network access.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const {Worker} = require('node:worker_threads');
const {readWitness} = require('../../../src/js/runtime/contabo-supervised-node.cjs');
assert.equal(process.platform, 'linux');
assert.equal(process.getuid(), 0);
const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'odisseu-race-stress-')));
const frame = path.join(dir, 'frame.edn');
fs.writeFileSync(frame, Buffer.alloc(1024, 65), {mode: 0o444});
const control = new SharedArrayBuffer(4);
const state = new Int32Array(control);
const worker = new Worker(`
  const fs = require('node:fs');
  const {workerData,parentPort} = require('node:worker_threads');
  const {dir, frame, control} = workerData;
  const state = new Int32Array(control);
  let renames = 0;
  while (!Atomics.load(state,0)) {
    const next = dir + '/next';
    fs.writeFileSync(next, Buffer.alloc(1024,65+renames%20),{mode:0o444,flag:'wx'});
    fs.renameSync(next,frame);
    renames++;
    Atomics.wait(state,0,0,1);
  }
  parentPort.postMessage(renames);
`,{eval:true,workerData:{dir,frame,control}});
const original = fs.lstatSync;
let zeroLinkSnapshots=0, reads=0, failure;
fs.lstatSync = function(name,...args) {
  const st = original.call(fs,name,...args);
  if (name===frame && st.nlink===0) zeroLinkSnapshots++;
  return st;
};
try {
  const end=process.hrtime.bigint()+12_000_000_000n;
  while(process.hrtime.bigint()<end){
    const value=readWitness(frame);
    assert.equal(value.length,1024);
    // Fixed-byte synthetic publications must never be torn.
    assert.ok(value[0]>=65 && value[0]<85 && value.every(b=>b===value[0]));
    reads++;
  }
} catch (e) { failure=e; } finally {
  fs.lstatSync=original;
  Atomics.store(state,0,1); Atomics.notify(state,0);
}
worker.on('message', renames => {
  try {
    if (failure) throw failure;
    assert.ok(reads>=10000 && renames>=100, 'insufficient concurrent stress');
    console.log('ACTUAL_LINUX_WITNESS_RENAME_STRESS_PASS',JSON.stringify({reads,renames,zeroLinkSnapshots}));
  } finally { fs.rmSync(dir,{recursive:true,force:true}); }
});
