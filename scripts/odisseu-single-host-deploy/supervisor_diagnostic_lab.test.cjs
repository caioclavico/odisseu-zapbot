'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{spawnSync}=require('node:child_process');
const {record}=require('./supervisor_diagnostic_lab.cjs');
function fixture(fn){const d=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'odisseu-steady-diag-')));try{fn(d);}finally{fs.rmSync(d,{recursive:true,force:true});}}
test('actual child exit 2 persists a distinct sanitized child reason',()=>fixture(d=>{
  const script="require("+JSON.stringify(require.resolve('./supervisor_diagnostic_lab.cjs'))+").record(process.argv[1],'CHILD_EXIT','exit',{code:2});process.exit(2)";
  const result=spawnSync(process.execPath,['-e',script,d]);assert.equal(result.status,2);
  const value=JSON.parse(fs.readFileSync(path.join(d,'terminal.json')));assert.deepEqual(value,{scope:'synthetic-supervisor-diagnostic-v1',role:'node',phase:'CHILD_EXIT',reason:'exit',code:2,signal:null});
}));
test('same exit code with witness failure is distinguishable, no overwrite',()=>fixture(d=>{
  record(d,'WITNESS_VERIFY','expired',{code:2});
  const file=path.join(d,'terminal.json');
  assert.equal(JSON.parse(fs.readFileSync(file)).phase,'WITNESS_VERIFY');
  assert.throws(()=>record(d,'CHILD_EXIT','exit',{code:2}));
  assert.throws(()=>record(d,'WITNESS_READ','untrusted token=secret'));
  assert.equal(fs.statSync(file).mode&0o777,0o600);
}));
test('malformed reason and symlink cannot persist',()=>fixture(d=>{
  assert.throws(()=>record(d,'WITNESS_READ','anything'));
  assert.equal(fs.existsSync(path.join(d,'terminal.json')),false);
  fs.symlinkSync('/dev/null',path.join(d,'terminal.json'));
  assert.throws(()=>record(d,'CHILD_EXIT','exit',{code:2}));
}));
