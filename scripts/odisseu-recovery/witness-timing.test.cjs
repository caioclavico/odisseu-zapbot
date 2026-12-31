'use strict';
// Tests the exact corrected 0.24.5 supervisor bytes, not this worktree's older copy.
const test=require('node:test'), assert=require('node:assert/strict'), crypto=require('node:crypto'), fs=require('node:fs');
const source=process.env.ODISSEU_EXACT_CORRECTED_SUPERVISOR;
assert.ok(source,'explicit path to reviewed supervisor required');
assert.equal(crypto.createHash('sha256').update(fs.readFileSync(source)).digest('hex'),'d2c1c4d4819758fa5e9d6aa16df0ca78806b826cadf3d6e001b3b063888151e5');
const {LeaseTracker,PIN_FIELDS,VAR_FIELDS}=require(source);
const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');
const now=1798720000000, mono=500000;
const pins=Object.fromEntries(PIN_FIELDS.map(k=>[k,'a'.repeat(64)]));
Object.assign(pins,{scope:'contabo-mtls',endpoint:'127.0.0.1:8998',generation:'1','writer-container-id':'b'.repeat(64),'peer-container-id':'c'.repeat(64),'pokemon-db-id':'odisseu-rehearsal-core-fixture','platform-db-id':'odisseu-rehearsal-platform-fixture'});
function frame(seq,issued,ttl=19000){
 const all={...pins,sequence:String(seq),'issued-at-ms':String(issued),'expires-at-ms':String(issued+ttl),'pokemon-db-basis':'100','platform-db-basis':'200'};
 const p=Buffer.from('ODISSEU-PHYSICAL-WITNESS-V1\n'+[...PIN_FIELDS,...VAR_FIELDS].map(k=>k+'='+all[k]+'\n').join(''));
 return Buffer.from('{:payload "'+p.toString('base64')+'" :signature "'+crypto.sign(null,p,privateKey).toString('base64')+'"}\n');
}
test('19s witness permits successive 9897ms cycles plus 1s controller sleep',()=>{
 const t=new LeaseTracker();
 const gap=9897+1000;
 for(let seq=1;seq<=8;seq++){
  const issued=now+(seq-1)*gap;
  assert.equal(t.accept(frame(seq,issued),publicKey,issued+150,mono+(seq-1)*gap+150).fields.sequence,String(seq));
 }
 assert.equal(t.revoked,false);
});
test('near 17s renewal still inside 19s but wall expiry or prior monotonic deadline refuses',()=>{
 const t=new LeaseTracker();t.accept(frame(1,now),publicKey,now+100,mono+100);
 t.accept(frame(2,now+16900),publicKey,now+17000,mono+17000);assert.equal(t.revoked,false);
 assert.throws(()=>t.accept(frame(3,now+35900),publicKey,now+35900,mono+35900));assert.equal(t.revoked,true);
});
test('duplicate signed sequence cannot lengthen the deadline',()=>{
 const t=new LeaseTracker();const first=frame(1,now);t.accept(first,publicKey,now,mono);
 t.accept(first,publicKey,now+18000,mono+18000);assert.equal(t.deadline,mono+19000);
 assert.throws(()=>t.accept(frame(2,now+19000),publicKey,now+19000,mono+19000));
});
test('monotonic jump cannot be hidden by a newly valid wall-clock frame',()=>{
 const t=new LeaseTracker();t.accept(frame(1,now),publicKey,now,mono);
 assert.throws(()=>t.accept(frame(2,now+10000),publicKey,now+10000,mono+19000));
});
