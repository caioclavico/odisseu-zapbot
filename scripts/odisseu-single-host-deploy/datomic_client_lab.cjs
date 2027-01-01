'use strict';
// Actual public application HTTP clients, synthetic values only. Requires
// the same loopback namespace as the disposable Local bridge; no WA imports.
const assert=require('node:assert/strict');
const {createClient}=require('/app/src/js/adapters/http/pokemon-jvm-client.cjs');
const baseUrl='http://127.0.0.1:18090';
const token=process.env.POKEMON_JVM_TOKEN;
assert.equal(process.env.WHATSAPP_TRANSPORT,'disabled');
assert.equal(process.env.ODISSEU_DATOMIC_LAB_ONLY,'1');
assert.match(token,/^[0-9a-f]{64}$/);
const mode=process.argv[2];
let stage='config';
assert.ok(['initial','frozen','candidate','rollback','prior-only','candidate-readback'].includes(mode));
const c=createClient({baseUrl,token,timeoutMs:15000});
const bad=createClient({baseUrl,token:'fixture-wrong-token',timeoutMs:5000});
const identity=r=>({chatId:'single-host-lab-'+r+'-chat',playerId:'single-host-lab-'+r+'-player'});
const operationId=r=>'single-host-lab-'+r+'-kit';
const platformChat=r=>'single-host-lab-'+r+'-platform';
async function raw(path,method='GET',payload){
 const h={Authorization:'Bearer '+token,Accept:'application/json'};
 if(payload!==undefined)h['Content-Type']='application/json';
 const r=await fetch(baseUrl+path,{method,headers:h,body:payload===undefined?undefined:JSON.stringify(payload),redirect:'error',signal:AbortSignal.timeout(15000)});
 return {status:r.status,body:await r.json()};
}
async function verify(r){
 const who=identity(r);
 stage='verify-trainer';const trainer=await c.getTrainer(who);assert.ok(trainer);
 stage='verify-receipt';const receipt=await c.getOperation({operationId:operationId(r),...who});
 assert.equal(receipt['operation-id']??receipt.operationId,operationId(r));assert.equal(receipt.persisted,true);
 stage='verify-block';const block=await raw('/v1/platform/blocks?chatId='+encodeURIComponent(platformChat(r)));
 assert.equal(block.status,200);assert.equal(block.body.data.block.bot,true);
}
async function create(r){
 const who=identity(r);
 stage='trainer-first';assert.equal((await c.ensureTrainer(who)).created,true);
 stage='trainer-replay';assert.equal((await c.ensureTrainer(who)).created,false);
 const op={operationId:operationId(r),...who};
 stage='kit-first';assert.equal((await c.claimStarterKit(op)).duplicate,false);
 stage='kit-replay';assert.equal((await c.claimStarterKit(op)).duplicate,true);
 const body={chatId:platformChat(r),blocked:true,operationId:'single-host-lab-'+r+'-block'};
 stage='block-first';const first=await raw('/v1/platform/blocks/bot','POST',body);
 stage='block-replay';const replay=await raw('/v1/platform/blocks/bot','POST',body);
 assert.equal(first.status,200);assert.equal(first.body.data.duplicate,false);
 assert.equal(replay.status,200);assert.equal(replay.body.data.duplicate,true);
 await verify(r);
}
(async()=>{
 try{
  stage='bad-auth';await assert.rejects(bad.getTrainer(identity('prior')),e=>e.status===401);
  if(mode==='frozen'){
   stage='frozen-write';await assert.rejects(c.ensureTrainer(identity('denied')),e=>e.status===503);
   stage='frozen-read';await assert.rejects(c.getTrainer(identity('prior')),e=>e.status===503);
  } else if(mode==='initial')await create('prior');
  else if(mode==='candidate'){await verify('prior');await create('candidate');}
  else if(mode==='prior-only')await verify('prior');
  else {await verify('prior');await verify('candidate');}
  console.log('DATOMIC_REAL_APPLICATION_CLIENT_PASS '+mode);
 }finally{c.close();bad.close();}
})().catch(e=>{const code=typeof e.code==='string'&&/^[A-Z_]{2,40}$/.test(e.code)?e.code:'UNKNOWN';const status=Number.isInteger(e.status)&&e.status>=100&&e.status<=599?e.status:0;console.log('DATOMIC_REAL_APPLICATION_CLIENT_REFUSED '+mode+' '+stage+' '+code+' '+status);process.exitCode=2;});
