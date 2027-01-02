'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {readWitness,LeaseTracker,parseFrame,releaseMatches,validateEnvironment,PIN_FIELDS,VAR_FIELDS}=require('../../../src/js/runtime/contabo-supervised-node.cjs');
const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');const now=1700000000000;
const pins=Object.fromEntries(PIN_FIELDS.map(k=>[k,'a'.repeat(64)]));Object.assign(pins,{scope:'contabo-mtls',endpoint:'127.0.0.1:8998',generation:'1','writer-container-id':'b'.repeat(64),'peer-container-id':'c'.repeat(64),'pokemon-db-id':'odisseu-rehearsal-core-fixture','platform-db-id':'odisseu-rehearsal-platform-fixture'});
function frame(seq=1,issued=now,extras={}){const f={...pins,sequence:String(seq),'issued-at-ms':String(issued),'expires-at-ms':String(issued+9000),'pokemon-db-basis':'100','platform-db-basis':'200',...extras};const p=Buffer.from('ODISSEU-PHYSICAL-WITNESS-V1\n'+[...PIN_FIELDS,...VAR_FIELDS].map(k=>`${k}=${f[k]}\n`).join(''));return Buffer.from(`{:payload "${p.toString('base64')}" :signature "${crypto.sign(null,p,privateKey).toString('base64')}"}\n`);}
test('signed fresh witness and matching separate root release',()=>{const proof=parseFrame(frame(),publicKey,now);releaseMatches(Buffer.from(JSON.stringify({claimSha256:pins['claim-sha256'],topologySha256:pins['topology-sha256'],releaseAuthority:true})),proof);assert.throws(()=>releaseMatches(Buffer.from(JSON.stringify({claimSha256:'x',topologySha256:pins['topology-sha256'],releaseAuthority:true})),proof));});
test('tampered or expired frame rejected',()=>{const f=frame();f[15]=f[15]===65?66:65;assert.throws(()=>parseFrame(f,publicKey,now));assert.throws(()=>parseFrame(frame(),publicKey,now+9000));});
test('lease refresh and permanent revocation on replay, expiry, or crossed pins',()=>{const t=new LeaseTracker();t.accept(frame(),publicKey,now,1000);t.accept(frame(2,now+1000),publicKey,now+1000,2000);assert.throws(()=>t.accept(frame(),publicKey,now+2000,3000));assert.throws(()=>t.accept(frame(3,now+3000),publicKey,now+3000,4000));const x=new LeaseTracker();x.accept(frame(),publicKey,now,1000);assert.throws(()=>x.accept(frame(2,now+100),publicKey,now+100,10001));const y=new LeaseTracker();y.accept(frame(),publicKey,now,1000);assert.throws(()=>y.accept(frame(2,now+100,{'claim-sha256':'d'.repeat(64)}),publicKey,now+100,1100));});

test('source profile, group-only policy and disabled transport are mandatory',()=>{
  const env={WHATSAPP_TRANSPORT:'disabled',APP_ENV:'production',POKEMON_ADAPTER:'jvm',PLATFORM_ADAPTER:'datomic',POKEMON_JVM_URL:'http://odisseu-a6-jvm:18090',PLATFORM_JVM_URL:'http://odisseu-a6-jvm:18090',WWEBJS_DATA_PATH:'/app/.wwebjs_auth_a6_cutover',WWEBJS_CLIENT_ID:'core',ALLOW_ALL_GROUPS:'true',STAGING_ALLOW_QR:'0',STAGING_BOOTSTRAP_GROUP:'0',RELEASE_ANNOUNCER_ENABLED:'false',HOME:'/tmp',XDG_CACHE_HOME:'/tmp/odisseu-cache',XDG_CONFIG_HOME:'/tmp/odisseu-config'};
  assert.doesNotThrow(()=>validateEnvironment(env));
  for (const [k,v] of Object.entries({WHATSAPP_TRANSPORT:'enabled',WWEBJS_CLIENT_ID:'staging',WWEBJS_DATA_PATH:'/app/.wwebjs_auth',ALLOW_ALL_GROUPS:'false',STAGING_ALLOW_QR:'1',STAGING_BOOTSTRAP_GROUP:'1',RELEASE_ANNOUNCER_ENABLED:'true',POKEMON_JVM_URL:'https://example.test',XDG_CACHE_HOME:'/app/cache'})) {
    assert.throws(()=>validateEnvironment({...env,[k]:v}),k);
  }
  assert.throws(()=>validateEnvironment({...env,WWEBJS_CLIENT_ID:undefined}));
});

// Exercise the actual OS rename/unlink race with real descriptors. On local
// non-root hosts only uid is substituted in the test; the mandatory Linux
// fixture explicitly runs as root and uses real metadata without substitution.
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
function witnessFixture(t, mutate, options={}) {
  const directory=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'odisseu-witness-race-'))),p=path.join(directory,'frame.edn'),next=path.join(directory,'next');
  t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
  fs.writeFileSync(p,frame(),{mode:0o444});fs.writeFileSync(next,options.next||frame(2,now+100),{mode:0o444});
  const fstat=fs.fstatSync,lstat=fs.lstatSync;let calls=0;
  if(process.env.ODISSEU_REAL_ROOT_WITNESS_RACE==='1') assert.equal(process.getuid(),0);
  const rootStat=s=>{if(process.getuid()!==0)s.uid=0;return s;};
  t.mock.method(fs,'fstatSync',fd=>{calls++;if(mutate)mutate({calls,fd,p,next,fstat});return rootStat(fstat(fd));});
  t.mock.method(fs,'lstatSync',(...args)=>rootStat(lstat(...args)));
  return {p,next};
}
test('actual atomic replacement between open and fstat discards zero-link signed old inode',t=>{
  let zeroObserved=false;
  const {p}=witnessFixture(t,({calls,fd,p,next,fstat})=>{if(calls===1){fs.renameSync(next,p);assert.equal(fstat(fd).nlink,0);zeroObserved=true;}});
  const tracker=new LeaseTracker();tracker.accept(frame(),publicKey,now,1000);
  const actual=readWitness(p);assert.ok(zeroObserved);assert.deepEqual(actual,frame(2,now+100));assert.equal(tracker.accept(actual,publicKey,now+100,1100).fields.sequence,'2');
  if(process.getuid()===0) console.log('ACTUAL_ROOT_ATOMIC_WITNESS_ZERO_LINK_REPLACEMENT_PASS');
});
test('replacement after first fstat still proves retired inode and reads current',t=>{
  const {p}=witnessFixture(t,({calls,p,next})=>{if(calls===2)fs.renameSync(next,p);});
  assert.deepEqual(readWitness(p),frame(2,now+100));
});
test('deletion after open is permanent refusal, never startup ENOENT',t=>{
  const {p}=witnessFixture(t,({calls,p})=>{if(calls===1)fs.unlinkSync(p);});assert.throws(()=>readWitness(p),/contabo_node_admission_refused/);
});
test('hardlink old inode refuses immediately',t=>{
  const {p}=witnessFixture(t,({calls,p,next})=>{if(calls===1){fs.unlinkSync(next);fs.linkSync(p,next);}});assert.throws(()=>readWitness(p));
});
test('replacement with malformed signed bytes is never accepted by tracker',t=>{
  const {p}=witnessFixture(t,({calls,p,next})=>{if(calls===1)fs.renameSync(next,p);},{next:Buffer.from('invalid')});
  const tracker=new LeaseTracker();tracker.accept(frame(),publicKey,now,1000);assert.throws(()=>tracker.accept(readWitness(p),publicKey,now+100,1100));assert.equal(tracker.revoked,true);
});
test('replacement cannot extend expired monotonic deadline',t=>{
  const {p}=witnessFixture(t,({calls,p,next})=>{if(calls===1)fs.renameSync(next,p);});const tracker=new LeaseTracker();tracker.accept(frame(),publicKey,now,1000);assert.throws(()=>tracker.accept(readWitness(p),publicKey,now+100,10000));assert.ok(tracker.revoked);
});
test('replacement with writable file refuses',t=>{
  const {p}=witnessFixture(t,({calls,p,next})=>{if(calls===1){fs.chmodSync(next,0o664);fs.renameSync(next,p);}});assert.throws(()=>readWitness(p));
});

test('two real atomic replacements return newest linked frame',t=>{
  const {p}=witnessFixture(t,({calls,p,next})=>{if(calls===1)fs.renameSync(next,p);if(calls===4){fs.writeFileSync(next,frame(3,now+200),{mode:0o444});fs.renameSync(next,p);}});assert.deepEqual(readWitness(p),frame(3,now+200));
});
test('continuous retirement exhausts the bounded retry and refuses',t=>{
  const {p}=witnessFixture(t,({calls,p,next})=>{if(calls%3===1){if(!fs.existsSync(next))fs.writeFileSync(next,frame(calls+2,now+100),{mode:0o444});fs.renameSync(next,p);}});assert.throws(()=>readWitness(p));
});
test('lstat zero-link snapshot from real rename retries fresh signed frame',t=>{
 const dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'odisseu-lstat-race-'))),p=path.join(dir,'frame.edn'),next=path.join(dir,'next');
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));fs.writeFileSync(p,frame(),{mode:0o444});fs.writeFileSync(next,frame(2,now+100),{mode:0o444});
 const old=fs.openSync(p,'r'),lstat=fs.lstatSync,fstat=fs.fstatSync; t.after(()=>fs.closeSync(old));let once=true;
 t.mock.method(fs,'fstatSync',fd=>{const st=fstat(fd);if(process.getuid()!==0)st.uid=0;return st;});
 t.mock.method(fs,'lstatSync', (...args)=>{if(args[0]===p&&once){once=false;fs.renameSync(next,p);const oldStat=fs.fstatSync(old);assert.equal(oldStat.nlink,0);if(process.getuid()!==0)oldStat.uid=0;return oldStat;}const st=lstat(...args);if(process.getuid()!==0)st.uid=0;return st;});
 assert.deepEqual(readWitness(p),frame(2,now+100));
});
test('replacement symlink refuses even if pointing to a valid signed frame',t=>{
  const {p}=witnessFixture(t,({calls,p,next})=>{if(calls===1){fs.unlinkSync(p);fs.symlinkSync(next,p);}});assert.throws(()=>readWitness(p));
});
test('replacement signed with crossed claim refuses permanently',t=>{
  const {p}=witnessFixture(t,({calls,p,next})=>{if(calls===1)fs.renameSync(next,p);},{next:frame(2,now+100,{'claim-sha256':'d'.repeat(64)})});const tracker=new LeaseTracker();tracker.accept(frame(),publicKey,now,1000);assert.throws(()=>tracker.accept(readWitness(p),publicKey,now+100,1100));assert.ok(tracker.revoked);
});
