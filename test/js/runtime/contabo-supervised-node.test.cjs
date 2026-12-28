'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {LeaseTracker,parseFrame,releaseMatches,validateEnvironment,PIN_FIELDS,VAR_FIELDS}=require('../../../src/js/runtime/contabo-supervised-node.cjs');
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
