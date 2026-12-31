'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {spawn,spawnSync}=require('node:child_process');
const http=require('node:http');
const {once}=require('node:events');
const source=path.resolve(__dirname,'offline_app.cjs');
const guard=path.resolve(__dirname,'no_whatsapp_guard.cjs');
function request(port,url,method='GET') {
  return new Promise((resolve,reject)=>{
    const q=http.request({host:'127.0.0.1',port,path:url,method,timeout:1000},r=>{
      let s='';r.on('data',x=>s+=x);r.on('end',()=>resolve([r.statusCode,JSON.parse(s)]));
    });q.on('error',reject);q.end();
  });
}
test('real HTTP pending/ready/drain with synthetic transport and fake psql',async()=>{
  const root=fs.mkdtempSync('/tmp/odisseu-offline-app-lab-');
  let child;
  try {
    fs.copyFileSync(source,path.join(root,'app.cjs'));fs.writeFileSync(path.join(root,'release.json'),'{"release":"candidate"}');
    fs.writeFileSync(path.join(root,'psql'),'#!/bin/sh\nexit 0\n',{mode:0o755});
    child=spawn(process.execPath,[path.join(root,'app.cjs')],{env:{PATH:root+':'+process.env.PATH,ODISSEU_LAB_ONLY:'1',WHATSAPP_TRANSPORT:'disabled',ODISSEU_LAB_TEST_SESSION_DIR:root,ODISSEU_LAB_TEST_PORT:'0'},stdio:['ignore','pipe','pipe']});
    const [b]=await once(child.stdout,'data');const m=/^OFFLINE_LAB_PORT (\d+)\n$/.exec(b.toString());assert.ok(m);const port=Number(m[1]);
    for(let i=0;i<2;i++)assert.equal((await request(port,'/health'))[0],503);
    const [status,h]=await request(port,'/health');assert.equal(status,200);assert.equal(h.whatsappTransport,'disabled');assert.equal(h.fixtureTransport,'SIMULATED_READY');
    assert.equal((await request(port,'/write','POST'))[0],200);
    assert.equal((await request(port,'/drain','POST'))[0],200);
    assert.equal((await request(port,'/write','POST'))[0],503);
    assert.equal(fs.readFileSync(path.join(root,'state.json'),'utf8'),'{"synthetic":true,"sequence":1}');
  } finally {
    if(child && child.exitCode===null){child.kill('SIGTERM');await once(child,'exit');}
    fs.rmSync(root,{recursive:true,force:true});
  }
});
test('actual preload guard refuses either WhatsApp constructor even with fake library',()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'odisseu-guard-lab-'));
  try {
    const lib=path.join(root,'node_modules','whatsapp-web.js');fs.mkdirSync(lib,{recursive:true});
    fs.writeFileSync(path.join(lib,'index.js'),'module.exports={Client:class {}, LocalAuth:class {}}');
    for(const c of ['Client','LocalAuth']){
      const script=path.join(root,'test.cjs');fs.writeFileSync(script,`const w=require('whatsapp-web.js'); new w.${c}();`);
      const r=spawnSync(process.execPath,['--require',guard,script],{env:{WHATSAPP_TRANSPORT:'disabled'},encoding:'utf8'});
      assert.equal(r.status,91);assert.match(r.stderr,/OFFLINE_SMOKE_WHATSAPP_CONSTRUCTOR_REFUSED/);
    }
    const script=path.join(root,'test.cjs');fs.writeFileSync(script,"require('whatsapp-web.js');");
    const ok=spawnSync(process.execPath,['--require',guard,script],{env:{WHATSAPP_TRANSPORT:'disabled'},encoding:'utf8'});
    assert.equal(ok.status,0);assert.match(ok.stdout,/OFFLINE_SMOKE_WHATSAPP_IMPORT_GUARDED/);
  } finally{fs.rmSync(root,{recursive:true,force:true});}
});
