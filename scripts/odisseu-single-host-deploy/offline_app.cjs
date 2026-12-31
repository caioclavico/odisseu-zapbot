'use strict';
// Disposable deploy lab only. No WhatsApp package, browser, QR or credential.
// A fake transport is deliberately distinguishable from real WhatsApp READY.
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const {spawnSync} = require('node:child_process');
const profile = JSON.parse(fs.readFileSync(path.join(__dirname,'release.json'),'utf8'));
if (process.env.ODISSEU_LAB_ONLY !== '1' || process.env.WHATSAPP_TRANSPORT !== 'disabled') process.exit(2);
if (!['prior','candidate'].includes(profile.release)) process.exit(2);
const sessionDir = process.env.ODISSEU_LAB_TEST_SESSION_DIR || '/fixture-session';
if (sessionDir !== '/fixture-session' && !/^\/tmp\/odisseu-offline-app-lab-[A-Za-z0-9]+$/.test(sessionDir)) process.exit(2);
const session = path.join(sessionDir,'state.json');
if (!fs.existsSync(session)) fs.writeFileSync(session, JSON.stringify({synthetic:true,sequence:1}), {flag:'wx',mode:0o600});
const state = JSON.parse(fs.readFileSync(session,'utf8'));
if (state.synthetic !== true || state.sequence !== 1) process.exit(2);
let drained = false, probes = 0, activeWrites = 0, failedWrites = 0;
function sql(statement) {
  const r = spawnSync('psql',['-X','-At','-v','ON_ERROR_STOP=1','-c',statement],{encoding:'utf8',timeout:5000,env:process.env});
  if (r.status !== 0) throw new Error('fixture-db');
  return r.stdout.trim();
}
function response(res,status,body) {
  res.writeHead(status,{'Content-Type':'application/json'});
  res.end(JSON.stringify(body));
}
const server = http.createServer((req,res) => {
  if (req.method === 'GET' && req.url === '/status') return response(res,200,{drained,activeWrites,failedWrites,transport:'disabled',release:profile.release,sessionSynthetic:true});
  if (req.method === 'POST' && req.url === '/drain') {
    drained = true;
    return response(res,200,{drained,activeWrites,failedWrites});
  }
  if (req.method === 'GET' && req.url === '/health') {
    probes++;
    if (process.env.ODISSEU_LAB_HEALTH_FAIL === '1') return response(res,500,{status:'refused',transport:'disabled'});
    if (probes <= 2 || drained) return response(res,503,{status:'pending',transport:'disabled'});
    try {
      sql('SELECT count(*) FROM lab_events;');
      return response(res,200,{nodeReady:true,databaseReady:true,fixtureTransport:'SIMULATED_READY',whatsappTransport:'disabled',release:profile.release,sessionSynthetic:true});
    } catch (_) {return response(res,503,{status:'pending',transport:'disabled'});}
  }
  if (req.method === 'POST' && req.url === '/write') {
    if (drained) return response(res,503,{status:'drained'});
    activeWrites++;
    try {
      const value = profile.release === 'prior' ? 'prior' : 'candidate';
      sql("INSERT INTO lab_events(value) VALUES ('"+value+"');");
      return response(res,200,{status:'written',release:value});
    } catch (_) {failedWrites++; return response(res,503,{status:'denied'});}
    finally {activeWrites--;}
  }
  return response(res,404,{status:'not-found'});
});
const port=process.env.ODISSEU_LAB_TEST_PORT===undefined ? 3001 : Number(process.env.ODISSEU_LAB_TEST_PORT);
if (!Number.isSafeInteger(port) || port<0 || port>65535) process.exit(2);
server.listen(port,'127.0.0.1',()=>{if (port===0) process.stdout.write('OFFLINE_LAB_PORT '+server.address().port+'\n');});
process.on('SIGTERM',()=>server.close(()=>process.exit(0)));
