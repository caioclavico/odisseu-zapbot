'use strict';
// Contabo-only launcher. No session or WhatsApp transport until root has
// independently fenced the old source, signed a fresh witness and released
// the exact holder. Never generates a witness or a release marker.
const fs = require('node:fs');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const PIN_FIELDS = ['scope','endpoint','host-id','host-boot-id','storage-id','topology-sha256','source-fence-sha256','import-proof-sha256','claim-sha256','instance-id','lease-id','generation','writer-container-id','peer-container-id','pokemon-db-id','platform-db-id'];
const VAR_FIELDS = ['sequence','issued-at-ms','expires-at-ms','pokemon-db-basis','platform-db-basis'];
const HEX = /^[0-9a-f]{64}$/;
const SAFE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/;
const POS = /^[1-9][0-9]{0,18}$/;
function need(ok) { if (!ok) throw new Error('contabo_node_admission_refused'); }
function readRoot(path, max) {
  need(fs.realpathSync(path) === path);
  const fd = fs.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const s = fs.fstatSync(fd);
    need(s.isFile() && s.uid === 0 && s.nlink === 1 && (s.mode & 0o022) === 0 && s.size > 0 && s.size <= max);
    const b = Buffer.alloc(s.size + 1);
    need(fs.readSync(fd, b, 0, b.length, 0) === s.size);
    return b.subarray(0, s.size);
  } finally { fs.closeSync(fd); }
}
// The controller publishes frame.edn by atomic rename of an immutable file.
// An already-open replaced inode can legitimately have zero links. Never use
// its bytes; only a distinct, currently linked immutable frame can be retried.
// All non-witness readers retain the original strict single-link policy.
function readWitness(path, max = 8192) {
  function immutable(s) {
    return s.isFile() && s.uid === 0 && (s.mode & 0o7777) === 0o444 && s.size > 0 && s.size <= max;
  }
  function same(a, b) { return a.dev === b.dev && a.ino === b.ino; }
  // Only a proven concurrent retirement of a valid immutable inode may retry.
  // Never return retired bytes, extend a lease, or retry a missing/unsafe path.
  // Hold retired descriptors until completion to prevent inode-number reuse.
  const retiredFds = [];
  try {
    for (let attempt = 0; attempt < 8; attempt++) {
      try { need(fs.realpathSync(path) === path); }
      catch (e) { if (retiredFds.length) need(false); throw e; }
      let fd;
      try { fd = fs.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW); }
      catch (e) { if (e.code === 'ENOENT' || retiredFds.length) need(false); throw e; }
      let keep = false;
      try {
        const before = fs.fstatSync(fd);
        need(immutable(before) && (before.nlink === 0 || before.nlink === 1));
        let bytes = null;
        if (before.nlink === 1) {
          bytes = Buffer.alloc(before.size + 1);
          need(fs.readSync(fd, bytes, 0, bytes.length, 0) === before.size);
        }
        const after = fs.fstatSync(fd);
        need(immutable(after) && same(before, after) && before.size === after.size && before.mtimeMs === after.mtimeMs && (after.nlink === 0 || after.nlink === 1));
        const current = fs.lstatSync(path);
        need(immutable(current) && (current.nlink === 0 || current.nlink === 1));
        if (before.nlink === 1 && after.nlink === 1 && current.nlink === 1 && same(after, current)) {
          need(current.size === after.size && current.mtimeMs === after.mtimeMs);
          return bytes.subarray(0, before.size);
        }
        // Linux lstat can return a regular, immutable old inode with nlink=0
        // while the publisher atomically replaces the pathname. Confirm the
        // opened inode retired. A missing path or invalid metadata still fences.
        const retired = fs.fstatSync(fd);
        need(immutable(retired) && same(after, retired) && retired.nlink === 0 && retired.size === before.size && retired.mtimeMs === before.mtimeMs);
        need(!same(after, current) || current.nlink === 0);
        retiredFds.push(fd); keep = true;
      } catch (e) {
        if (e.code === 'ENOENT') need(false);
        throw e;
      } finally { if (!keep) fs.closeSync(fd); }
    }
    need(false);
  } finally { for (const fd of retiredFds) fs.closeSync(fd); }
}
function decode64(value, max) {
  const b = Buffer.from(value, 'base64');
  need(b.length > 0 && b.length <= max && b.toString('base64') === value);
  return b;
}
function parseFrame(raw, publicKey, now = Date.now()) {
  need(Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= 8192);
  const match = /^\{:payload "([A-Za-z0-9+/=]+)" :signature "([A-Za-z0-9+/=]+)"\}\n$/.exec(raw.toString('ascii'));
  need(match && Buffer.from(match[0], 'ascii').equals(raw));
  const payload = decode64(match[1], 4096), signature = decode64(match[2], 64);
  need(signature.length === 64 && crypto.verify(null, payload, publicKey, signature));
  const lines = payload.toString('ascii').split('\n');
  need(Buffer.from(lines.join('\n'), 'ascii').equals(payload));
  need(lines.shift() === 'ODISSEU-PHYSICAL-WITNESS-V1' && lines.pop() === '' && lines.length === PIN_FIELDS.length + VAR_FIELDS.length);
  const fields = {};
  for (const [index, key] of [...PIN_FIELDS, ...VAR_FIELDS].entries()) {
    need(lines[index].startsWith(key + '='));
    const v = lines[index].slice(key.length + 1);
    need((key === 'generation' || VAR_FIELDS.includes(key)) ? POS.test(v) : SAFE.test(v));
    fields[key] = v;
  }
  need(fields.scope === 'contabo-mtls' && fields.endpoint === '127.0.0.1:8998' && fields.generation === '1');
  for (const name of ['topology-sha256','source-fence-sha256','import-proof-sha256','claim-sha256','writer-container-id','peer-container-id']) need(HEX.test(fields[name]));
  need(fields['writer-container-id'] !== fields['peer-container-id'] && fields['pokemon-db-id'] !== fields['platform-db-id']);
  for (const name of VAR_FIELDS) need(BigInt(fields[name]) < 2n ** 63n);
  const issued = Number(fields['issued-at-ms']), expires = Number(fields['expires-at-ms']);
  need(Number.isSafeInteger(issued) && Number.isSafeInteger(expires) && issued <= now + 1000 && expires > now && expires > issued && expires - issued <= 20000);
  return { fields, digest: crypto.createHash('sha256').update(raw).digest('hex'), remaining: Math.min(20000, expires - now) };
}
class LeaseTracker {
  constructor() { this.current = null; this.deadline = 0; this.revoked = false; }
  accept(raw, key, now = Date.now(), mono = Number(process.hrtime.bigint()/1000000n)) {
    try {
      need(!this.revoked); const f = parseFrame(raw, key, now);
      if (this.current) {
        need(mono < this.deadline);
        const prev = this.current.fields;
        need(PIN_FIELDS.every(k => prev[k] === f.fields[k]));
        const seq = BigInt(f.fields.sequence), old = BigInt(prev.sequence);
        need(seq >= old && (seq !== old || f.digest === this.current.digest));
        need(BigInt(f.fields['pokemon-db-basis']) >= BigInt(prev['pokemon-db-basis']) && BigInt(f.fields['platform-db-basis']) >= BigInt(prev['platform-db-basis']));
        if (seq === old) return this.current;
        need(BigInt(f.fields['issued-at-ms']) >= BigInt(prev['issued-at-ms']));
      }
      this.current = f; this.deadline = mono + f.remaining; return f;
    } catch (e) { this.revoked = true; throw e; }
  }
}
function releaseMatches(raw, f) {
  const r = JSON.parse(raw.toString('utf8'));
  need(r && Object.keys(r).sort().join(',') === 'claimSha256,releaseAuthority,topologySha256' && r.releaseAuthority === true);
  need(r.claimSha256 === f.fields['claim-sha256'] && r.topologySha256 === f.fields['topology-sha256']);
}
const AI_FILES = Object.freeze({GEMINI_API_KEY:'/run/secrets/gemini_api_key',GROQ_API_KEY:'/run/secrets/groq_api_key',TMDB_API_KEY:'/run/secrets/tmdb_api_key',SPOTIFY_CLIENT_ID:'/run/secrets/spotify_client_id',SPOTIFY_CLIENT_SECRET:'/run/secrets/spotify_client_secret',ODISSEU_TELEMETRY_HMAC_KEY:'/run/secrets/telemetry_hmac_key',ODISSEU_DASHBOARD_ADMIN_TOKEN:'/run/secrets/dashboard_admin_token'});
function aiProviderSecrets(env, reader=readRoot) {
  need(Object.keys(AI_FILES).every(k => !(k in env)));
  const configured=Object.keys(AI_FILES).filter(k=>Object.hasOwn(env,k+'_FILE'));
  need(configured.includes('SPOTIFY_CLIENT_ID')===configured.includes('SPOTIFY_CLIENT_SECRET'));
  need(configured.includes('ODISSEU_TELEMETRY_HMAC_KEY')===configured.includes('ODISSEU_DASHBOARD_ADMIN_TOKEN'));
  if(configured.includes('ODISSEU_TELEMETRY_HMAC_KEY')){
    need(env.ODISSEU_TELEMETRY_ENABLED==='true' && env.ODISSEU_DASHBOARD_ENABLED==='true' && env.ODISSEU_DASHBOARD_ADMIN_ONLY==='true' && env.ODISSEU_TELEMETRY_FILE==='/app/data/dashboard-telemetry/aggregates.json');
  } else need(env.ODISSEU_TELEMETRY_ENABLED!=='true' && env.ODISSEU_DASHBOARD_ENABLED!=='true');
  const result={};
  for (const k of configured) {
    need(env[k+'_FILE']===AI_FILES[k]);
    const v=reader(AI_FILES[k],257).toString('ascii').trim();
    need(/^[A-Za-z0-9_.~+\/=-]{20,256}$/.test(v)); result[k]=v;
    if(k==='ODISSEU_TELEMETRY_HMAC_KEY'||k==='ODISSEU_DASHBOARD_ADMIN_TOKEN')need(HEX.test(v));
  }
  if(configured.includes('ODISSEU_TELEMETRY_HMAC_KEY'))need(result.ODISSEU_TELEMETRY_HMAC_KEY!==result.ODISSEU_DASHBOARD_ADMIN_TOKEN);
  return result;
}
function validateEnvironment(env) {
  need(Object.keys(AI_FILES).every(k=>!(k in env)));
  const aiPaths=Object.keys(AI_FILES).filter(k=>Object.hasOwn(env,k+'_FILE'));
  need(aiPaths.every(k=>env[k+'_FILE']===AI_FILES[k]) && aiPaths.includes('SPOTIFY_CLIENT_ID')===aiPaths.includes('SPOTIFY_CLIENT_SECRET'));
  need(aiPaths.includes('ODISSEU_TELEMETRY_HMAC_KEY')===aiPaths.includes('ODISSEU_DASHBOARD_ADMIN_TOKEN'));
  if(aiPaths.includes('ODISSEU_TELEMETRY_HMAC_KEY'))need(env.ODISSEU_TELEMETRY_ENABLED==='true' && env.ODISSEU_DASHBOARD_ENABLED==='true' && env.ODISSEU_DASHBOARD_ADMIN_ONLY==='true' && env.ODISSEU_TELEMETRY_FILE==='/app/data/dashboard-telemetry/aggregates.json');
  else need(env.ODISSEU_TELEMETRY_ENABLED!=='true' && env.ODISSEU_DASHBOARD_ENABLED!=='true');
  need(env.WHATSAPP_TRANSPORT === 'disabled' && env.APP_ENV === 'production' && env.POKEMON_ADAPTER === 'jvm' && env.PLATFORM_ADAPTER === 'datomic');
  need(env.POKEMON_JVM_URL === 'http://odisseu-a6-jvm:18090' && env.PLATFORM_JVM_URL === env.POKEMON_JVM_URL);
  need(env.WWEBJS_DATA_PATH === '/app/.wwebjs_auth_a6_cutover' && env.WWEBJS_CLIENT_ID === 'core');
  need(env.ALLOW_ALL_GROUPS === 'true' && env.STAGING_ALLOW_QR === '0' && env.STAGING_BOOTSTRAP_GROUP === '0' && env.RELEASE_ANNOUNCER_ENABLED === 'false');
  need(env.HOME === '/tmp' && env.XDG_CACHE_HOME === '/tmp/odisseu-cache' && env.XDG_CONFIG_HOME === '/tmp/odisseu-config');
}
async function main() {
  // Only the supervised child enables the transport after the exact release.
  validateEnvironment(process.env);
  const key = crypto.createPublicKey({key: readRoot('/witness/public.der',128),format:'der',type:'spki'});
  need(key.asymmetricKeyType === 'ed25519');
  const tracker = new LeaseTracker(); let child = null, stopping = false, admissionPhase = 'WITNESS_READ';
  const stop = () => {
    if (stopping) return; stopping = true;
    if (!child) return process.exit(2);
    child.kill('SIGTERM'); setTimeout(() => { if (child.exitCode === null) child.kill('SIGKILL'); }, 5000);
  };
  process.on('SIGTERM', stop); process.on('SIGINT', stop);
  while (!stopping) {
    try {
      admissionPhase = 'WITNESS_READ';
      let raw, release;
      try { raw = readWitness('/witness/frame.edn'); } catch (e) { if (e.code === 'ENOENT' && !tracker.current) { await new Promise(r=>setTimeout(r,150)); continue; } throw e; }
      admissionPhase = 'WITNESS_VERIFY';
      const f = tracker.accept(raw,key);
      admissionPhase = 'RELEASE_VERIFY';
      try { release = readRoot('/node-release/release.json',1024); } catch (e) { if (e.code === 'ENOENT' && !child) { await new Promise(r=>setTimeout(r,150)); continue; } throw e; }
      releaseMatches(release,f);
      if (!child) {
        admissionPhase = 'CHILD_START';
        // Reuse the source LocalAuth client ID; never create a replacement
        // profile or start with a missing copied session.
        const profile='/app/.wwebjs_auth_a6_cutover/session-core';
        const profileStat=fs.lstatSync(profile);
        need(profileStat.isDirectory() && !profileStat.isSymbolicLink() && fs.realpathSync(profile)===profile);
        const token=readRoot('/run/secrets/bridge_http_token',128).toString('ascii').trim(); need(HEX.test(token));
        const aiSecrets=aiProviderSecrets(process.env);
        child=spawn(process.execPath,['/app/target/main.js'],{stdio:'inherit',env:{...process.env,...aiSecrets,WHATSAPP_TRANSPORT:'enabled',POKEMON_JVM_TOKEN:token,PLATFORM_JVM_TOKEN:token}});
        child.once('error',()=>{ console.error('CONTABO_NODE_CHILD_ERROR'); process.exit(2); }); child.once('exit',()=>{ console.error('CONTABO_NODE_CHILD_EXIT'); process.exit(2); });
      }
    } catch (_) { console.error('CONTABO_NODE_FENCE_PHASE_' + admissionPhase); console.error('CONTABO_NODE_FENCED'); stop(); break; }
    await new Promise(r=>setTimeout(r,150));
  }
}
if (require.main === module) main().catch(()=>{ console.error('CONTABO_NODE_REFUSED'); process.exit(2); });
module.exports={readWitness,parseFrame,LeaseTracker,releaseMatches,validateEnvironment,aiProviderSecrets,PIN_FIELDS,VAR_FIELDS};
