'use strict';

const fs = require('node:fs');
const crypto = require('node:crypto');
const ROOT_SCOPE_PROTOCOL = 'odisseu-contabo-announcement-scope-v2';
const MAX_SCOPE = 512000;
const { idempotencyKey, previewDigest, validPreviewApproval } = require('./release-announcer.cjs');
const { ReleaseAnnouncerRuntime } = require('./release-runtime.cjs');
const { createReleaseTransport } = require('./whatsapp-release-transport.cjs');
const { makeControl } = require('./release-announcer-control.cjs');
const path = require('node:path');
const {writeOnce} = require('./release-announcement-receipt.cjs');

function readIntent(path) {
  if (typeof path !== 'string' || !path.trim()) return null;
  try { return JSON.parse(fs.readFileSync(path, 'utf8')); }
  catch (_) { return null; }
}

function readSealedScope(file) {
  let fd;
  try {
    fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
    const s=fs.fstatSync(fd);
    if (!s.isFile() || s.uid!==process.getuid() || s.nlink!==1 || (s.mode&0o077) ||
        s.size<=0 || s.size>MAX_SCOPE) return null;
    // Never read unbounded data if the Node-owned file changes after fstat.
    const raw=Buffer.alloc(s.size+1); let n=0;
    while(n<raw.length) { const count=fs.readSync(fd,raw,n,raw.length-n,null); if(!count) break; n+=count; }
    const after=fs.fstatSync(fd);
    if (n!==s.size || after.size!==s.size || after.mtimeMs!==s.mtimeMs || after.ctimeMs!==s.ctimeMs) return null;
    return JSON.parse(raw.subarray(0,n).toString('utf8'));
  } catch { return null; }
  finally { if(fd!==undefined)fs.closeSync(fd); }
}
const isGroup=id=>typeof id==='string' && /^\d{5,24}(?:-\d{5,24})?@g\.us$/.test(id);
const exactFields=(value,fields)=>value!==null && typeof value==='object' && !Array.isArray(value)
  && Object.keys(value).length===fields.length && fields.every(field=>Object.hasOwn(value,field));
const sha256=raw=>crypto.createHash('sha256').update(raw).digest('hex');
function rootPublicKey(spki) {
  // The key is an independently enrolled public SPKI from trusted runtime
  // config. An intent file can neither supply its own key nor select a mode.
  if(typeof spki!=='string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(spki) || spki.length>256) return null;
  try {
    const bytes=Buffer.from(spki,'base64');
    if(bytes.toString('base64')!==spki) return null;
    const key=crypto.createPublicKey({format:'der',type:'spki',key:bytes});
    return key.asymmetricKeyType==='ed25519' ? key : null;
  } catch { return null; }
}
function strictBase64url(value,maxBytes) {
  if(typeof value!=='string' || value.length>Math.ceil(maxBytes*4/3) || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const decoded=Buffer.from(value,'base64url');
  return decoded.length<=maxBytes && decoded.toString('base64url')===value ? decoded : null;
}
function verifyRootScope(envelope,key,windowId,imageSha) {
  if(!key || !/^[a-f0-9]{48}$/.test(windowId||'') || !/^[a-f0-9]{40}$/.test(imageSha||'') ||
      !exactFields(envelope,['protocol','payload','signature']) || envelope.protocol!==ROOT_SCOPE_PROTOCOL) return null;
  const payload=strictBase64url(envelope.payload,MAX_SCOPE);
  const signature=strictBase64url(envelope.signature,64);
  if(!payload || !signature || signature.length!==64 ||
      !crypto.verify(null,Buffer.concat([Buffer.from(ROOT_SCOPE_PROTOCOL+'\n'),payload]),key,signature)) return null;
  try {
    const scope=JSON.parse(payload.toString('utf8'));
    if(!exactFields(scope,['mode','windowId','imageSha','approvedGroupIds','confirmation','fingerprint']) ||
       scope.mode!=='resolve-active-groups-v1' || scope.windowId!==windowId || scope.imageSha!==imageSha) return null;
    const ids=scope.approvedGroupIds,c=scope.confirmation,release=c?.release;
    if(!Array.isArray(ids) || !ids.length || ids.length>300 || new Set(ids).size!==ids.length ||
       !ids.every(isGroup) || ids.join(',')!==[...ids].sort().join(',') ||
       c?.chatId!=='all-active-groups' || !validIntent(c) || !validPreviewApproval(c) ||
       !exactFields(release,['version','approvedText','contentHash']) ||
       !/^\d+\.\d+\.\d+$/.test(release.version) || typeof release.approvedText!=='string' ||
       !release.approvedText.trim() || Buffer.byteLength(release.approvedText,'utf8')>4096 ||
       /[\x00-\x09\x0b-\x1f\x7f]/.test(release.approvedText) || release.contentHash!==sha256(release.approvedText)) return null;
    const fingerprint=sha256(JSON.stringify([windowId,imageSha,c.approval.previewDigest,ids]));
    if(scope.fingerprint!==fingerprint) return null;
    return {scope,digest:sha256(payload)};
  } catch { return null; }
}
function freezeBatch(file, scope, groups, authenticatedScopeSha = null) {
  const f=scope.fingerprint;
  if (!/^[a-f0-9]{64}$/.test(f)) return null;
  const cache=path.join(path.dirname(file),'.announcement-groups-'+f+'.json');
  const confirmation=scope.confirmation;
  const hasExactText=confirmation?.release && Object.hasOwn(confirmation.release,'approvedText');
  const allowed=scope.approvedGroupIds;
  if ((hasExactText || allowed!==undefined) &&
      (!Array.isArray(allowed) || !allowed.length || allowed.length>300 ||
       new Set(allowed).size!==allowed.length || !allowed.every(isGroup))) return null;
  const allow=allowed && new Set(allowed);
  const ids=[...new Set(groups)].filter(id=>isGroup(id) && (!allow || allow.has(id))).sort();
  if (!ids.length || ids.length>300) return null;
  const intents=ids.map(chatId=>{
    const i={...confirmation,chatId};
    i.approval={...i.approval,previewDigest:previewDigest(i)};
    return i;
  });
  const result=writeOnce(cache,{fingerprint:f,intents,...(authenticatedScopeSha ? {scopeSha256:authenticatedScopeSha} : {})},f);
  if (!['announcement-queued','announcement-already-queued'].includes(result.status)) return null;
  const stored=readSealedScope(cache);
  return stored?.fingerprint===f && (!authenticatedScopeSha || stored.scopeSha256===authenticatedScopeSha) && Array.isArray(stored.intents) && stored.intents.every(i=>
    i.approval?.messageId===confirmation.approval.messageId &&
    JSON.stringify(i.release)===JSON.stringify(confirmation.release) &&
    (!allow || allow.has(i.chatId))) ? stored : null;
}

function validIntent(intent) {
  const release = intent?.release;
  return intent?.status === 'confirmed' && intent.rollbackComplete === true &&
    Boolean(release && typeof release.version === 'string' && release.version.trim() &&
      typeof release.contentHash === 'string' && release.contentHash.trim() &&
      (Object.hasOwn(release,'approvedText') ||
        (Array.isArray(release.highlights) && release.highlights.every(x => typeof x === 'string')))) &&
    intent.deployedVersion === release.version && intent.confirmedVersion === release.version;
}

function createReleaseBootstrap({
  enabled = false, runningVersion = require('../../package.json').version, intentPath = '', controlPath = '', pilotChatId = '', isChatAuthorized = () => false, allowGroupBatch = false, activeGroupIds = async () => null,
  recipientAllowsAnnouncements = () => true,
  authority = process.env.RELEASE_ANNOUNCEMENT_AUTHORITY || 'disabled',
  rootScopePublicKeySpki = process.env.RELEASE_ANNOUNCEMENT_ROOT_SPKI,
  expectedWindow = process.env.RELEASE_ANNOUNCEMENT_WINDOW_ID,
  expectedImageSha = process.env.RELEASE_ANNOUNCEMENT_IMAGE_SHA,
  client, platform, checkJvmHealth = async () => false, isWhatsAppReady = () => false,
  isNodeHealthy = () => true, workerId = `release-node-${process.pid}`,
  logger = () => {}
} = {}) {
  const resolvedControlPath = controlPath || process.env.RELEASE_ANNOUNCEMENT_CONTROL_PATH ||
    path.join(path.dirname(intentPath || '/app/data/release-announcement-intent.json'), 'release-announcer-control.json');
  const publicationControl = makeControl(resolvedControlPath);
  const recipientPermits = id => {
    try { return recipientAllowsAnnouncements(id) === true; }
    catch (_) { return false; }
  };
  const runtime = new ReleaseAnnouncerRuntime({ enabled, pilotChatId, isChatAuthorized,
    recipientPermits, publicationControl, logger });
  const localAuthority = authority==='root-v2' ? rootPublicKey(rootScopePublicKeySpki) : null;
  const authorizedMode = authority==='legacy-v1' || (authority==='root-v2' && !!localAuthority);
  const transport = enabled && authorizedMode && client && platform
    ? createReleaseTransport({ client, platform, logger })
    : null;
  let inFlight = null;
  let polling = null;

  async function onWhatsAppReady() {
    if (!enabled || !authorizedMode) return { status: 'disabled' };
    if (inFlight) return inFlight;
    inFlight = (async () => {
      let controlStatus;
      try { controlStatus = publicationControl.status(); }
      catch (error) {
        logger({ event: 'release_publication_control_unavailable', code: error.code || 'control_error' });
        return { status: 'control-unavailable' };
      }
      if (controlStatus.state !== 'open') return { status: 'suspended' };
      let envelope,scopeDigest=null;
      let groups;
      if (authority==='root-v2') {
        // In V2, even a well-formed legacy pilot or batch is inadmissible.
        // Only a root signature over the exact private scope can authorize it.
        const raw=readSealedScope(intentPath);
        if(!raw && !fs.existsSync(intentPath)) return {status:'no-release-intent'};
        const verified=verifyRootScope(raw,localAuthority,expectedWindow,expectedImageSha);
        if(!verified || !allowGroupBatch) return {status:'invalid-group-scope'};
        envelope=verified.scope;scopeDigest=verified.digest;
      } else {
        envelope=readIntent(intentPath);
        if (!envelope) return { status:'no-release-intent' };
        // Legacy full-window membership mode and unbound local pilots are
        // separate explicit enrollments. Never treat a plain legacy payload
        // as authorization for a configured release-window operation.
        if((expectedWindow || expectedImageSha) && envelope.mode!=='resolve-active-groups-v1')
          return {status:'invalid-group-scope'};
      }
      if (envelope.mode==='resolve-active-groups-v1') {
        if(authority==='legacy-v1') envelope=readSealedScope(intentPath);
        const c=envelope?.confirmation;
        if (!allowGroupBatch || envelope?.mode!=='resolve-active-groups-v1' ||
            typeof expectedWindow!=='string' || !expectedWindow || !/^[0-9a-f]{40}$/.test(expectedImageSha || '') ||
            envelope?.windowId!==expectedWindow || envelope?.imageSha!==expectedImageSha ||
            c?.chatId!=='all-active-groups' || !validIntent(c) || !validPreviewApproval(c))
          return {status:'invalid-group-scope'};
        if (String(c.release.version).replace(/^v/,'')!==String(runningVersion).replace(/^v/,''))
          return {status:'running-version-mismatch'};
        if (!isWhatsAppReady() || !isNodeHealthy() || !(await checkJvmHealth()))
          return {status:'not-ready'};
        groups=await activeGroupIds();
        if (!Array.isArray(groups)) return {status:'group-membership-unavailable'};
        envelope=freezeBatch(intentPath,envelope,groups,scopeDigest);
        if (!envelope) return {status:'group-membership-unavailable'};
      }
      if (!Object.hasOwn(envelope, 'intents')) return publish(envelope, runtime, pilotChatId, isChatAuthorized);
      if (!allowGroupBatch || !Array.isArray(envelope.intents) || !envelope.intents.length ||
          envelope.intents.length > 300 || !envelope.intents.every(x => validIntent(x) && validPreviewApproval(x) &&
            typeof x.chatId === 'string' && /^\d{5,24}(?:-\d{5,24})?@g\.us$/.test(x.chatId)) ||
          new Set(envelope.intents.map(x => x.chatId)).size !== envelope.intents.length ||
          new Set(envelope.intents.map(x => JSON.stringify(x.release))).size !== 1 ||
          new Set(envelope.intents.map(x => x.approval.messageId)).size !== 1)
        return { status: 'invalid-group-batch' };
      if (!isWhatsAppReady()) return { status: 'not-ready' };
      groups ??= await activeGroupIds();
      if (!Array.isArray(groups)) return { status: 'group-membership-unavailable' };
      const active = new Set(groups);
      let completed = 0, attempted = 0;
      for (const entry of envelope.intents) {
        if (!active.has(entry.chatId)) continue;
        // A long or resumed batch may cross the 168h activity boundary or
        // the bot may leave a group. Re-read authenticated membership and
        // positive activity immediately before each individual dispatch.
        const fresh = await activeGroupIds();
        if (!Array.isArray(fresh)) break;
        if (!fresh.includes(entry.chatId)) continue;
        const permitted = id => id === entry.chatId && active.has(id) && fresh.includes(id);
        const target = new ReleaseAnnouncerRuntime({enabled, pilotChatId:entry.chatId,
          isChatAuthorized:permitted, recipientPermits, publicationControl, logger});
        const result = await publish(entry, target, entry.chatId, permitted);
        if (result.status === 'completed') completed++;
        if (['completed','failed','uncertain'].includes(result.status) && ++attempted >= 3) break;
        if (['suspended','not-ready','control-unavailable','running-version-mismatch'].includes(result.status)) break;
      }
      return { status:completed ? 'completed' : 'group-batch-checked', count:completed };
    })().catch(error => {
      logger({ event: 'release_announcer_error', code: error.code || 'announcement_error' });
      return { status: 'isolated-error' };
    }).finally(() => { inFlight = null; });
    return inFlight;
  }

  async function publish(intent, targetRuntime, allowedChatId, authorized) {
      if (!validIntent(intent)) return { status: 'invalid-release-intent' };
      const release = intent.release;
      if (release.announcementPolicy?.enabled === false) return { status: 'release-disabled' };
      if (release.version.replace(/^v/, '') !== String(runningVersion).replace(/^v/, '')) return { status: 'running-version-mismatch' };
      const chatId = String(intent.chatId || '');
      if (!chatId || chatId !== String(allowedChatId) || !authorized(chatId)) {
        return { status: 'group-not-authorized' };
      }
      if (!validPreviewApproval(intent)) return { status: 'approval-required' };
      if (!recipientPermits(chatId)) return { status: 'group-opted-out' };
      if (!client || !platform || !transport) return { status: 'delivery-unavailable' };

      let jvmHealthy = false;
      try { jvmHealthy = (await checkJvmHealth()) === true; } catch (_) {}
      const whatsappReady = isWhatsAppReady() === true;
      const nodeHealthy = isNodeHealthy() === true;
      if (!jvmHealthy || !whatsappReady || !nodeHealthy) return { status: 'not-ready' };

      const key = idempotencyKey({ version: release.version, contentHash: release.contentHash, chatId });
      let found;
      try { found = (await platform.getReleaseAnnouncement(key)).announcement; }
      catch (error) {
        logger({ event: 'release_store_unavailable', code: error.code || 'bridge_error' });
        return { status: 'not-ready' };
      }
      if (found?.status === 'completed') return { status: 'already-completed' };

      await transport.reconcileBuffered();
      // Re-read after ACK reconciliation. An uncertain send is never treated
      // as a failed attempt that grants permission to send the same key again.
      try { found = (await platform.getReleaseAnnouncement(key)).announcement; }
      catch (error) {
        logger({ event: 'release_store_unavailable', code: error.code || 'bridge_error' });
        return { status: 'not-ready' };
      }
      if (found?.status === 'completed') return { status: 'already-completed' };
      const foundStatus = String(found?.status || '').replace(/^:/, '');
      const sendStartedAt = found?.sendStartedAt ?? found?.['send-started-at'] ?? found?.send_started_at;
      const messageId = found?.messageId ?? found?.['message-id'] ?? found?.message_id;
      if (foundStatus === 'uncertain' || (foundStatus === 'claimed' && (sendStartedAt || messageId))) {
        return { status: 'uncertain-manual-review' };
      }
      const result = await targetRuntime.publishConfirmed({
        intent,
        gates: { jvmHealthy, nodeHealthy, whatsappReady, datomicAccessible: true,
          versionConfirmed: true, rollbackComplete: true },
        platform, transport, workerId, operationId: `release:${key}`
      });
      logger({ event: 'release_announcement_attempt', status: result.status });
      return result;
  }

  // A confirmação oficial pode chegar depois do evento READY.
  function startPolling(run, intervalMs = 60000) {
    if (!enabled || polling || typeof run !== 'function') return;
    polling = setInterval(() => {
      if (isWhatsAppReady()) run();
    }, intervalMs);
    polling.unref();
  }

  return { onWhatsAppReady, startPolling, transport, publicationControl };
}

module.exports = { createReleaseBootstrap, readIntent, validIntent };
