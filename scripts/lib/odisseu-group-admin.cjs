'use strict';

function serial(wid) {
  if (typeof wid === 'string') return wid;
  if (typeof wid?._serialized === 'string') return wid._serialized;
  // WhatsApp may serialize a Wid as fields instead of a complete string.
  // Preserve the server namespace; digits alone do not prove equivalence.
  if (typeof wid?.user === 'string' && typeof wid?.server === 'string'
      && /^[0-9]+(?:-[0-9]+)?$/.test(wid.user)
      && /^(?:c\.us|lid|g\.us)$/.test(wid.server)) return `${wid.user}@${wid.server}`;
  return undefined;
}
const groupId = (id) => typeof id === 'string' && /^[0-9]+(?:-[0-9]+)?@g\.us$/.test(id);
const identity = (id) => typeof id === 'string' && /^[0-9]+@(?:lid|c\.us)$/.test(id);
const unavailable = 'unavailable';
const isAdmin = 'admin';
const notAdmin = 'not-admin';
const inconsistent = 'inconsistent-metadata';
const inFlight = new WeakMap();
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

async function bounded(fn, ms) {
  let timer;
  try {
    return await Promise.race([
      Promise.resolve().then(fn),
      new Promise(resolve => { timer = setTimeout(resolve, ms); }),
    ]);
  } catch (_) {
    return undefined;
  } finally {
    clearTimeout(timer);
  }
}

async function currentGroup(message, id) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const chat = await bounded(() => message.getChat(), 900);
    if (serial(chat?.id) === id && Array.isArray(chat.participants) && chat.participants.length > 0)
      return chat;
    if (attempt < 2) await pause(120);
  }
  return null;
}

function roleFor(participants, ids) {
  const matches = participants.filter(p => ids.has(serial(p?.id)));
  if (!matches.length) return null;
  const roles = new Set(matches.map(p => {
    if (p.isAdmin === true || p.isSuperAdmin === true) return isAdmin;
    return p.isAdmin === false && p.isSuperAdmin !== true
      && (p.isSuperAdmin === false || p.isSuperAdmin == null) ? notAdmin : unavailable;
  }));
  return roles.size === 1 ? roles.values().next().value : inconsistent;
}

async function verifiedAliases(client, id) {
  if (!identity(id) || typeof client?.getContactLidAndPhone !== 'function') return null;
  const matches = await bounded(() => client.getContactLidAndPhone([id]), 1500);
  if (!Array.isArray(matches) || matches.length !== 1) return null;
  const lid = serial(matches[0]?.lid), pn = serial(matches[0]?.pn);
  // Only the official mapping for this exact input. Do not guess by digits,
  // contact display name, prior admin record, or permission from another chat.
  if (!identity(lid) || !identity(pn) || !lid.endsWith('@lid') || !pn.endsWith('@c.us')
      || (id !== lid && id !== pn)) return null;
  return new Set([lid, pn]);
}

async function checkRole(chat, client, id) {
  if (!identity(id)) return unavailable;
  const current = roleFor(chat.participants, new Set([id]));
  if (current !== null) return current;
  const ids = await verifiedAliases(client, id);
  return ids ? (roleFor(chat.participants, ids) ?? unavailable) : unavailable;
}

// ClientInfo.wid deliberately picks PN before LID, but WhatsApp groups
// may address this very session by LID. A contact lookup for one's own
// account can be absent. Read both identities from the current authenticated
// page (the same accessor used by the pinned client's sendMessage).
async function currentSelfIds(client, cached) {
  const page = client?.pupPage;
  if (typeof page?.evaluate !== 'function') return null;
  const self = await bounded(() => page.evaluate(() => {
    const me = window.require('WAWebUserPrefsMeUser');
    const asWid = wid => wid == null ? null : {
      _serialized: wid._serialized, user: wid.user, server: wid.server,
    };
    return {pn: asWid(me.getMaybeMePnUser()), lid: asWid(me.getMaybeMeLidUser())};
  }), 900);
  if (!self || !Object.hasOwn(self, 'pn') || !Object.hasOwn(self, 'lid')) return null;
  const pn = serial(self.pn), lid = serial(self.lid);
  if ((self.pn != null && (!identity(pn) || !pn.endsWith('@c.us')))
      || (self.lid != null && (!identity(lid) || !lid.endsWith('@lid')))) return inconsistent;
  const ids = new Set([pn, lid].filter(identity));
  if (!ids.size) return null;
  // A different ID in the same namespace is a contradiction. When the
  // current authenticated page returns only the other namespace, the cached
  // ID is not evidence of a different session by itself. Never grant a role
  // using that cached ID without an exact, consistent official mapping.
  if (identity(cached) && !ids.has(cached)) {
    const namespace = cached.split('@')[1];
    if ([...ids].some(id => id.endsWith('@'+namespace))) return inconsistent;
    const mapped = await verifiedAliases(client, cached);
    if (mapped) return [...ids].every(id => mapped.has(id)) ? mapped : inconsistent;
  }
  return ids;
}

async function checkBotRole(chat, client, ownId) {
  const direct = identity(ownId) ? roleFor(chat.participants, new Set([ownId])) : null;
  // A current denial or contradiction is final; never reopen via aliases.
  if (direct === notAdmin || direct === inconsistent) return direct;
  const ids = await currentSelfIds(client, ownId);
  if (ids === inconsistent) return inconsistent;
  if (ids) {
    const role = roleFor(chat.participants, ids);
    if (role !== null) return role;
    // The authenticated page may expose only one of PN/LID. The absence
    // of the other is not a contradiction. Complete the pair exclusively
    // through the exact official contact mapping, and check the same group
    // snapshot again. A complete or contradictory self identity is final.
    if (ids.size !== 1) return unavailable;
    const aliases = await verifiedAliases(client, ids.values().next().value);
    return aliases ? (roleFor(chat.participants, aliases) ?? unavailable) : unavailable;
  }
  // Retain the existing exact ID/official contact-map behavior when the
  // page accessor is unavailable, rather than guessing any equivalence.
  return checkRole(chat, client, ownId);
}

// Uses the same refresh primitive that the installed WhatsApp client uses
// for group operations. No contact scan and no stale allow-list fallback.
async function refreshedGroup(client, id, independent = false, readSelfRole = true) {
  const page = client?.pupPage;
  if (typeof page?.evaluate !== 'function') return null;
  let pending = inFlight.get(client);
  if (!pending) {
    pending = new Map();
    inFlight.set(client, pending);
  }
  const key = readSelfRole ? id : id + ":actor-only";
  if (!independent && pending.has(key)) return pending.get(key);
  const request = bounded(() => page.evaluate(async (requested, inspectSelf) => {
    const model = await window.WWebJS.getChat(requested, {getAsModel: false});
    const actual = model?.id?._serialized;
    if (actual !== requested) return null;
    const refresh = await window.require('WAWebGroupQueryJob').queryAndUpdateGroupMetadataById({id: requested});
    if (refresh === false) return null;
    const fresh = await window.WWebJS.getChat(requested, {getAsModel: false});
    if (fresh?.id?._serialized !== requested) return null;
    const entries = fresh.groupMetadata?.participants?.serialize();
    if (!Array.isArray(entries)) return null;
    // WhatsApp's native GroupChat add operation itself checks iAmAdmin().
    // Read that boolean on this exact refreshed model, never another group;
    // unavailable or non-boolean data cannot authorize anything.
    let selfAdmin = null;
    try {
      const native = inspectSelf && typeof fresh.iAmAdmin === 'function' ? fresh.iAmAdmin() : null;
      if (typeof native === 'boolean') selfAdmin = native;
    } catch (_) {}
    // Return only identity and role for this one group, not contact records.
    return {id: requested, selfAdmin, participants: entries.map(p => ({
      id: typeof p.id === 'string' ? p.id : {
        _serialized: p.id?._serialized, user: p.id?.user, server: p.id?.server,
      },
      isAdmin: p.isAdmin, isSuperAdmin: p.isSuperAdmin,
    }))};
  }, id, readSelfRole), 4000).then(chat => serial(chat?.id) === id &&
      Array.isArray(chat.participants) && chat.participants.length > 0 ? chat : null);
  if (!independent) pending.set(key, request);
  try { return await request; }
  finally { if (pending.get(key) === request) pending.delete(key); }
}

async function inspectGroupAdmin(message, options = {}) {
  const id = serial(message?.fromMe ? message.to : message?.from);
  const ownId = serial(message?.client?.info?.wid);
  const actorId = serial(message?.author) ||
    (message?.fromMe && groupId(id) ? ownId : serial(message?.from));
  const configured = identity(actorId) && Array.isArray(options.configured) && options.configured.includes(actorId);
  if (!groupId(id)) {
    return {actor: configured && !options.requireGroup ? isAdmin : notAdmin, bot: unavailable, chat: null};
  }
  if (configured && !options.checkBot && !options.forRemoval) return {actor: isAdmin, bot: unavailable, chat: null};
  if (!identity(actorId)) return {actor: unavailable, bot: unavailable, chat: null};

  const forRemoval = options.forRemoval === true && !options.checkBot;
  let chat = await currentGroup(message, id);
  let actor = configured ? isAdmin : chat ? await checkRole(chat, message.client, actorId) : unavailable;
  if (actor === inconsistent) return {actor: unavailable, bot: unavailable, chat: null};
  if (actor === notAdmin) return {actor, bot: unavailable, chat};
  let bot = chat && options.checkBot
    ? await checkBotRole(chat, message.client, ownId) : unavailable;
  // A negação atual ou metadados contraditórios não podem virar autorização
  // por consulta alternativa. Apenas falta de confirmação permite refresh.
  if (bot === inconsistent) return {actor, bot: unavailable, chat: null};
  if (!chat || actor === unavailable || (options.checkBot && bot === unavailable)) {
    const fresh = await refreshedGroup(message.client, id, false, !forRemoval);
    if (!fresh) return {actor, bot: bot === notAdmin ? notAdmin : unavailable, chat: null};
    actor = configured ? isAdmin : await checkRole(fresh, message.client, actorId);
    if (actor === inconsistent) actor = unavailable;
    if (actor !== isAdmin) return {actor, bot: unavailable, chat};
    // Preserve a real GroupChat instance for moderation methods when requested.
    if (!chat && (options.checkBot || forRemoval)) chat = await currentGroup(message, id);
    if (options.checkBot && !chat) return {actor, bot: unavailable, chat: null};
    bot = options.checkBot && bot !== notAdmin ? await checkBotRole(fresh, message.client, ownId) : bot;
    if (options.checkBot) {
      // A proven denial or contradictory identity/role remains final. The
      // native group-model role resolves only absence of our serialized row.
      if (bot === inconsistent) bot = unavailable;
      else if (fresh.selfAdmin === false) bot = bot === isAdmin ? unavailable : notAdmin;
      else if (bot === unavailable && fresh.selfAdmin === true) bot = isAdmin;
    }
    if (forRemoval) return removalVerification(actor, chat, fresh.participants, actorId, configured);
    return {actor, bot, chat: chat ?? fresh, participants: fresh.participants};
  }
  if (forRemoval) return removalVerification(actor, chat, chat?.participants, actorId, configured);
  return {actor, bot, chat, participants: chat?.participants};
}

// Only an authorized actor and an actual GroupChat can reach removeParticipants.
// WhatsApp, not a cached/self PN/LID role, decides if that operation is allowed.
function removalVerification(actor, chat, participants, actorId, configured) {
  if (actor !== isAdmin || typeof chat?.removeParticipants !== 'function'
      || !Array.isArray(participants) || !participants.length)
    return {actor, bot: unavailable, chat: null};
  return {actor, bot: unavailable, chat, participants, actorId, configuredActor: !!configured, removalAuthority: 'whatsapp-native'};
}
function removalAllowed(verification) {
  return verification?.actor === isAdmin && (
    verification.bot === isAdmin ||
    (verification.removalAuthority === 'whatsapp-native' &&
      typeof verification.chat?.removeParticipants === 'function')
  );
}

// Resolve only a member from the exact group snapshot used for authorization.
// Never infer PN/LID equivalence from digits, names or another group.
async function resolveGroupMember(message, verification, requested) {
  const target = serial(requested);
  const gid = serial(message?.fromMe ? message.to : message?.from);
  if (!identity(target) || !removalAllowed(verification)
      || !groupId(gid) || serial(verification.chat?.id) !== gid
      || !Array.isArray(verification.participants)) return null;
  const participants = verification.participants;
  let matches = participants.filter(p => serial(p?.id) === target);
  let aliases;
  if (!matches.length) {
    aliases = await verifiedAliases(message.client, target);
    if (aliases) matches = participants.filter(p => aliases.has(serial(p?.id)));
  }
  // A partial cached snapshot can be missing the quoted participant. Refresh
  // the exact group only once, revalidate the requester, and never query self.
  if (!matches.length && verification.removalAuthority === 'whatsapp-native') {
    const actorId = serial(message?.author) ||
      (message?.fromMe ? serial(message?.client?.info?.wid) : serial(message?.from));
    if (!identity(actorId) || actorId !== verification.actorId) return null;
    const fresh = await refreshedGroup(message.client, gid, true, false);
    if (!fresh || (!verification.configuredActor &&
        await checkRole(fresh, message.client, actorId) !== isAdmin)) return null;
    matches = fresh.participants.filter(p => serial(p?.id) === target);
    if (!matches.length && aliases)
      matches = fresh.participants.filter(p => aliases.has(serial(p?.id)));
  }
  return matches.length === 1 ? serial(matches[0].id) : null;
}

// A API de remoção pode retornar 200 mesmo com zero participantes resolvidos.
// Só uma nova leitura oficial (mesmo grupo e ambos os aliases) permite anunciar.
async function confirmGroupRemoval(message, verification, requested, member) {
  const gid = serial(message?.fromMe ? message.to : message?.from);
  if (!groupId(gid) || serial(verification?.chat?.id) !== gid
      || !removalAllowed(verification)) return false;
  const aliases = await verifiedAliases(message.client, serial(requested));
  if (!aliases || !aliases.has(member)) return false;
  const fresh = await refreshedGroup(message.client, gid, true, verification.removalAuthority !== 'whatsapp-native');
  return !!fresh && fresh.participants.every(p => identity(serial(p?.id)))
      && !fresh.participants.some(p => aliases.has(serial(p?.id)));
}

module.exports = {inspectGroupAdmin, groupId, serial, resolveGroupMember, confirmGroupRemoval};
