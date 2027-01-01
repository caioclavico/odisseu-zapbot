'use strict';
const {selfMembershipChange} = require('../../observability/odisseu-telemetry-groups.cjs');

// A membership notification is not a group-wide broadcast request. Only a
// fresh event identifying this authenticated account may produce one notice.
function createGroupPrivacyHandler({client, ready, authorized, enter, leave, send, clear, notice, now = Date.now}) {
  const last = new Map();
  const maxAge = 5 * 60 * 1000;
  function accepted(event, present) {
    const chat = selfMembershipChange(client.info, event, present);
    const at = Number(event?.timestamp) * 1000;
    if (!chat || !Number.isFinite(at) || at > now() + 10_000 || at < now() - maxAge) return null;
    const old = last.get(chat);
    if (old && (at <= old.at || old.present === present)) return null;
    last.delete(chat); last.set(chat, {at, present});
    if (last.size > 500) last.delete(last.keys().next().value);
    return chat;
  }
  async function joined(event) {
    if (!ready()) return false;
    const chat = accepted(event, true);
    if (!chat || !authorized(chat) || !enter()) return false;
    try { await send(chat, notice()); return true; }
    catch { return false; } // no retry after ambiguous send, no message/ID in logs
    finally { leave(); }
  }
  function departed(event) {
    const chat = accepted(event, false);
    if (chat) clear(chat);
    return !!chat;
  }
  return {joined, departed};
}
module.exports = {createGroupPrivacyHandler};
