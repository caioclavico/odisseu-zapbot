'use strict';

// Only process memory. Tokens are object identities, never persisted or exported.
// Clearing a chat invalidates queued writes and in-flight summaries, even if
// the chat is enabled again before those operations finish.
const MAX_MESSAGES = 1000;
const MAX_AGE_MS = 48 * 60 * 60 * 1000;
const MAX_CHATS = 500;

function createHistoryWindow({now = Date.now, maxMessages = MAX_MESSAGES, maxAgeMs = MAX_AGE_MS, maxChats = MAX_CHATS} = {}) {
  for (const value of [maxMessages, maxAgeMs, maxChats]) {
    if (!Number.isSafeInteger(value) || value < 1) throw new RangeError('invalid history bound');
  }
  const chats = new Map();
  function prune(entry, at = now()) {
    entry.messages = entry.messages.filter(m => m.em > at - maxAgeMs && m.em <= at);
  }
  function begin(chat) {
    if (typeof chat !== 'string' || !chat) return null;
    let entry = chats.get(chat);
    if (!entry) {
      if (chats.size >= maxChats) chats.delete(chats.keys().next().value);
      entry = {token: Object.freeze({}), messages: []};
      chats.set(chat, entry);
    }
    return entry.token;
  }
  function current(chat) { return chats.get(chat)?.token ?? null; }
  function valid(chat, token) { return token != null && current(chat) === token; }
  function append(chat, token, item) {
    if (!valid(chat, token)) return false;
    const at = now();
    if (!Number.isFinite(item?.em) || item.em <= at - maxAgeMs || item.em > at || typeof item.corpo !== 'string' || !item.corpo.trim()) return false;
    const entry = chats.get(chat);
    prune(entry, at);
    entry.messages.push(Object.freeze({id: item.id ?? null, autor: item.autor, speaker: item.speaker, corpo: item.corpo, em: item.em}));
    if (entry.messages.length > maxMessages) entry.messages.splice(0, entry.messages.length - maxMessages);
    // Keep recently active chats; this is a bounded cache, not a journal.
    chats.delete(chat); chats.set(chat, entry);
    return true;
  }
  function read(chat) {
    const entry = chats.get(chat);
    if (!entry) return [];
    prune(entry);
    return entry.messages.slice();
  }
  function sweep() {
    const at = now();
    for (const [chat, entry] of chats) {
      prune(entry, at);
      if (!entry.messages.length) chats.delete(chat);
    }
  }
  return {begin, current, valid, append, read, clear: chat => chats.delete(chat), sweep};
}
module.exports = {createHistoryWindow, MAX_MESSAGES, MAX_AGE_MS, MAX_CHATS};
