'use strict';

// Experimental read-only building block. This module has no release authority.
// The caller must supply the existing bounded-time platform client and prove
// that the writer, identity, and witness remain valid around the entire probe.
const METHODS = Object.freeze([
  'getBlocks', 'getAdmins', 'getPolls', 'getQuizHistories',
  'getRank', 'getReminders', 'getBugs', 'getParticipants'
]);
const TRANSIENT = new Set(['NETWORK', 'TIMEOUT', 'BUSY', 'UNAVAILABLE', 'SERVICE_UNAVAILABLE']);
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function hydrate(client, { attempts = 3, retryDelayMs = 250, wait = sleep, record = () => {} } = {}) {
  if (!client || !Number.isInteger(attempts) || attempts < 1 || attempts > 5 ||
      !Number.isInteger(retryDelayMs) || retryDelayMs < 0 || retryDelayMs > 5000 ||
      typeof wait !== 'function' || typeof record !== 'function') throw new Error('invalid hydration configuration');
  // Sequential execution ensures at most one unsettled client request,
  // including retries. A server may continue work after a disconnect. We do
  // not wrap promises in an uncancellable timeout: the client itself must
  // destroy timed-out requests before settling.
  for (const method of METHODS) {
    if (typeof client[method] !== 'function') throw new Error('missing hydration method');
    for (let attempt = 1; attempt <= attempts; attempt++) {
      let failure;
      try {
        await client[method]();
      } catch (error) {
        failure = TRANSIENT.has(error?.code) ? error.code : 'PERMANENT';
      }
      if (!failure) { record({ method, attempt, result: 'pass' }); break; }
      record({ method, attempt, result: 'refused', code: failure });
      if (failure === 'PERMANENT' || attempt === attempts) return false;
      await wait(retryDelayMs);
    }
  }
  return true;
}

module.exports = { hydrate, METHODS };
