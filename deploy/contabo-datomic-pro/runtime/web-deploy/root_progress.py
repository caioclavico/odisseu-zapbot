"""Sanitized, root-signed display progress. No release authority or network.

The latest state can be forwarded repeatedly after the ticket expires; claimedAt
always comes from the durable claim, never from a caller's current timestamp.
Only terminal receipts may conclude a Site job.
"""
import base64
import secrets
import threading
from plan_contract import canonical, require, matches, HEX40, HEX64, TICKET, sha
from phase_journal import PHASES

MACHINE = 'odisseu-contabo-release-machine-v1'
PREP_PHASES = ('claimed', 'artifact-verified', 'image-built', 'receipt-pending')
RELEASE_PHASES = ('claimed',) + PHASES
STATES = ('in-progress', 'complete', 'failed-preserved')


def envelope(namespace, data, key, now):
    require(namespace in ('prepare', 'release'), 'progress-namespace')
    kind = 'root-prep-progress' if namespace == 'prepare' else 'root-release-progress'
    fields = {'kind', 'ticket', 'sourceSha', 'claimedAt', 'phase', 'state', 'receiptSha256'}
    if namespace == 'release':
        fields.add('planSha256')
        require(matches(HEX64, data.get('planSha256')), 'progress-plan')
    require(set(data) == fields and data['kind'] == kind, 'progress-fields')
    require(matches(TICKET, data['ticket']) and matches(HEX40, data['sourceSha']), 'progress-job')
    require(type(data['claimedAt']) is int and 0 <= data['claimedAt'] <= now, 'progress-claimed-at')
    require(data['phase'] in (PREP_PHASES if namespace == 'prepare' else RELEASE_PHASES)
            and data['state'] in STATES, 'progress-phase')
    if data['state'] == 'in-progress':
        require(data['receiptSha256'] is None, 'progress-intent-only')
    else:
        require(matches(HEX64, data['receiptSha256']), 'progress-receipt')
    nonce = secrets.token_hex(24)
    raw = canonical(data).decode('ascii')
    msg = '\n'.join((MACHINE, 'POST /api/contabo/'+namespace+'/progress', str(now), nonce, raw, '')).encode('ascii')
    sig = key.sign(msg)
    require(type(sig) is bytes and len(sig) == 64, 'progress-signature')
    return canonical(dict(protocol=MACHINE, at=now, nonce=nonce, data=raw,
                          signature=base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')))


class Progress:
    """Local callback/materialized heartbeat. Display failure cannot release,
    abort, retry, or replace the underlying operation."""
    def __init__(self, namespace, key, write, clock, interval=10):
        self.namespace, self.key, self.write, self.clock = namespace, key, write, clock
        self.interval = interval
        self.latest = None
        self.mutex = threading.Lock()
        self.done = threading.Event()
        self.thread = None

    def _pulse_locked(self):
        if self.latest is not None:
            try:
                name = 'prepare-progress.json' if self.namespace == 'prepare' else 'release-progress.json'
                self.write(name, envelope(self.namespace, self.latest, self.key, self.clock()))
            except Exception:
                # No operational decision may depend on display telemetry.
                pass

    def start(self):
        require(self.thread is None, 'progress-started')
        def loop():
            while not self.done.wait(self.interval):
                with self.mutex:
                    self._pulse_locked()
        self.thread = threading.Thread(target=loop, daemon=True)
        self.thread.start()
        return self

    def close(self):
        self.done.set()
        if self.thread:
            self.thread.join(timeout=3)

    def __call__(self, state):
        # All snapshots passed by the coordinator are root-owned durable state.
        # Copy only the small allowlist; no raw paths, group IDs, logs, or proof.
        data = dict(kind='root-release-progress', ticket=state['ticket'],
                    sourceSha=state['sourceSha'], planSha256=state['planSha256'],
                    claimedAt=state['claimedAt'], phase=state['phase'], state=state['state'],
                    receiptSha256=None)
        if state['state'] == 'complete':
            data['receiptSha256'] = (sha(canonical(state)) if state['phase'] == 'claimed'
                                     else state['receipts'][-1]['sha256'])
        elif state['state'] == 'failed-preserved':
            data['receiptSha256'] = sha(canonical(state))
        self.emit(data)

    def prep(self, intent, phase, state, receipt=None):
        self.emit(dict(kind='root-prep-progress', ticket=intent['ticket'],
                       sourceSha=intent['sourceSha'], claimedAt=intent['claimedAt'],
                       phase=phase, state=state, receiptSha256=receipt))

    def emit(self, data):
        with self.mutex:
            self.latest = data.copy()
            self._pulse_locked()
