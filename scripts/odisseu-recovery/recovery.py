"""Recovery coordinator prototype. No production adapter is supplied.

The backend must derive its answers from actual holder, storage, authority and
application observations. This module deliberately contains no Docker, host
paths, credentials or release-marker implementation.
"""
from journal import Journal, JournalError


class RecoveryRefused(RuntimeError):
    pass


PHASES = ('preflight', 'start', 'writer', 'hydrate', 'release', 'ready')


def run(directory, backend):
    """Reconcile before acting; never replay an ambiguous side effect."""
    with Journal(directory) as journal:
        done = set()
        outstanding = None
        for row in journal.records:
            phase, event = row['phase'], row['event']
            if event == 'hydration' and phase == 'hydrate' and outstanding == 'hydrate':
                continue
            if phase not in PHASES or event not in ('intent', 'complete'):
                raise JournalError('unexpected recovery record')
            expected = PHASES[len(done)] if len(done) < len(PHASES) else None
            if phase != expected:
                raise JournalError('recovery phase order')
            if event == 'intent' and outstanding is None:
                outstanding = phase
            elif event == 'complete' and outstanding == phase:
                done.add(phase)
                outstanding = None
            else:
                raise JournalError('recovery phase transition')

        # The backend must validate the preserved historical release attempt,
        # a distinct current authority, image and storage identities, and
        # exclusive writer access. A local executor lock is insufficient.
        if backend.check_invariants() is not True:
            raise RecoveryRefused('invariants unavailable')
        for phase in PHASES:
            if phase in done:
                if backend.observe(phase) != 'done':
                    raise RecoveryRefused('completed phase no longer observable')
                continue
            if backend.check_invariants() is not True:
                raise RecoveryRefused('invariants unavailable')
            observed = backend.observe(phase)
            if observed not in ('pending', 'done'):
                raise RecoveryRefused('ambiguous phase')
            if outstanding == phase:
                # An effect may have completed just before a crash. Only an
                # observed postcondition permits reconciliation; never replay.
                if observed != 'done':
                    raise RecoveryRefused('unfinished effect requires reconciliation')
            else:
                journal.append('intent', phase)
                if observed == 'pending':
                    backend.execute(phase, journal.append_hydration if phase == 'hydrate' else None)
            if backend.check_invariants() is not True or backend.observe(phase) != 'done':
                raise RecoveryRefused('phase postcondition unavailable')
            journal.append('complete', phase)
            outstanding = None
        return 'READY'
