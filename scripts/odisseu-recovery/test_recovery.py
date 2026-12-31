import os
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from journal import Journal
from recovery import RecoveryRefused, run


class FixtureBackend:
    """Synthetic backend only; it provides no access to production."""
    def __init__(self):
        self.completed = set()
        self.attempt = 'historical-consumed-attempt'
        self.new_authority = True
        self.writer_count = 1
        self.witness = True
        self.ready = True
        self.calls = []
        self.crash_after = None
        self.fail_hydration = False

    def check_invariants(self):
        return (self.attempt == 'historical-consumed-attempt' and self.new_authority
                and self.writer_count == 1 and self.witness)

    def observe(self, phase):
        if phase == 'ready' and not self.ready:
            return 'ambiguous'
        return 'done' if phase in self.completed else 'pending'

    def execute(self, phase, diagnostic):
        self.calls.append(phase)
        if phase == 'hydrate':
            source = Path(__file__).with_name('hydration.cjs')
            code = ("const {hydrate,METHODS}=require(process.argv[1]);"
                    "const c=Object.fromEntries(METHODS.map(x=>[x,async()=>{"
                    "if(process.argv[2]==='fail')throw Object.assign(new Error('synthetic'),{code:'NETWORK'});return {};}]));"
                    "hydrate(c,{record:e=>console.log(JSON.stringify(e))}).then(x=>{process.exitCode=x?0:1}).catch(()=>{process.exitCode=1});")
            result = subprocess.run(['node', '-e', code, str(source), 'fail' if self.fail_hydration else 'ok'], capture_output=True, text=True)
            for line in result.stdout.splitlines():
                diagnostic(json.loads(line))
            result.check_returncode()
        self.completed.add(phase)
        if phase == self.crash_after:
            raise RuntimeError('simulated interruption after effect')


class RecoveryTest(unittest.TestCase):
    def test_completion_reconciles_interruption_without_repeating_start(self):
        with tempfile.TemporaryDirectory() as directory:
            backend = FixtureBackend()
            backend.crash_after = 'start'
            with self.assertRaises(RuntimeError):
                run(directory, backend)
            backend.crash_after = None
            self.assertEqual(run(directory, backend), 'READY')
            self.assertEqual(backend.calls.count('start'), 1)
            self.assertEqual(backend.attempt, 'historical-consumed-attempt')
            with Journal(directory) as journal:
                self.assertEqual(sum(row['event'] == 'hydration' for row in journal.records), 8)

    def test_no_ready_without_single_writer_authority_or_witness(self):
        for attribute, value in [('writer_count', 2), ('new_authority', False), ('witness', False), ('ready', False)]:
            with self.subTest(attribute=attribute), tempfile.TemporaryDirectory() as directory:
                backend = FixtureBackend()
                setattr(backend, attribute, value)
                with self.assertRaises(RecoveryRefused):
                    run(directory, backend)
                with Journal(directory) as journal:
                    self.assertNotIn(('complete', 'ready'), [(r['event'], r['phase']) for r in journal.records])

    def test_ambiguous_intent_is_not_replayed(self):
        with tempfile.TemporaryDirectory() as directory:
            backend = FixtureBackend()
            with Journal(directory) as journal:
                journal.append('intent', 'preflight')
            with self.assertRaises(RecoveryRefused):
                run(directory, backend)
            self.assertEqual(backend.calls, [])

    def test_failed_hydration_never_publishes_release_or_ready(self):
        with tempfile.TemporaryDirectory() as directory:
            backend = FixtureBackend()
            backend.fail_hydration = True
            with self.assertRaises(subprocess.CalledProcessError):
                run(directory, backend)
            self.assertNotIn('release', backend.calls)
            self.assertNotIn('ready', backend.calls)
            with Journal(directory) as journal:
                self.assertNotIn(('complete', 'ready'), [(r['event'], r['phase']) for r in journal.records])


if __name__ == '__main__':
    unittest.main()
