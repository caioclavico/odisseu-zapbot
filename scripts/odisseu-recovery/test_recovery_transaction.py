import contextlib,tempfile,unittest,json
from pathlib import Path
from recovery_transaction import execute,digest,PHASES

class Adapter:
    def __init__(self):
        self.plan={'actualClaim':'a'*64,'consumedAttempt':'b'*64,'candidateReleaseAuthority':False}
        self.calls=[];self.fail=None;self.ready=True;self.exclusive=False
    @contextlib.contextmanager
    def exclusive_authority(self):
        assert not self.exclusive
        self.exclusive=True
        try:yield
        finally:self.exclusive=False
    def observe_plan(self):assert self.exclusive;return self.plan
    def perform(self,phase,directory):
        assert self.exclusive;self.calls.append(phase)
        if phase==self.fail:raise ValueError('fixture-refusal')
        if phase=='verify-ready' and not self.ready:raise ValueError('not-ready')
        return {'phase':phase,'verified':True,'candidateReleaseAuthority':False}
    def fail_closed(self,phase,directory):self.calls.append('fence-'+phase)
class RecoveryTransactionTest(unittest.TestCase):
    def test_single_operation_and_preserved_history(self):
        with tempfile.TemporaryDirectory() as t:
            a=Adapter();d=execute(Path(t).resolve(),a.plan,digest(a.plan),a)
            self.assertEqual(a.calls,list(PHASES))
            rows=[json.loads(x) for x in (d/'events.jsonl').read_text().splitlines()]
            self.assertEqual(rows[-1]['event'],'ready')
            with self.assertRaises(ValueError):execute(Path(t).resolve(),a.plan,digest(a.plan),a)
            self.assertEqual(a.calls,list(PHASES))
    def test_failure_no_later_release(self):
        with tempfile.TemporaryDirectory() as t:
            a=Adapter();a.fail='start-frozen'
            with self.assertRaises(ValueError):execute(Path(t).resolve(),a.plan,digest(a.plan),a)
            self.assertEqual(a.calls,list(PHASES[:3])+['fence-start-frozen'])
            with self.assertRaises(ValueError):execute(Path(t).resolve(),a.plan,digest(a.plan),a)
    def test_no_forged_ready_and_wrong_approval(self):
        with tempfile.TemporaryDirectory() as t:
            a=Adapter()
            with self.assertRaises(ValueError):execute(Path(t).resolve(),a.plan,'x'*64,a)
            self.assertEqual(a.calls,[])
            a.ready=False
            with self.assertRaises(ValueError):execute(Path(t).resolve(),a.plan,digest(a.plan),a)
            self.assertNotIn('telemetry',a.calls)
