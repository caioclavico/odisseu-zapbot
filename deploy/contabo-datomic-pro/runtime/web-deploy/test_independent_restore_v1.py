import unittest
from test_independent_recovery_v1 import IndependentRecovery
from test_prior_restore_reconciliation_v2 import envelope,verify,H,NOW
from plan_contract import sha,Refused
import independent_recovery_v1 as r

class RestoreFixture(unittest.TestCase):
 def setUp(self):
    x=IndependentRecovery();x.setUp();self.x=x;self.addCleanup(x.doCleanups)
    self.diag=x.run_diagnosis();self.p={**x.p,'action':'restore-prior','ticket':'5'*48,'diagnosisReceiptSha256':sha(self.diag),'approvedAt':NOW,'expiresAt':NOW+120}
    self.calls=[];self.events=[];self.current={**self.p['priorIdentity'],'claimSha256':H('9'),'enrollmentSha256':H('8')}
 def adapter(self,phase,p,f,c,j):
    self.calls.append(phase);self.assertTrue(j.locked)
    if phase=='final':return self.current,H('7')
    return {'phase':phase,'releaseAuthority':False}
 def run_restore(self,p=None,adapter=None,observe=None,clock=lambda:NOW):
    x=self.x;raw=envelope(x.x.site,r.PROTOCOL,p or self.p)
    return r.restore(x.j,x.x.j,raw,verify(x.x.site),x.en,observe or (lambda *a:x.obs),adapter or self.adapter,clock,x.x.root.sign,verify(x.x.root),self.events.append)
 def test_success_ordered_receipts_and_no_repeat(self):
    before=(self.x.x.j.path/'active.json').read_bytes()
    env=self.run_restore();rr=r.signed(env,r.ROOT_PROTOCOL,verify(self.x.x.root))
    self.assertEqual(self.calls,[*r.RESTORE_PHASES,'final'])
    self.assertEqual([x['phase'] for x in self.events],['claimed',*r.RESTORE_PHASES])
    self.assertEqual(rr['state'],'prior-restored-no-release');self.assertEqual(rr['current'],self.current)
    self.assertEqual(rr['phase'],'telemetry-restored');self.assertEqual(len(rr['phaseReceipts']),4)
    self.assertEqual((self.x.x.j.path/'active.json').read_bytes(),before)
    self.assertEqual(self.run_restore(adapter=lambda *a:self.fail('must not repeat'),clock=lambda:NOW+999),env)
    with self.assertRaises(Refused):self.run_restore({**self.p,'ticket':'6'*48})
 def test_failure_after_readmission_preserved(self):
    def f(phase,*args):
        if phase=='frozen-verified':raise RuntimeError('secret not emitted')
        return self.adapter(phase,*args)
    rr=r.signed(self.run_restore(adapter=f),r.ROOT_PROTOCOL,verify(self.x.x.root))
    self.assertEqual(rr['state'],'refused-preserved');self.assertEqual(rr['phase'],'frozen-verified')
    self.assertEqual([x['phase'] for x in rr['phaseReceipts']],['readmitted']);self.assertIsNone(rr['current'])
    with self.assertRaises(Refused):self.run_restore({**self.p,'ticket':'6'*48})
 def test_final_contradiction_refused_no_false_success(self):
    def f(phase,*args):
      if phase=='final':return {**self.current,'images':{'node':'sha256:'+H('1'),'writer':'sha256:'+H('2')}},H('7')
      return self.adapter(phase,*args)
    rr=r.signed(self.run_restore(adapter=f),r.ROOT_PROTOCOL,verify(self.x.x.root))
    self.assertEqual(rr['state'],'refused-preserved');self.assertEqual(rr['phase'],'final-verification');self.assertEqual(len(rr['phaseReceipts']),4)
 def test_reobservation_drift_before_claim(self):
    with self.assertRaisesRegex(Refused,'recovery-restore-physical-drift'):
       self.run_restore(observe=lambda *a:{**self.x.obs,'physicalEvidenceSha256':H('0')})
    self.assertFalse(list(self.x.j.path.glob('restore-*-intent.json')))
 def test_diagnosis_hash_expiry_and_no_automatic_release(self):
    with self.assertRaises(Refused):self.run_restore({**self.p,'diagnosisReceiptSha256':H('f')})
    with self.assertRaises(Refused):self.run_restore(clock=lambda:NOW+120)
    with self.assertRaises(Refused):self.run_restore({**self.p,'releaseAuthority':True})
    self.assertFalse(self.calls)
