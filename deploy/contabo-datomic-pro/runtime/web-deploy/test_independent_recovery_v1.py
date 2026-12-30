import os,tempfile,unittest
from pathlib import Path
from test_prior_restore_reconciliation_v2 import PriorRestoreTest,envelope,verify,H,NOW
from plan_contract import canonical,sha,Refused,decode
from phase_journal import Journal
import independent_recovery_v1 as r

class IndependentRecovery(unittest.TestCase):
 def setUp(self):
    x=PriorRestoreTest();x.setUp();self.addCleanup(x.doCleanups);self.x=x
    self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.j=Journal(Path(self.tmp.name).resolve(),os.getuid())
    self.en=r.Enrollment(x.p['profileSha256'],H('1'),H('2'))
    self.p={'protocol':r.PROTOCOL,'action':'diagnose','ticket':'4'*48,'profileSha256':self.en.profile_sha,'parentRootReceiptSha256':self.en.parent_root_sha,'codeManifestSha256':self.en.manifest_sha,'failedReleaseTicket':x.failed['ticket'],'failedReleaseSha256':sha(canonical(x.failed)),'planSha256':x.failed['planSha256'],'candidateProofSha256':sha(canonical(x.c)),'failedSourceSha':x.failed['sourceSha'],'priorIdentity':x.p['current'],'approvedAt':NOW-1,'expiresAt':NOW+60,'releaseAuthority':False}
    self.obs={'classification':'same-holder-frozen','controller':'unloaded','sourceRetired':True,'exactHolders':True,'writerPhase':'frozen','nodePhase':'quiescent','drain':{'activeReads':0,'activeWrites':0,'admittedWrites':1265,'completedWrites':1265,'failedWrites':0},'checkpointSha256':None,'physicalEvidenceSha256':H('3'),'diagnosticCode':None,'releaseAuthority':False}
 def run_diagnosis(self,p=None,observe=None,clock=lambda:NOW,key=None):
    x=self.x;ap=envelope(key or x.site,r.PROTOCOL,p or self.p)
    return r.diagnose(self.j,x.j,ap,verify(x.site),self.en,observe or (lambda *a:self.obs),clock,x.root.sign,verify(x.root))
 def test_signed_read_only_exact_and_replay(self):
    x=self.x;before=(x.j.path/'active.json').read_bytes();env=self.run_diagnosis()
    p=r.signed(env,r.ROOT_PROTOCOL,verify(x.root));self.assertEqual(p['state'],'diagnosed-no-release');self.assertEqual(p['observation'],self.obs);self.assertFalse(p['releaseAuthority'])
    self.assertEqual((x.j.path/'active.json').read_bytes(),before)
    self.assertEqual(self.run_diagnosis(observe=lambda *a:self.fail('never repeat'),clock=lambda:NOW+1000),env)
    with self.assertRaises(Refused):self.run_diagnosis({**self.p,'approvedAt':NOW})
 def test_denied_actions_and_wrong_signer(self):
    for action in ('restore-prior','activate','resume','reconcile','shell'):
       with self.assertRaises(Refused):self.run_diagnosis({**self.p,'action':action})
    with self.assertRaises(Refused):self.run_diagnosis(key=self.x.root)
    self.assertFalse(list(self.j.path.glob('diagnosis-*')))
 def test_expired_and_stale_profile(self):
    with self.assertRaises(Refused):self.run_diagnosis(clock=lambda:NOW+60)
    with self.assertRaises(Refused):self.run_diagnosis({**self.p,'profileSha256':H('0')})
    with self.assertRaises(Refused):self.run_diagnosis({**self.p,'codeManifestSha256':H('0')})
    self.assertFalse(list(self.j.path.glob('diagnosis-*')))
 def test_observation_contradiction_refused_without_private_error(self):
    self.obs['drain']['activeWrites']=1
    env=self.run_diagnosis()
    p=r.signed(env,r.ROOT_PROTOCOL,verify(self.x.root))
    self.assertEqual(p['state'],'refused-preserved');self.assertIsNone(p['observation'])
    self.assertEqual(self.run_diagnosis(),env)
 def test_orphan_intent_refuses_without_observation(self):
    with self.j.lock():self.j._write('diagnosis-'+self.p['ticket']+'-intent.json',{'synthetic':'orphan'},True)
    with self.assertRaisesRegex(Refused,'recovery-orphan-intent'):self.run_diagnosis(observe=lambda *a:self.fail('must not run'))
 def test_normal_lock_conflict_refuses_before_claim(self):
    with self.x.j.lock():
      with self.assertRaises(Refused):self.run_diagnosis()
    self.assertFalse(list(self.j.path.glob('diagnosis-*')))
 def test_candidate_consumed_refuses(self):
    with self.x.j.lock():self.x.j._write('candidate-consumed-'+self.x.c['prepareTicket']+'.json',{'test':True},True)
    with self.assertRaisesRegex(Refused,'recovery-proof-pins'):self.run_diagnosis()
