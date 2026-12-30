import os,unittest
import test_prior_restore_reconciliation_v2 as fixture
from test_prior_restore_reconciliation_v2 import envelope as owner_envelope,verify
from prior_restore_cancel_unclaimed_v2 import *
from machine_v2 import forwardable
from plan_contract import decode,Refused
from test_lifecycle_v2 import NOW,H
class UnclaimedTest(unittest.TestCase):
 setUp=fixture.PriorRestoreTest.setUp
 repin=fixture.PriorRestoreTest.repin
 def markers(self,*a):
  return {'reconciliation-intent':False,'reconciliation-terminal':False,'stage-directory':False,
                  'root-receipt':False,'activation-intent':False,'activation-complete':False}
 def issue(self,clock=lambda:NOW+60,markers=None):
  raw=owner_envelope(self.site,PROTOCOL,self.q)
  return mint(self.j,raw,verify(self.site),self.q['profileSha256'],lambda:(self.p,self.raw,self.l,H('7')),markers or self.markers,self.root,clock)
 def test_cancel_original_review_with_live_second_chain(self):
  import copy
  self.r['readmitted']['stage']='release-'+H('a');self.repin();oldq=copy.deepcopy(self.q);oldraw=dict(self.raw)
  fixture.PriorRestoreTest.second(self)
  observe=lambda:(self.p,self.raw,self.l,H('7'))
  raw=owner_envelope(self.site,PROTOCOL,oldq)
  result=mint(self.j,raw,verify(self.site),oldq['profileSha256'],
    lambda:cancellation_current_evidence(oldq,self.j,observe),self.markers,self.root,lambda:NOW+60)
  payload=decode(decode(result,131072)['data'].encode(),131072)
  self.assertEqual(payload['recoveryEvidenceSha256'],oldq['recoveryEvidenceSha256'])
  self.assertNotEqual(payload['recoveryEvidenceSha256'],self.q['recoveryEvidenceSha256'])
  self.assertEqual({k:self.raw[k] for k in oldraw},oldraw)
  self.assertFalse(payload['releaseAuthority'])
 def test_cancel_second_chain_invalid_live_refuses(self):
  import copy
  self.r['readmitted']['stage']='release-'+H('a');self.repin();oldq=copy.deepcopy(self.q);fixture.PriorRestoreTest.second(self)
  self.l['ready']=False
  raw=owner_envelope(self.site,PROTOCOL,oldq)
  with self.assertRaises(Refused):mint(self.j,raw,verify(self.site),oldq['profileSha256'],
    lambda:cancellation_current_evidence(oldq,self.j,lambda:(self.p,self.raw,self.l,H('7'))),self.markers,self.root,lambda:NOW+60)
 def test_expiry_and_signed_readonly_report(self):
  before=(self.j.path/'active.json').read_bytes();names=set(self.j.path.iterdir())
  x=self.issue();forwardable('release/prior-recovery-cancel-unclaimed',x,NOW+60)
  e=decode(x,131072);p=decode(e['data'].encode(),131072)
  self.assertEqual(p['kind'],'root-prior-recovery-unclaimed-v2');self.assertEqual(p['ticket'],self.q['ticket']);self.assertFalse(p['releaseAuthority'])
  self.assertEqual((self.j.path/'active.json').read_bytes(),before);self.assertEqual(set(self.j.path.iterdir()),names)
 def test_resend_exact_data_with_fresh_nonce(self):
  old=self.issue();fresh=self.issue(clock=lambda:NOW+100)
  again=resend(old,fresh,self.root,lambda:NOW+100)
  self.assertEqual(decode(again,131072)['data'],decode(old,131072)['data'])
  self.assertNotEqual(decode(again,131072)['nonce'],decode(old,131072)['nonce'])
 def test_unexpired_or_any_durable_marker_refuses(self):
  with self.assertRaises(Refused):self.issue(clock=lambda:NOW+59)
  for k in self.markers():
   with self.assertRaises(Refused):self.issue(markers=lambda *a:{**self.markers(),k:True})
 def test_durable_claim_refuses_even_if_marker_callback_lies(self):
  with self.j.lock():self.j._write('prior-reconcile-'+self.q['ticket']+'-intent.json',{'fixture':True},True)
  with self.assertRaises(Refused):self.issue()
