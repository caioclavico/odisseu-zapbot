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
