import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from machine_v2 import envelope
from prior_restore_relay_v2 import relay
from recovery_bootstrap_phase_v4 import accepted
from plan_contract import sha,Refused
class BootstrapRelay(unittest.TestCase):
 def test_exact_machine_relay_stage_and_conditional_resume_ack(self):
    key=Ed25519PrivateKey.generate();r='synthetic-normal-root-receipt';c='synthetic-normal-root-completion';permission='synthetic-opaque-signed-resume'
    p=envelope('release/recovery-bootstrap-v4-stage',{'kind':'root-recovery-bootstrap-stage-v4','receiptEnvelope':r,'newBaselineEnvelope':'synthetic'},key,100)
    def http(route,raw,token):
        self.assertEqual(route,'release/recovery-bootstrap-v4-stage');self.assertEqual(raw,p);return 200,{'state':'root-staged','rootReceiptSha256':sha(r.encode()),'releaseAuthority':False}
    self.assertIsNone(accepted('stage',p,relay('bootstrap-v4-stage',p,'a'*43,clock=lambda:100,http=http)['response']))
    q=envelope('release/recovery-bootstrap-v4-complete',{'kind':'root-recovery-bootstrap-complete-v4','completionEnvelope':c},key,100)
    ack={'state':'github-verified','activationCompleteSha256':sha(c.encode()),'resumeEnvelope':permission,'releaseAuthority':False}
    self.assertEqual(accepted('complete',q,ack),permission.encode())
    with self.assertRaises(Refused):accepted('complete',q,{**ack,'activationCompleteSha256':sha(b'other')})
    with self.assertRaises(Refused):accepted('complete',q,{**ack,'releaseAuthority':True})
