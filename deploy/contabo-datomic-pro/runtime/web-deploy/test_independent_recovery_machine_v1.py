import os,tempfile,unittest
from pathlib import Path
from test_independent_recovery_v1 import IndependentRecovery
from test_prior_restore_reconciliation_v2 import envelope as owner_envelope,verify,H,NOW
from independent_recovery_machine_v1 import envelope,parse
from independent_recovery_root_v1 import cycle as root_cycle
from independent_recovery_transport_v1 import cycle as transport_cycle
from plan_contract import canonical,decode,sha,Refused
from independent_recovery_v1 import PROTOCOL

class TransportFixture(unittest.TestCase):
 def setUp(self):
    x=IndependentRecovery();x.setUp();self.x=x;self.addCleanup(x.doCleanups)
    self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
    self.home=Path(self.tmp.name).resolve();self.inbox=self.home/'inbox';self.out=self.home/'out';self.inbox.mkdir(mode=0o700);self.out.mkdir(mode=0o755)
    self.u=os.getuid();self.ticket=owner_envelope(x.x.site,PROTOCOL,x.p);self.profile=x.en.profile_sha;self.manifest=x.en.manifest_sha
    self.site_ticket=self.ticket.decode();self.accepted=[]
 def root(self):
    x=self.x;return root_cycle(x.j,x.x.j,x.en,verify(x.x.site),x.x.root,verify(x.x.root),lambda *a:x.obs,self.inbox,self.out,transport_uid=self.u,owner_uid=self.u,clock=lambda:NOW)
 def transport(self,http):
    return transport_cycle(self.x.x.site,'a'*43,self.profile,self.manifest,self.out,self.inbox,clock=lambda:NOW,http=http,uid=self.u,root_uid=self.u)
 def site(self,route,raw,token):
    key=self.x.x.root if route in ('heartbeat-root','receipt') else self.x.x.site
    d=parse(route,raw,NOW,verify(key))
    if route=='poll':return 200,{'state':'recovery-poll','envelope':self.site_ticket}
    if route=='receipt':
        e=d['receiptEnvelope'].encode();p=decode(decode(e)['payload'].encode());self.accepted.append(e);self.site_ticket=None
        return 200,{'state':'receipt-recorded','ticket':p['ticket'],'receiptSha256':sha(e)}
    return 200,{'state':'heartbeat-recorded'}
 def test_two_independent_cycles_and_exact_ack(self):
    self.assertEqual(self.root(),'RECOVERY_IDLE_NO_RELEASE')
    self.assertEqual(self.transport(self.site),self.x.p['ticket'])
    self.assertEqual(self.root(),'RECOVERY_DIAGNOSIS_RECORDED_NO_RELEASE')
    self.assertEqual(self.transport(self.site),None)
    self.assertEqual(len(self.accepted),1);self.assertFalse(list(self.inbox.iterdir()))
    self.assertEqual(self.root(),'RECOVERY_IDLE_NO_RELEASE')
    self.assertEqual(self.transport(self.site),None)
    self.assertEqual(self.accepted[0],self.accepted[1]) # exact durable resend
 def test_wrong_route_key_and_lost_ack(self):
    self.root();self.transport(self.site);self.root()
    def lost(route,raw,token):
        if route=='receipt':return 503,{'state':'temporary-refusal'}
        return self.site(route,raw,token)
    self.transport(lost)
    self.assertTrue(list(self.inbox.iterdir()))
    self.root();self.transport(self.site);self.assertFalse(list(self.inbox.iterdir()))
    e=envelope('poll',{'kind':'recovery-poll-v1'},self.x.x.site,NOW)
    with self.assertRaises(Refused):parse('heartbeat-root',e,NOW,verify(self.x.x.root))

 def test_multiple_previous_profile_root_events_never_forward(self):
    from candidate_builder import exclusive
    # Two generations old, not the immediate predecessor. Root owns the
    # immutable event file; transport must not forward/delete or stall.
    old=envelope('normal-advance',{'kind':'recovery-root-normal-advance-v1','profileSha256':H('0'),'codeManifestSha256':self.manifest,'releaseAuthority':False},self.x.x.root,NOW)
    exclusive(self.out/'normal-advance.json',old,0o444)
    self.site_ticket=None;calls=[]
    def http(route,b,token):
        calls.append(route);return self.site(route,b,token)
    self.assertIsNone(transport_cycle(self.x.x.site,'a'*43,self.profile,self.manifest,self.out,self.inbox,clock=lambda:NOW,http=http,uid=self.u,root_uid=self.u,previous_profile=H('1')))
    self.assertEqual(calls,['heartbeat-transport','poll']);self.assertEqual((self.out/'normal-advance.json').read_bytes(),old)
