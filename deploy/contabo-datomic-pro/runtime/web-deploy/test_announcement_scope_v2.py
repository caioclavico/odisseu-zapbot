import base64
import json
import os
import pathlib
import tempfile
import unittest
from announcement_scope_v2 import ROOT_SCOPE_PROTOCOL, preview_sha, queue_after_ready, root_signed_scope
from lifecycle_v2 import PHASES, canonical, sha
from plan_contract import Refused
from phase_journal import Journal
from test_lifecycle_v2 import live, candidate, plan, H

class RootAnnouncementTests(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.j=Journal(pathlib.Path(directory.name).resolve(),owner_uid=os.getuid())
        text='Novidades + Pokémon 🚀'
        digest,_=preview_sha('0.24.5',text)
        self.p=plan(live(),candidate(live('v0.24.5','6','8')),
            announcement={'mode':'active-7d','audience':'confirmed-active-groups-168h','previewSha256':digest})
        self.term={'ticket':'a'*48,'planSha256':sha(canonical(self.p)),'sourceSha':self.p['sourceSha'],
           'version':self.p['version'],'announcement':'active-7d','claimedAt':100,'state':'complete','phase':'completed',
           'receipts':[{'phase':x,'sha256':H('5')} for x in PHASES]}
        self.approved={'version':'0.24.5','text':text,'approvalMessageId':'owner-approval'}
        self.now=168*3600+20
        self.state=live('v0.24.5','6','8')
        self.sign_calls=[];self.queue=[]
        with self.j.lock() as j:
            j._write('a'*48+'.json',{'ticket':'a'*48,'planSha256':self.term['planSha256'],'claimedAt':100},exclusive=True)
            j._write('a'*48+'-complete.json',self.term,exclusive=True)
    def signed(self,raw):
        self.sign_calls.append(raw)
        return b's'*64
    def enqueue(self,envelope):
        self.queue.append(envelope);return 'announcement-queued'
    def run_queue(self):
        return queue_after_ready(self.j,self.p,self.term,self.approved,lambda:self.state,
           lambda:{'activity':{'11111@g.us':self.now},'membership':['11111@g.us','22222@g.us'],'optOut':set()},
           self.enqueue,lambda:self.now,sign_root=self.signed)
    def test_root_signed_exact_scope_and_once_only_queue(self):
        self.assertEqual(self.run_queue(),'announcement-queued')
        self.assertEqual(len(self.sign_calls),1)
        self.assertEqual(len(self.queue),1)
        envelope=self.queue[0]
        self.assertEqual(envelope['protocol'],ROOT_SCOPE_PROTOCOL)
        raw=base64.urlsafe_b64decode(envelope['payload']+'='*((-len(envelope['payload']))%4))
        self.assertEqual(self.sign_calls,[ROOT_SCOPE_PROTOCOL.encode()+b'\n'+raw])
        decoded=json.loads(raw)
        self.assertEqual(decoded['approvedGroupIds'],['11111@g.us'])
        self.assertEqual(decoded['windowId'],self.term['ticket'])
        self.assertNotIn('approvedGroupIds',self.j._checked('announcement-'+self.term['ticket']+'.json'))
        with self.assertRaises(Refused):self.run_queue()
        self.assertEqual(len(self.queue),1)
    def test_orphan_claim_refuses_before_signature_or_queue(self):
        with self.j.lock() as j:
            j._write('b'*48+'.json',{'ticket':'b'*48,'planSha256':H('c'),'claimedAt':200},exclusive=True)
        with self.assertRaises(Refused):self.run_queue()
        self.assertEqual(self.sign_calls,[]);self.assertEqual(self.queue,[])
        self.assertFalse((self.j.path/('announcement-'+self.term['ticket']+'.json')).exists())
    def test_invalid_root_signer_is_refused(self):
        with self.assertRaises(Refused):root_signed_scope({'a':1},lambda _:b'not-an-ed25519-signature')

if __name__=='__main__':unittest.main()
