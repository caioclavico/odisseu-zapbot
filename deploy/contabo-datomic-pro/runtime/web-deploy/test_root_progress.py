import base64
import hashlib
import pathlib
import tempfile
import os
import unittest
from unittest.mock import patch
from plan_contract import decode,canonical,Refused,sha
from root_progress import envelope,Progress
from root_bridge import write_public
from release_transport import cycle,forwardable
from phase_journal import Journal,PHASES
from plan_contract import Admission

class Key:
    def sign(self,raw):return hashlib.sha512(raw).digest()

class ProgressTest(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.p=pathlib.Path(t.name).resolve()
        for n,mode in [('out',0o755),('in',0o700),('journal',0o700)]: (self.p/n).mkdir(mode=mode)
        self.now=100
        self.a=Admission('a'*48,'b'*64,'c'*40,'v0.24.5','none',150)
    def test_claim_time_durable_signature_rotates_after_expiry(self):
        pg=Progress('release',Key(),lambda n,b:write_public(self.p/'out',n,b,os.getuid()),lambda:self.now)
        j=Journal(self.p/'journal',os.getuid())
        with j.lock():pg(j.claim(self.a,self.now));pg(j.begin(PHASES[0]))
        self.now=155
        with pg.mutex:pg._pulse_locked()
        raw=(self.p/'out'/'release-progress.json').read_bytes();e=decode(raw);d=decode(e['data'].encode())
        self.assertEqual(d['claimedAt'],100);self.assertEqual(d['phase'],'preflight')
        self.assertEqual(d['state'],'in-progress');self.assertIsNone(d['receiptSha256'])
        sig=base64.urlsafe_b64decode(e['signature']+'==')
        self.assertEqual(sig,Key().sign(('odisseu-contabo-release-machine-v1\nPOST /api/contabo/release/progress\n'+str(self.now)+'\n'+e['nonce']+'\n'+e['data']+'\n').encode()))
        self.assertEqual(forwardable(raw,'progress',self.now),raw)
        with self.assertRaises(Refused):envelope('release',{**d,'secret':'no'},Key(),self.now)

    def test_prep_progress_contains_hash_not_artifact(self):
        events=[];pg=Progress('prepare',Key(),lambda n,b:events.append((n,decode(b))),lambda:200)
        pg.prep({'ticket':'a'*48,'sourceSha':'b'*40,'claimedAt':195},'image-built','complete','c'*64)
        n,e=events[0];d=decode(e['data'].encode())
        self.assertEqual(n,'prepare-progress.json');self.assertEqual(d['receiptSha256'],'c'*64)
        self.assertEqual(d['kind'],'root-prep-progress')
        self.assertNotIn('planSha256',d)

    def test_progress_forward_failure_does_not_block_receipt(self):
        data={'kind':'root-release-progress','ticket':'a'*48,'sourceSha':'c'*40,'planSha256':'b'*64,
              'claimedAt':100,'phase':'completed','state':'complete','receiptSha256':'9'*64}
        write_public(self.p/'out','release-progress.json',envelope('release',data,Key(),self.now),os.getuid())
        from root_bridge import root_envelope
        write_public(self.p/'out','receipt.json',root_envelope('receipt',{'kind':'root-receipt'},Key(),self.now),os.getuid())
        calls=[]
        def send(route,raw,token):
            calls.append(route)
            if route=='progress':raise ValueError('synthetic old Site')
            if route=='receipt':return 200,{}
            return 200,{'state':'sealed-poll','envelope':None}
        # read() is separately exercised; root files use the fixture uid.
        import release_transport
        orig=release_transport.read
        with patch('release_transport.read',side_effect=lambda p,o,m:orig(p,(os.getuid(),),m)):
            self.assertEqual(cycle(Key(),'fake',self.p/'out',self.p/'in',lambda:self.now,send),'SEALED_TRANSPORT_IDLE')
        self.assertEqual(calls,['progress','receipt','poll'])

if __name__=='__main__':unittest.main()
