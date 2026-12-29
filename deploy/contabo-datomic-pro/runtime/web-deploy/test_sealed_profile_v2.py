import os
import pathlib
import tempfile
import unittest
from types import SimpleNamespace
from plan_contract import canonical,sha,Refused
from phase_journal import Journal,PHASES
from sealed_profile_v2 import SealedProfile,PHASE_NAMES
from test_lifecycle_v2 import H

class SealedProfileTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.p=pathlib.Path(tmp.name).resolve()
        for n in ('phases','proofs','receipts','journal'):(self.p/n).mkdir(mode=0o700)
        self.body=b'local approved code'
        for name in PHASE_NAMES:self.write('phases/'+name+'-v2.py',self.body)
        raw=canonical({'protocol':'odisseu-contabo-local-profile-v2','capabilities':['node'],
                       'scripts':{n:sha(self.body) for n in PHASE_NAMES}})
        self.write('profile-v2.json',raw)
        self.sealed=SealedProfile(self.p,sha(raw),os.getuid())
        self.calls=[]
    def write(self,name,raw):
        p=self.p/name;p.write_bytes(raw);os.chmod(p,0o400)
    def run_probe(self,args,**kw):
        self.calls.append((args,kw));return SimpleNamespace(returncode=0,stdout=canonical({'verified':True}))
    def test_fixed_code_checked_and_no_user_selector(self):
        self.assertEqual(self.sealed.run('verify_master',{'sourceSha':'a'*40},self.run_probe),{'verified':True})
        args,env=self.calls[-1]
        self.assertEqual(args[:4],['/usr/bin/python3','-I','-B','-'])
        self.assertEqual(env['input'],self.body)
        self.assertEqual(env['env'],{'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
        with self.assertRaises(Refused):self.sealed.run('../outside',{},self.run_probe)
        p=self.p/'phases/verify_master-v2.py';os.chmod(p,0o600);p.write_bytes(b'changed')
        with self.assertRaises(Refused):self.sealed.run('verify_master',{},self.run_probe)
        self.assertEqual(len(self.calls),1)
    def test_stdout_digest_cannot_replace_durable_phase_receipt(self):
        from plan_contract import Admission
        p={'synthetic':'plan'}
        journal=Journal(self.p/'journal',os.getuid())
        a=Admission('a'*48,sha(canonical(p)),'b'*40,'v0.1.0','none',100)
        reply={'receiptSha256':H('1'),'checkpoint':None,'identity':None,'guard':False,'nativeLive':None}
        def runner(*a,**k):return SimpleNamespace(returncode=0,stdout=canonical(reply))
        adapters=self.sealed.adapters(self.p,journal,runner)
        with journal.lock():
            journal.claim(a,99);journal.begin(PHASES[0])
            with self.assertRaises(FileNotFoundError):adapters.phases[PHASES[0]](p,None)
            artifact=b'exact synthetic phase proof';self.write('proofs/'+a.ticket+'-preflight-v2.json',artifact)
            receipt={'ticket':a.ticket,'planSha256':a.plan_sha,'phase':'preflight','status':'verified',
                      'proofSha256':sha(artifact),'checkpoint':None,'identity':None,'guard':False,'nativeLive':None}
            raw=canonical(receipt);self.write('receipts/'+a.ticket+'-preflight-v2.json',raw)
            reply['receiptSha256']=sha(raw)
            self.assertEqual(adapters.phases['preflight'](p,None).receipt_sha,sha(raw))

if __name__=='__main__':unittest.main()
