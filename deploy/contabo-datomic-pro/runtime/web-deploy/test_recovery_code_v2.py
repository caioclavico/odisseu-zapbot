import base64,os,tempfile,unittest,copy
from pathlib import Path
from recovery_code_v2 import install,installed_pin,PROTOCOL,CHANGED,ADDED,ACTIVE
from plan_contract import canonical,sha,Refused
from candidate_builder import exclusive
from phase_journal import Journal
from test_lifecycle_v2 import H,R,NOW,SIGN,VERIFY
from github_node_provenance_v2 import BASE,REPO,REPO_ID,BUILDER_PATH

class RecoveryCodeInstallTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name).resolve()
        self.base=self.root/'base';self.code=self.root/'code';self.stage=self.root/'stage';self.config=self.root/'config'
        for d,m in ((self.base,0o700),(self.code,0o755),(self.stage,0o755),(self.config,0o755)):d.mkdir(mode=m)
        j=self.base/'journal';j.mkdir(mode=0o700);self.j=Journal(j,os.getuid())
        profile=canonical({'priorLegacyReceiptSha256':H('c')});self.profile=sha(profile);exclusive(self.base/'profile.json',profile)
        self.old={'protocol':'odisseu-root-code-v2','files':{k:sha(b'old'+k.encode()) for k in CHANGED|{'entry_v2.py'}}}
        self.src={k:b'new'+k.encode() for k in CHANGED|ADDED};self.src['entry_v2.py']=b'oldentry_v2.py'
        self.new={'protocol':'odisseu-root-code-v2','files':{k:sha(v) for k,v in self.src.items()}}
        for k in self.old['files']:exclusive(self.code/k,b'old'+k.encode(),0o444)
        for k,v in self.src.items():exclusive(self.stage/k,v,0o444)
        exclusive(self.code/'manifest.json',canonical(self.old),0o444);exclusive(self.stage/'manifest.json',canonical(self.new),0o444)
        exclusive(self.config/'transport-profile.json',canonical({'protocol':'odisseu-contabo-service-v2','profileSha256':self.profile,
            'codeManifestSha256':sha(canonical(self.old))}),0o444)
        self.current={'revision':R('a'),'version':'v0.24.5'}
        self.failed={'stage':'failed-preserved','releaseAuthority':False,'proofTicket':'a'*48,'sourceSha':R('b'),
            'current':self.current,'profileSha256':self.profile}
        with self.j.lock():self.j._write(ACTIVE,self.failed,exclusive=True)
        (self.base/'candidates'/R('b')/'proofs').mkdir(parents=True,mode=0o700)
        self.snapshot={'identity':self.current,'synthetic':'fixed'}
        self.q={'protocol':PROTOCOL,'action':'install','ticket':'c'*48,'profileSha256':self.profile,'oldCodeManifestSha256':sha(canonical(self.old)),
            'newCodeManifestSha256':sha(canonical(self.new)),'reviewedSourceSha':R('d'),'failureReceiptSha256':sha(canonical(self.failed)),
            'previousSourceSha':R('a'),'previousVersion':'v0.24.5','priorReleaseReceiptSha256':H('c'),
            'authoritySnapshotSha256':sha(canonical(self.snapshot)),'approvedAt':NOW-1,'expiresAt':NOW+300,'releaseAuthority':False}
    def api(self,path):
        if path==BASE:return {'id':REPO_ID,'full_name':REPO}
        if path==BASE+'/git/commits/'+R('d'):return {'sha':R('d')}
        for k,v in self.src.items():
            f='/'.join(BUILDER_PATH)+'/'+k
            if path==BASE+'/contents/'+f+'?ref='+R('d'):return {'path':f,'type':'file','encoding':'base64','content':base64.b64encode(v).decode(),'size':len(v)}
        raise AssertionError(path)
    def signed(self):
        raw=canonical(self.q);return canonical({'payload':raw.decode(),'signature':base64.b64encode(SIGN(PROTOCOL.encode()+b'\n'+raw)).decode()})
    def run_install(self,observe=None,idle=lambda:True):
        return install(self.base,self.code,self.config,self.stage,self.j,self.signed(),VERIFY,
            observe or (lambda:copy.deepcopy(self.snapshot)),lambda *a:True,idle,self.api,lambda:NOW,uid=os.getuid())
    def test_successful_code_only_swap_keeps_failed_receipt_and_profile(self):
        old=(self.j.path/ACTIVE).read_bytes();p=(self.base/'profile.json').read_bytes()
        r=self.run_install()
        self.assertEqual(r['status'],'RECOVERY_CODE_INSTALLED_NO_RELEASE')
        self.assertEqual((self.j.path/ACTIVE).read_bytes(),old)
        self.assertEqual((self.base/'profile.json').read_bytes(),p)
        self.assertEqual((self.base/'recovery-code'/'old-code'/'manifest.json').read_bytes(),canonical(self.old))
        pin=installed_pin(self.base,VERIFY,self.profile,sha(canonical(self.new)),uid=os.getuid())
        self.assertEqual(pin['failed'],self.failed)
        self.assertFalse(r['releaseAuthority'])
    def test_idle_or_digest_mismatch_refuses_before_intent(self):
        with self.assertRaises(Refused):self.run_install(idle=lambda:False)
        self.q['newCodeManifestSha256']=H('0')
        with self.assertRaises(Refused):self.run_install()
        self.assertFalse((self.base/'recovery-code').exists())
    def test_interrupted_swap_never_mints_complete(self):
        n=[0]
        def observe():
            n[0]+=1
            if n[0]==3:raise ValueError('synthetic interruption')
            return self.snapshot
        with self.assertRaises(ValueError):self.run_install(observe)
        self.assertTrue((self.base/'recovery-code'/'intent.json').exists())
        self.assertFalse((self.base/'recovery-code'/'completed.json').exists())
        self.assertEqual(self.j._checked(ACTIVE),self.failed)
        with self.assertRaises((Refused,FileNotFoundError)):installed_pin(self.base,VERIFY,self.profile,sha(canonical(self.new)),uid=os.getuid())

if __name__=='__main__':unittest.main()
