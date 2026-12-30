import base64,copy,os,tempfile,unittest
from pathlib import Path
from candidate_pipeline_v2 import CandidatePipeline,TrustedPipeline,ACTIVE,PROTOCOL as PIPE
from candidate_abandon_v2 import abandon,abandoned_claims,PROTOCOL
from phase_journal import Journal
from lifecycle_v2 import LocalProfile
from plan_contract import canonical,sha,Refused
from test_lifecycle_v2 import H,NOW,VERIFY,SIGN,live,candidate,envelope

class AbandonTest(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name).resolve()
        d=self.root/'journal';d.mkdir(mode=0o700);self.j=Journal(d,os.getuid())
        self.profile=LocalProfile(H('7'),frozenset({'node'}));self.live=live()
        self.old=candidate(live('v0.24.5','9','9'));self.new=candidate(live('v0.24.5','8','8'))
        self.art=b'old-art';self.successor=b'new-art';self.target=self.old
        self.pipeline=CandidatePipeline(self.j,self.profile,TrustedPipeline(lambda *x:True,lambda:copy.deepcopy(self.live),
          lambda *x:{'candidate':self.target,'buildReceiptSha256':H('a')},lambda *x:(_ for _ in ()).throw(ValueError('image fixture')),lambda *x:True,lambda *x:H('5')),VERIFY)
        prep=self.pipeline.prepare(self.req('prepare','a',self.old,self.art),self.art,lambda:NOW)
        with self.assertRaises(ValueError):self.pipeline.prove(self.req('prove','b',self.old,self.art,prep),lambda:NOW)
        self.failed=self.j._checked(ACTIVE)
        d=self.root/'candidates'/self.old['revision']/'proofs';d.mkdir(parents=True,mode=0o700);self.proofs=d
        self.q={'protocol':PROTOCOL,'action':'abandon','ticket':'c'*48,'failedSourceSha':self.old['revision'],'version':self.old['version'],
            'profileSha256':self.profile.sha256,'prepareTicket':'a'*48,'proofTicket':'b'*48,'failureReceiptSha256':sha(canonical(self.failed)),
            'priorReleaseReceiptSha256':H('e'),'previousSourceSha':self.live['identity']['revision'],'previousVersion':self.live['identity']['version'],
            'successorSourceSha':self.new['revision'],'successorArtifactId':100,'successorArtifactRun':101,'successorArtifactSha256':sha(self.successor),
            'successorArtifactSize':len(self.successor),'approvedAt':NOW-1,'expiresAt':NOW+100,'releaseAuthority':False}
    def req(self,action,tid,target,artifact,prep=None):
        r={'protocol':PIPE,'action':action,'ticket':tid*48,'sourceSha':target['revision'],'version':target['version'],'issuedAt':NOW-1,'expiresAt':NOW+60}
        if action=='prepare':r.update(artifactSha256=sha(artifact),artifactSize=len(artifact))
        else:r.update(prepareTicket=prep['ticket'],prepareReceiptSha256=prep['receiptSha256'],observationWindowAuthorized=True)
        return envelope(PIPE,r)
    def signed(self):
        raw=canonical(self.q);return canonical({'payload':raw.decode('ascii'),'signature':base64.b64encode(SIGN(PROTOCOL.encode()+b'\n'+raw)).decode('ascii')})
    def run_abandon(self,verify_incumbent=lambda *a:H('4'),verify_successor=lambda *a:H('5'),clock=lambda:NOW):
        return abandon(self.j,self.root,self.signed(),VERIFY,self.profile,lambda:copy.deepcopy(self.live),
            verify_incumbent,verify_successor,clock,owner_uid=os.getuid())
    def test_exact_archive_and_successor_only(self):
        original=(self.j.path/ACTIVE).read_bytes()
        r=self.run_abandon();self.assertEqual(r['kind'],'root-candidate-abandoned-v2');self.assertFalse(r['releaseAuthority'])
        self.assertEqual((self.j.path/('candidate-abandon-'+self.q['ticket']+'-active.json')).read_bytes(),original)
        self.assertFalse((self.j.path/ACTIVE).exists());self.assertFalse(list(self.j.path.glob('candidate-consumed-*')))
        with self.j.lock():self.assertEqual(abandoned_claims(self.j),{'a'*48,'b'*48})
        with self.assertRaises((Refused,FileNotFoundError)):self.run_abandon()
        with self.assertRaises(Refused):self.pipeline.prepare(self.req('prepare','d',self.old,self.art),self.art,lambda:NOW)
        with self.assertRaises(Refused):self.pipeline.prepare(self.req('prepare','d',self.new,self.art),self.art,lambda:NOW)
        self.target=self.new
        r=self.pipeline.prepare(self.req('prepare','d',self.new,self.successor),self.successor,lambda:NOW)
        self.assertEqual(r['state'],'completed')
    def test_wrong_receipt_and_after_window_refused(self):
        self.q['failureReceiptSha256']=H('0')
        with self.assertRaises(Refused):self.run_abandon()
        self.q['failureReceiptSha256']=sha(canonical(self.failed));(self.proofs/'observation-window').mkdir()
        with self.assertRaises(Refused):self.run_abandon()
        self.assertEqual(self.j._checked(ACTIVE),self.failed)
    def test_drift_and_expiry_before_durable_claim(self):
        with self.assertRaises(Refused):self.run_abandon(verify_incumbent=lambda *a:False)
        now=[NOW]
        def v(*args):now[0]=NOW+200;return H('4')
        with self.assertRaises(Refused):self.run_abandon(verify_incumbent=v,clock=lambda:now[0])
        self.assertFalse(list(self.j.path.glob('candidate-abandon-*')))
    def test_crash_after_claim_is_not_replayed(self):
        calls=[0]
        def v(*args):
            calls[0]+=1
            if calls[0]==2:raise ValueError('synthetic crash')
            return H('4')
        with self.assertRaises(ValueError):self.run_abandon(verify_incumbent=v)
        with self.assertRaises(Refused):self.run_abandon()
        self.assertTrue((self.j.path/ACTIVE).exists());self.assertTrue(list(self.j.path.glob('candidate-abandon-*-intent.json')))

if __name__=='__main__':unittest.main()
