import os,pathlib,tempfile,unittest,base64
from types import SimpleNamespace
from plan_contract import canonical,sha,Refused,PROTOCOL
from root_admission import RootAdmission,PROOF_FIELDS
from sealed_executor import SCRIPTS
class RootTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.p=pathlib.Path(self.tmp.name).resolve();os.chmod(self.p,0o700)
  for n in ('proofs','journal','phases','receipts'):(self.p/n).mkdir(mode=0o700)
  self.now=1000;self.code=b'# synthetic\n';self.live=dict(enrollment='a'*64,topology='b'*64,claim='c'*64,node_image='sha256:'+'d'*64,writer_image='sha256:'+'e'*64,source_physically_retired=True,ready=True,checkpoint_sha=sha(b'{}'))
  self.plan=dict(protocol=PROTOCOL,sourceSha='a'*40,version='v0.24.4',currentEnrollmentSha256=self.live['enrollment'],currentTopologySha256=self.live['topology'],currentClaimSha256=self.live['claim'],currentNodeImage=self.live['node_image'],currentWriterImage=self.live['writer_image'],candidateNodeImage='sha256:'+'f'*64,candidateWriterImage=self.live['writer_image'],createdAt=990,expiresAt=1100,announcement=dict(mode='none',audience=None,previewSha256=None))
  for n in PROOF_FIELDS:
   self.put(self.p/'proofs'/(n+'.json'),b'{}');self.plan[n]=sha(b'{}')
  raw=canonical(self.plan);self.ph=sha(raw);self.put(self.p/'plan.json',raw)
  man=canonical(dict(planSha256=self.ph,scripts={n:sha(self.code) for n in SCRIPTS}));self.put(self.p/'phase-manifest.json',man)
  self.put(self.p/'live-probe.py',self.code)
  ci=canonical(dict(sourceSha=self.plan['sourceSha'],version=self.plan['version'],status='CI_VERIFIED',workflows=[123,456]));self.put(self.p/'master-ci.json',ci)
  self.cfg=dict(planSha256=self.ph,phaseManifestSha256=sha(man),liveProbeSha256=sha(self.code),masterReceiptSha256=sha(ci),siteSPKI='test',siteKeySha256='a'*64)
  self.put(self.p/'admission.json',canonical(self.cfg))
  self.a=RootAdmission(self.p,lambda *_:lambda *_:False,os.getuid())
 def put(self,p,raw):
  if p.exists():p.unlink()
  p.write_bytes(raw);os.chmod(p,0o400)
 def runner(self,*args,**kw):return SimpleNamespace(returncode=0,stdout=canonical(self.live))
 def test_readiness_requires_live_exact_proof_and_CI(self):
  self.assertEqual(self.a.readiness(self.now,self.runner)['planSha256'],self.ph)
  self.live['ready']=False
  with self.assertRaises(Refused):self.a.readiness(self.now,self.runner)
  self.live['ready']=True
  self.put(self.p/'proofs'/'backupReceiptSha256.json',b'{"wrong":1}')
  with self.assertRaises(Refused):self.a.readiness(self.now,self.runner)
 def test_unresolved_journal_blocks_readiness(self):
  self.put(self.p/'journal'/'active.json',b'{}')
  with self.assertRaises(Refused):self.a.readiness(self.now,self.runner)
 def test_bad_site_ticket_no_claim(self):
  q=canonical(dict(payload='{}',signature=base64.urlsafe_b64encode(b'x'*64).rstrip(b'=').decode()))
  with self.assertRaises(Refused):self.a.publish(q,lambda:self.now,self.runner)
  self.assertFalse((self.p/'journal'/'active.json').exists())
if __name__=='__main__':unittest.main()
