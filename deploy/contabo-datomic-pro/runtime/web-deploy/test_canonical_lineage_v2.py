import os,pathlib,tempfile,unittest
from unittest.mock import patch
from plan_contract import canonical,sha,Refused
from phase_journal import PHASES
import canonical_lineage_v2 as c
H=lambda x:x*64
CORRECTED='a'*40
CORRECTED_TREE='b'*40
class CanonicalLineageTest(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.root=pathlib.Path(self.tmp.name).resolve();self.old=self.root/'old';self.new=self.root/'canonical';self.old.mkdir(mode=0o700)
  self.previous=self.make_terminal(self.old,'f85687b1d0325763acf900456900abac37c78ddc','v0.24.4','1'*48,H('a'),False)
  self.patch=patch.object(c,'PREVIOUS',self.previous);self.patch.start();self.addCleanup(self.patch.stop)
 def put(self,p,v,mode=0o400):
  if p.exists():p.chmod(0o600)
  p.write_bytes(canonical(v));p.chmod(mode);return sha(p.read_bytes())
 def make_terminal(self,root,source,version,ticket,plan,local):
  j=root/'journal';j.mkdir(mode=0o700);proofs=root/'proofs';proofs.mkdir(mode=0o700)
  initial={'ticket':ticket,'planSha256':plan,'sourceSha':source,'version':version,'announcement':'none','claimedAt':100,'phase':'claimed','state':'complete','receipts':[]}
  self.put(j/(ticket+'.json'),initial,0o600)
  rows=[]
  for phase in PHASES:
   d={'phase':phase,'planSha256':plan,'result':self.live if local and phase=='completed' else {}}
   rows.append({'phase':phase,'sha256':self.put(proofs/(phase+'.json'),d)})
  return self.put(j/(ticket+'-complete.json'),{**initial,'phase':'completed','receipts':rows},0o600)
 def canonical(self):
  self.new.mkdir(mode=0o700)
  self.live={'version':'v0.24.5','nodeImage':c.IMAGE,'writerImage':'sha256:'+H('1'),'claimSha256':H('2'),'enrollmentSha256':H('3'),'topologySha256':H('4')}
  old={**self.live,'claimSha256':H('5'),'enrollmentSha256':H('6'),'topologySha256':H('7')}
  m={'status':'MASTER_CORRECTED_CI_AND_PUBLIC_SOURCE_VERIFIED_NO_RELEASE','artifactSourceSha':c.ARTIFACT_SOURCE,'artifactTreeSha':c.TREE,'artifactSha256':c.ARTIFACT,
    'artifactCi':{'runId':52564886437,'artifactId':18164235185,'sha256':c.ARTIFACT},'artifactPublicManifestSha256':c.MANIFEST,
    'originalMasterSha':c.ORIGINAL_MASTER,'originalMasterTreeSha':c.TREE,'originalMasterCi':c.ORIGINAL_CI.copy(),
    'masterSourceSha':CORRECTED,'masterTreeSha':CORRECTED_TREE,'masterCi':{k:{'runId':8000+i,'headSha':CORRECTED,'conclusion':v} for i,(k,v) in enumerate(c.CI_OUTCOMES.items())},
    'correction':{'pullRequest':394,'reviewedHeadSha':c.CORRECTION_HEAD,'parents':[c.ORIGINAL_MASTER,c.CORRECTION_HEAD],'diffSha256':c.CORRECTION_DIFF,
      'changedBlobs':c.CORRECTION_BLOBS,'originalProjectionSha256':c.RUNTIME_PROJECTION,'correctedProjectionSha256':c.RUNTIME_PROJECTION,'projectionEntryCount':c.RUNTIME_ENTRIES,'builderTreeSha':c.BUILDER_TREE},
    'version':'v0.24.5','releaseAuthority':False}
  mh=self.put(self.new/'master-evidence.json',m)
  p={'sourceSha':CORRECTED,'masterTreeSha':CORRECTED_TREE,'artifactSourceSha':c.ARTIFACT_SOURCE,'artifactTreeSha':c.TREE,'artifactSha256':c.ARTIFACT,'imageId':c.IMAGE,'version':'v0.24.5','announcement':'none','releaseAuthority':False,'masterReceiptSha256':mh,'current':old}
  pin=self.put(self.new/'plan.json',p)
  terminal=self.make_terminal(self.new,CORRECTED,'v0.24.5','2'*48,pin,True)
  self.wrap={'status':'LOCAL_OWNER_AUTHORIZED_CANONICAL_RELEASE_COMPLETED','sourceSha':CORRECTED,'artifactSourceSha':c.ARTIFACT_SOURCE,'artifactSha256':c.ARTIFACT,'masterReceiptSha256':mh,'previousLegacyReceiptSha256':self.previous,'terminalReceiptSha256':terminal,'terminalAt':110,'current':self.live,'announcement':'none','v2Authority':False}
  self.put(self.new/'canonical-terminal.json',self.wrap)
  return terminal
 def verify(self,digest):return c.lineage(digest,admitted=self.old,canonical=self.new,owner_uid=os.getuid())
 def test_previous_still_eligible_without_canonical_attempt(self):
  self.assertEqual(self.verify(self.previous)[1],self.old)
 def test_canonical_terminal_exact_and_old_not_reusable(self):
  t=self.canonical();r,root,w=self.verify(t);self.assertEqual((root,r['sourceSha'],w['current']),(self.new,CORRECTED,self.live))
  with self.assertRaises(Refused):self.verify(self.previous)
 def test_incomplete_attempt_refuses_previous(self):
  self.new.mkdir(mode=0o700)
  with self.assertRaises((Refused,FileNotFoundError)):self.verify(self.previous)
 def test_bad_artifact_or_prior_refused(self):
  t=self.canonical();self.wrap['artifactSourceSha']=CORRECTED;self.put(self.new/'canonical-terminal.json',self.wrap)
  with self.assertRaises(Refused):self.verify(t)
 def test_original_failed_ci_never_relabelled(self):
  import json
  self.canonical();m=json.loads((self.new/'master-evidence.json').read_bytes());m['originalMasterCi']['52567552110']='success'
  with self.assertRaises(Refused):c.verify_master_correction(m)
 def test_correction_runtime_drift_or_reused_original_ci_denied(self):
  import json,copy
  self.canonical();m=json.loads((self.new/'master-evidence.json').read_bytes())
  for mode in ('projection','blob','run','source','failure'):
   x=copy.deepcopy(m)
   if mode=='projection':x['correction']['correctedProjectionSha256']=H('a')
   if mode=='blob':x['correction']['changedBlobs']['src/js/unsafe.cjs']=['a'*40,'b'*40]
   if mode=='run':x['masterCi']['a6-images']['runId']=52567552110
   if mode=='source':x['masterCi']['a6-images']['headSha']=c.ORIGINAL_MASTER
   if mode=='failure':x['masterCi']['a6-images']['conclusion']='failure'
   with self.assertRaises(Refused):c.verify_master_correction(x)
 def test_modified_phase_refused(self):
  t=self.canonical();self.put(self.new/'proofs'/'completed.json',{'phase':'completed'})
  with self.assertRaises(Refused):self.verify(t)
 def test_old_orphan_refused(self):
  t=self.canonical();self.put(self.old/'journal'/('3'*48+'.json'),{'ticket':'3'*48},0o600)
  with self.assertRaisesRegex(Refused,'enroll-legacy-orphan'):self.verify(t)
 def test_local_canonical_orphan_refused(self):
  t=self.canonical();self.put(self.new/'journal'/('3'*48+'.json'),{'ticket':'3'*48},0o600)
  with self.assertRaisesRegex(Refused,'enroll-legacy-orphan'):self.verify(t)
 def test_completed_orphan_ticket_mismatch_refused(self):
  t=self.canonical();j=self.new/'journal';ticket='2'*48
  import json
  claim=json.loads((j/(ticket+'.json')).read_bytes());claim['ticket']='3'*48
  self.put(j/(ticket+'.json'),claim,0o600)
  with self.assertRaisesRegex(Refused,'enroll-legacy-orphan'):self.verify(t)
if __name__=='__main__':unittest.main()
