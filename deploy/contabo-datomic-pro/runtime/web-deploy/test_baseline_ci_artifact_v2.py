import copy,os,pathlib,tempfile,unittest
from baseline_ci_artifact_v2 import *
from github_node_pack_v2 import verify_enrollment
import test_github_node_artifact_v2 as fixture_module
from test_lifecycle_v2 import R,H
from plan_contract import Refused

class ImmutablePreviousTest(unittest.TestCase):
 def setUp(self):
  f=fixture_module.GitHubNodeArtifact();f.setUp();self.f=f
  e={**f.enrollment,'previousSourceSha':R('d'),'previousVersion':'v0.24.5',
     'baselineFileHashes':{k:sha(v) for k,v in f.new.items()}}
  self.e,self.policy=f.enrollment_check(e)
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.d=pathlib.Path(self.t.name).resolve()
 def restore(self,**kwargs):
  return restore_previous(self.e,self.policy,self.d/'previous',api=kwargs.get('api',lambda p:copy.deepcopy(self.f.responses[p])),
     download=kwargs.get('download',lambda *a:self.f.raw))
 def test_prior_successor_exact_signed_bytes(self):
  result=self.restore();self.assertEqual(result['sourceSha'],R('d'));self.assertEqual(result['artifactId'],99)
  self.assertFalse(result['releaseAuthority'])
  for k,v in self.policy.slots.items():self.assertEqual((self.d/'previous'/v.removeprefix('/app/')).read_bytes(),self.f.new[k])
 def test_manifest_data_and_signed_hash_mismatch_refused_before_allocation(self):
  self.e={**self.e,'baselineFileHashes':{**self.e['baselineFileHashes'],'bundle':H('0')}}
  with self.assertRaises(Refused):self.restore()
  self.assertFalse((self.d/'previous').exists())
 def test_wrong_artifact_bytes_or_duplicate_not_accepted(self):
  with self.assertRaises(Refused):self.restore(download=lambda *a:b'tampered')
  self.f.artifacts['total_count']=2;self.f.artifacts['artifacts'].append(copy.deepcopy(self.f.a))
  with self.assertRaises(Refused):self.restore()
  self.assertFalse((self.d/'previous').exists())
 def test_expired_wrong_source_repository_and_rerun_fail_closed(self):
  for obj,k,bad in ((self.f.a,'expired',True),(self.f.run,'head_sha',R('0')),
                      (self.f.run,'run_attempt',2),(self.f.repo,'id',0)):
   old=obj[k];obj[k]=bad
   with self.assertRaises(Refused):self.restore()
   obj[k]=old
 def test_canonical_correction_only_three_reviewed_blobs(self):
  responses={('rev-parse',ARTIFACT_SOURCE+'^{tree}'):TREE.encode(),
       ('rev-parse',CANONICAL_BASELINE+'^{tree}'):CANONICAL_CORRECTED_TREE.encode(),
       ('diff','--no-renames','--name-only','-z',ARTIFACT_SOURCE,CANONICAL_BASELINE):b'\0'.join(x.encode() for x in CORRECTION_BLOBS)+b'\0'}
  for path,(a,b) in CORRECTION_BLOBS.items():
   responses[('rev-parse',ARTIFACT_SOURCE+':'+path)]=a.encode()
   responses[('rev-parse',CANONICAL_BASELINE+':'+path)]=b.encode()
  verify_canonical_git(git_read=lambda *args:responses[args])
  responses[('diff','--no-renames','--name-only','-z',ARTIFACT_SOURCE,CANONICAL_BASELINE)]+=b'src/cljs/unsafe.cljs\0'
  with self.assertRaises(Refused):verify_canonical_git(git_read=lambda *args:responses[args])
 def test_initial_canonical_descriptor_exact(self):
  run={'id':CANONICAL_RUN_ID,'head_sha':ARTIFACT_SOURCE,'head_branch':CANONICAL_BRANCH,
       'event':'pull_request','path':CANONICAL_WORKFLOW,'status':'completed','conclusion':'success',
       'run_attempt':1,'repository':self.f.repo,'head_repository':self.f.repo}
  a={'id':CANONICAL_ARTIFACT_ID,'name':CANONICAL_NAME,'expired':False,'size_in_bytes':CANONICAL_SIZE,
     'digest':'sha256:'+ARTIFACT,'workflow_run':{'id':CANONICAL_RUN_ID,'head_sha':ARTIFACT_SOURCE,
     'head_branch':CANONICAL_BRANCH,'repository_id':REPO_ID,'head_repository_id':REPO_ID}}
  get=lambda p:run if '/runs/' in p else a
  self.assertEqual(canonical_descriptor(get),(CANONICAL_ARTIFACT_ID,CANONICAL_SIZE,ARTIFACT))
  for obj,k,bad in ((a,'id',0),(a,'digest','sha256:'+H('0')),(a,'expired',True),(run,'conclusion','failure')):
   old=obj[k];obj[k]=bad
   with self.assertRaises(Refused):canonical_descriptor(get)
   obj[k]=old
if __name__=='__main__':unittest.main()

class EmergencyBaseline(unittest.TestCase):
 def test_only_exact_emergency_predecessor_uses_original_signed_slots(self):
  from unittest.mock import patch,Mock
  import baseline_ci_artifact_v2 as m
  f=fixture_module.GitHubNodeArtifact();f.setUp();e={**f.enrollment,'previousSourceSha':m.EMERGENCY_BASELINE,'previousVersion':'v0.24.5','baselineFileHashes':{k:sha(v) for k,v in f.new.items()}};policy=f.policy
  with tempfile.TemporaryDirectory() as d:
   path=pathlib.Path(d)/'previous';api=lambda p:f.repo
   with patch.object(m,'verify_emergency_baseline',return_value={'canonicalSlotSourceSha':m.CANONICAL_BASELINE}) as em,patch.object(m,'verify_canonical_git'),patch.object(m,'canonical_descriptor',return_value=(99,len(f.raw),sha(f.raw))),patch.object(m,'canonical_files',return_value=f.new),patch.object(m,'successor_descriptor',side_effect=AssertionError('ordinary successor must not be used for exact emergency')):
    r=m.restore_previous(e,policy,path,api=api,download=lambda *a:f.raw);self.assertEqual(r['sourceSha'],m.EMERGENCY_BASELINE);self.assertEqual(r['canonicalSlotSourceSha'],m.CANONICAL_BASELINE);em.assert_called_once()
    bad={**e,'baselineFileHashes':{**e['baselineFileHashes'],'bundle':'0'*64}};with_path=pathlib.Path(d)/'bad'
    with self.assertRaises(Refused):m.restore_previous(bad,policy,with_path,api=api,download=lambda *a:f.raw)
    self.assertFalse(with_path.exists())
    with self.assertRaises(Refused):m.restore_previous({**e,'previousVersion':'v0.24.6'},policy,with_path,api=api,download=lambda *a:f.raw)
 def test_no_general_fallback_on_other_source(self):
  from unittest.mock import patch
  import baseline_ci_artifact_v2 as m
  f=fixture_module.GitHubNodeArtifact();f.setUp();e={**f.enrollment,'previousSourceSha':'f'*40,'previousVersion':'v0.24.5'}
  with tempfile.TemporaryDirectory() as d,patch.object(m,'verify_emergency_baseline',side_effect=AssertionError('other source cannot use emergency fallback')),patch.object(m,'successor_descriptor',side_effect=Refused('missing ordinary artifact')):
   with self.assertRaises(Refused):m.restore_previous(e,f.policy,pathlib.Path(d)/'previous',api=lambda p:f.repo)
