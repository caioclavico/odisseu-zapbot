"""Reuse actual existing repository fixtures and validators without network."""
import copy,unittest,time,tempfile,pathlib
from contract import PROTOCOL,canonical,sha
from admission_bridge import node_only_preflight
from test_github_node_artifact_v2 import GitHubNodeArtifact
from test_lifecycle_v2 import H,R,I
from test_node_successor_v2 import FakeDocker
class BridgeTests(unittest.TestCase):
 def setUp(self):
    x=GitHubNodeArtifact();x.setUp();self.x=x;self.now=int(time.time())
    self.candidate={k:copy.deepcopy(x.state['identity'][k]) for k in ('revision','version','images','schemaSha256')}
    self.candidate['revision']=R('d');self.candidate['version']='v0.24.5';self.candidate['images']['node']=I('d')
    schema=canonical({'mode':'node-only-unchanged-schema','schemaSha256':self.candidate['schemaSha256'],'rollbackCompatible':True})
    self.p={'protocol':PROTOCOL,'operationId':H('a'),'hostEnrollmentSha256':H('3'),'priorSourceSha':R('a'),'candidateSourceSha':R('d'),'artifactSha256':sha(x.raw),'priorImageDigest':I('a'),'candidateImageDigest':I('d'),'schemaPolicySha256':sha(schema),'createdAt':self.now,'expiresAt':self.now+60}
    docker=FakeDocker(x.old,I('a'))
    # Exercise the existing built receipt and offline image proof routines
    # with their existing FakeDocker and exact synthetic artifact bytes.
    from node_successor_v2 import build,verify_images
    from test_node_successor_v2 import FIXTURE
    from plan_contract import decode
    x.state['node']=H('c')
    with tempfile.TemporaryDirectory() as t:
      path=pathlib.Path(t).resolve()
      build(path,x.ticket,x.raw,x.policy,lambda:copy.deepcopy(x.state),lambda *a:x.verify(),docker=docker,owner_uid=__import__('os').getuid(),budget=lambda _:None)
      built=decode((path/x.ticket['sourceSha']/'built-v2.json').read_bytes())
      proofdir=path/'proof';proofdir.mkdir(mode=0o700)
      offline=verify_images(proofdir,built,x.policy,FIXTURE,lambda:copy.deepcopy(x.state),docker=docker,owner_uid=__import__('os').getuid(),budget=lambda _:None)
    self.kw={'built_receipt':built,'offline_proof':offline,'current' :x.state,'candidate':self.candidate,'artifact':x.raw,'version':'v0.24.5','previous_slots':x.old,'node_policy':x.policy,'github_api':lambda path:copy.deepcopy(x.responses[path]),'workflow_sha':sha(x.workflow),'builder_tree':R('4'),'host_enrollment':H('3'),'schema_policy_raw':schema,'parent_image':docker.inspect('image',I('a')),'candidate_image':docker.inspect('image',I('d')),'storage_sha':H('5')}
 def test_actual_legacy_provenance_and_node_delta(self):
    e=node_only_preflight(self.p,**self.kw);self.assertEqual(e['provenanceSha256'],self.x.verify());self.assertTrue(e['artifactVerified'])
 def test_wrong_schema_writer_or_host_refuse(self):
    for name,v in [('host_enrollment',H('6')),('schema_policy_raw',b'wrong')]:
      with self.assertRaises(ValueError):node_only_preflight(self.p,**{**self.kw,name:v})
    self.candidate['images']['writer']=I('e')
    with self.assertRaises(ValueError):node_only_preflight(self.p,**self.kw)
 def test_wrong_image_build_or_offline_receipt_refuse(self):
    for field in ('built_receipt','offline_proof'):
      bad=copy.deepcopy(self.kw[field]);bad['releaseAuthority']=True
      with self.assertRaises(ValueError):node_only_preflight(self.p,**{**self.kw,field:bad})
 def test_wrong_master_or_modified_prior_slot_refuse(self):
    self.x.old['bundle']=b'drift'
    with self.assertRaises(ValueError):node_only_preflight(self.p,**self.kw)
