import copy,os,pathlib,tempfile,unittest
from node_proofs_v2 import *
import test_node_successor_v2 as helper_module
from test_node_successor_v2 import FIXTURE
from test_lifecycle_v2 import H,I,LocalProfile
from plan_contract import Refused
class NodeProofTest(unittest.TestCase):
 def setUp(self):
  helper=helper_module.NodeSuccessorTest();helper.setUp();self.addCleanup(helper.doCleanups)
  self.h=helper;helper.make()
  self.root=helper.path/helper.ticket['sourceSha'];self.built=decode((self.root/'built-v2.json').read_bytes())
  self.snap={'rowSha256':H('8')};self.restored={'status':'ISOLATED_KVS_RESTORE_PARITY_PASS','releaseAuthority':False,'image':I('e')}
  self.encrypted={'status':'KVS_BACKUP_ENCRYPTED_VERIFIED_LOCAL_ONLY','releaseAuthority':False,'rowSha256':H('8'),'backupSha256':H('9')}
 def native(self,d,raw,snapshot,restored,cp):
  return {'checkpoint':cp,'nativeReceiptSha256':H('2'),'restoredKvsSha256':H('8'),'isolated':True,'noRuntimeMutation':True}
 def run_proof(self,native=None):
  h=self.h
  return prove(self.root,self.built,h.policy,FIXTURE,lambda:copy.deepcopy(h.state),native or self.native,lambda s:(H('e'),I('e')),owner_uid=os.getuid(),docker=h.docker,budget=lambda _:None,snapshot_fn=lambda *a:(self.root/'fake',self.snap),restore_fn=lambda *a,**kw:self.restored,seal_fn=lambda *a:self.encrypted)
 def test_proof_records_and_plan(self):
  result=self.run_proof();active={'stage':'proved','releaseAuthority':False,'profileSha256':self.h.policy.profile_sha,'sourceSha':self.h.ticket['sourceSha'],'version':self.h.ticket['version'],'current':self.built['current'],'candidate':self.built['candidate'],**result}
  profile=LocalProfile(self.h.policy.profile_sha,frozenset(['node']))
  p=decode(plan_from_proofs(active,self.root/'proofs',profile,1000,os.getuid()))
  self.assertEqual(p['changedRoles'],['node']);self.assertFalse(p['schemaChange'])
 def test_native_receipt_required_even_if_kvs_passed(self):
  def bad(*a):
   row=self.native(*a);row['checkpoint']=copy.deepcopy(row['checkpoint']);row['checkpoint']['basis']['pokemon']+=1;return row
  with self.assertRaises(Refused):self.run_proof(bad)
  self.assertFalse((self.root/'proofs'/'proof-pins-v2.json').exists())
if __name__=='__main__':unittest.main()
