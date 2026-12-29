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
  def acquire(folder,state):
   from observation_window_v2 import observe_window
   phase=['open'];seq=[0];cp=state['checkpoint'];w=folder/'observation-window'
   def status():return {'phase':phase[0],'activeReads':0,'activeWrites':0,'admittedWrites':0,'completedWrites':0,'failedWrites':0}
   def mutate(mode):phase[0]={'enter':'quiescent','freeze':'frozen','resume':'open'}[mode]
   def witness():seq[0]+=1;return {'bases':cp['basis'],'witnessSha256':f'{seq[0]:064x}'}
   def capture():
    digest=exclusive(folder/'native-source-evidence.json',canonical({'checkpoint':cp,'status':'NATIVE_SOURCE_CHECKPOINT_VERIFIED_NO_RELEASE','releaseAuthority':False}))
    return {'checkpoint':cp,'nativeIds':{},'receiptSha256':digest,'raw':self.root/'fake','snapshot':self.snap}
   result=observe_window(w,authority=lambda:{'stable':{'fixture':True},'witnessFresh':True,'nodeRunning':True,'ready':True},
       status=status,mutate=mutate,witness=witness,scan=capture,scan_terminal=lambda:True,owner_uid=os.getuid())
   return {**result,'windowReceiptSha256':sha((w/'window-complete.json').read_bytes())}
  return prove(self.root,self.built,h.policy,FIXTURE,lambda:copy.deepcopy(h.state),native or self.native,lambda s:(H('e'),I('e')),acquire_snapshot=acquire,owner_uid=os.getuid(),docker=h.docker,budget=lambda _:None,restore_fn=lambda *a,**kw:self.restored,seal_fn=lambda *a:self.encrypted)
 def test_proof_records_and_plan(self):
  result=self.run_proof();active={'stage':'proved','releaseAuthority':False,'profileSha256':self.h.policy.profile_sha,'sourceSha':self.h.ticket['sourceSha'],'version':self.h.ticket['version'],'current':self.built['current'],'candidate':self.built['candidate'],**result}
  profile=LocalProfile(self.h.policy.profile_sha,frozenset(['node']))
  p=decode(plan_from_proofs(active,self.root/'proofs',profile,1000,os.getuid()))
  self.assertEqual(p['changedRoles'],['node']);self.assertFalse(p['schemaChange'])
  from lifecycle_proofs_v2 import RootProofs
  self.assertTrue(RootProofs(self.root,os.getuid()).verify(p))
  f=self.root/'proofs'/'snapshot-v2.json';f.chmod(0o600);f.write_bytes(canonical({'rowSha256':H('0')}));f.chmod(0o400)
  with self.assertRaises(Refused):RootProofs(self.root,os.getuid()).verify(p)
 def test_native_receipt_required_even_if_kvs_passed(self):
  def bad(*a):
   row=self.native(*a);row['checkpoint']=copy.deepcopy(row['checkpoint']);row['checkpoint']['basis']['pokemon']+=1;return row
  with self.assertRaises(Refused):self.run_proof(bad)
  self.assertFalse((self.root/'proofs'/'proof-pins-v2.json').exists())
if __name__=='__main__':unittest.main()
