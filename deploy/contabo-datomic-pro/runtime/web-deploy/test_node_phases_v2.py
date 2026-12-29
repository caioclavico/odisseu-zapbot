import copy,os,pathlib,tempfile,unittest
from node_phases_v2 import *
from test_lifecycle_v2 import live,plan,candidate,H,I,R
from plan_contract import Refused
class NodePhasesTest(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.d=pathlib.Path(t.name).resolve()
  self.proof=self.d/'proof';self.proof.mkdir(mode=0o700)
  s=live();new=candidate(live('v0.24.5','d','d'))
  self.p=plan(s,new);self.state={k:v for k,v in s.items() if k!='writerOpen'}
  self.state.update(writerPhase='open',childAbsent=False,activeReads=0,activeWrites=0,admittedWrites=0,completedWrites=0,failedWrites=0,releaseMarker=True,telemetryFresh=True,witnessFresh=True,receiptSha256=H('7'))
  encrypted={'backupSha256':H('9'),'rowSha256':H('8'),'releaseAuthority':False}
  exclusive(self.proof/'encrypted-v2.json',canonical(encrypted));raw=canonical({'sealedBackupSha256':H('9')})
  exclusive(self.proof/'restore-v2.json',raw);self.p['proofs']['restore']=sha(raw)
  def drain(p):self.state.update(writerPhase='frozen',ready=False,childAbsent=True);return H('a')
  def readmit(p,frozen):
   self.state['identity']={**new,'enrollmentSha256':H('1'),'topologySha256':H('2'),'claimSha256':H('3')}
   self.state.update(releaseMarker=False,witnessFresh=False);return H('b')
  def start(p,frozen):self.state['witnessFresh']=True;return H('c')
  def release(p,frozen):self.state.update(writerPhase='open',releaseMarker=True,ready=True,childAbsent=False);return H('d')
  def repin(p,frozen):self.state['telemetryFresh']=True;return H('e')
  controls=Controls(lambda:copy.deepcopy(self.state),drain,lambda s:(H('f'),I('f')),readmit,start,release,repin)
  self.a=NodePhases(self.d,self.proof,controls,os.getuid(),snapshot=lambda pg,d:(d/'dump',{'rowSha256':H('8')}),seal=lambda *a:encrypted,archive=lambda d,r:{'digest':r['backupSha256']},budget=lambda _:None)
 def test_complete_all_phases_no_live_effects(self):
  cp=None
  for k in PHASES:
   if k=='release_attempted':self.assertTrue(self.a.fresh_release_guard(self.p,cp))
   r=self.a.phases()[k](self.p,cp);self.assertTrue(r.guard)
   if k=='checkpoint_verified':cp=r.checkpoint
  self.assertEqual(len(list((self.d/sha(canonical(self.p))).glob('*.json'))),10)
 def test_frozen_not_drained_and_false_source_and_unsupported_schema(self):
  self.a.preflight(self.p,None)
  self.a.writer_drained(self.p,None);self.state['activeReads']=1
  with self.assertRaises(Refused):self.a.checkpoint_verified(self.p,None)
  self.state['sourceRetired']=False
  with self.assertRaises(Refused):self.a.state(self.p)
  p=copy.deepcopy(self.p);p['schemaChange']=True
  with self.assertRaises(Refused):self.a.check_plan(p)
if __name__=='__main__':unittest.main()
