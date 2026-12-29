import os,pathlib,tempfile,unittest
from plan_contract import Admission,Refused
from phase_journal import Journal,PHASES
from coordinator import Coordinator,LocalAdapters
class CoordinatorTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=pathlib.Path(self.tmp.name).resolve();self.j=Journal(self.path,os.getuid());self.a=Admission('a'*48,'b'*64,'c'*40,'v0.24.3','none',100);self.seen=[]
 def adapters(self,fail=None,guard=True):
  def fn(phase):
   def run(a):
    self.assertEqual(a,self.a);s=self.j._checked('active.json');self.assertEqual((s['phase'],s['state']),(phase,'in-progress'));self.seen.append(phase)
    if phase==fail:raise RuntimeError('synthetic failure')
    return 'd'*64
   return run
  return LocalAdapters(**{phase:fn(phase) for phase in PHASES},fresh_release_guard=lambda _:guard)
 def test_all_phases_intent_before_effect_and_exact_receipt(self):
  result=Coordinator(self.j,self.adapters()).publish(lambda:self.a,lambda:99);self.assertEqual(len(result),64);self.assertEqual(self.seen,list(PHASES));self.assertFalse((self.path/'active.json').exists())
 def test_guard_blocks_release_without_fallback(self):
  with self.assertRaises(Refused):Coordinator(self.j,self.adapters(guard=False)).publish(lambda:self.a,lambda:99)
  self.assertNotIn('release_attempted',self.seen);self.assertEqual(self.j._checked('active.json')['state'],'failed-preserved')
 def test_failure_after_release_never_auto_retries(self):
  with self.assertRaises(RuntimeError):Coordinator(self.j,self.adapters(fail='whatsapp_ready')).publish(lambda:self.a,lambda:99)
  self.assertEqual(self.seen.count('release_attempted'),1);self.assertNotIn('telemetry_restored',self.seen)
  with self.assertRaises(Refused):Coordinator(self.j,self.adapters()).publish(lambda:self.a,lambda:99)
  self.assertEqual(self.seen.count('release_attempted'),1)
 def test_admission_failure_does_not_call_any_adapter(self):
  def invalid():raise Refused('invalid-site-signature')
  with self.assertRaises(Refused):Coordinator(self.j,self.adapters()).publish(invalid,lambda:99)
  self.assertEqual(self.seen,[]);self.assertFalse((self.path/'active.json').exists())
if __name__=='__main__':unittest.main()
