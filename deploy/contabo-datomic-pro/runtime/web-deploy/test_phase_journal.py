import os,pathlib,tempfile,unittest
from plan_contract import Admission,Refused
from phase_journal import Journal,PHASES
class JournalTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=pathlib.Path(self.tmp.name).resolve();self.j=Journal(self.path,os.getuid());self.a=Admission('a'*48,'b'*64,'c'*40,'v0.24.3','none',100)
 def test_single_flight_and_durable_intent(self):
  with self.j.lock() as j:
   j.claim(self.a,99)
   with self.assertRaises(Refused):j.claim(self.a,99)
   with self.assertRaises(Refused):j.begin('release_attempted')
   j.begin('preflight')
   with self.assertRaises(Refused):j.begin('preflight')
   with self.assertRaises(Refused):j.finish('backup_verified','d'*64)
  # New process/restart cannot overwrite the recorded in-progress intent.
  with Journal(self.path,os.getuid()).lock() as j:
   with self.assertRaises(Refused):j.claim(self.a,99)
   with self.assertRaises(Refused):j.begin('preflight')
   j.fail_preserved('reconcile-required')
   with self.assertRaises(Refused):j.begin('preflight')
 def test_complete_exact_order_and_replay_refused(self):
  with self.j.lock() as j:
   j.claim(self.a,99)
   for phase in PHASES:j.begin(phase);j.finish(phase,'d'*64)
   self.assertEqual(len(j.close_success()),64);self.assertFalse((self.path/'active.json').exists());self.assertTrue((self.path/(self.a.ticket+'-complete.json')).exists())
   with self.assertRaises(Refused):j.claim(self.a,99)
 def test_invalid_directory_and_lock_required(self):
  with self.assertRaises(Refused):self.j.claim(self.a,99)
  os.chmod(self.path,0o755)
  with self.assertRaises(Refused):Journal(self.path,os.getuid())
  os.chmod(self.path,0o700)
 def test_competing_executor_refused(self):
  with self.j.lock():
   with self.assertRaises(Refused):
    with Journal(self.path,os.getuid()).lock():pass
 def test_expired_ticket(self):
  with self.j.lock() as j:
   with self.assertRaises(Refused):j.claim(self.a,100)
if __name__=='__main__':unittest.main()
