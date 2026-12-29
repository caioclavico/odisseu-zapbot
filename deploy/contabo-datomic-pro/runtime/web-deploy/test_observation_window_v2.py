import copy,pathlib,tempfile,unittest,os
from observation_window_v2 import observe_window,verify_window_receipt,reconcile_resume_readonly
from plan_contract import Refused,sha

class WindowTest(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.root=pathlib.Path(self.t.name).resolve()/'window'
  self.phase='open';self.calls=[];self.t0=0;self.seq=0;self.bases={'pokemon':100,'platform':200}
  self.stable={'identity':{'claim':'fixture'},'controllerPid':1,'holders':{'writer':{'pid':2}},'releaseMarkerSha256':'a'*64}
  self.closed=True;self.scan_error=None;self.resume_error=False;self.drift=False;self.enter_error=False
 def authority(self):
  return {'stable':copy.deepcopy(self.stable),'witnessFresh':True,'nodeRunning':True,'ready':True}
 def status(self):
  return {'phase':self.phase,'activeReads':0,'activeWrites':0,'admittedWrites':7,'completedWrites':7,'failedWrites':0}
 def mutation(self,mode):
  self.calls.append(mode)
  if mode=='enter':
   self.phase='quiescent'
   if self.enter_error:raise Refused('synthetic-enter-uncertain')
  if mode=='freeze':self.phase='frozen'
  if mode=='resume':
   self.phase='open'
   if self.resume_error:raise Refused('synthetic-resume-response-lost')
 def witness(self):
  self.seq+=1;return {'bases':copy.deepcopy(self.bases),'witnessSha256':f'{self.seq:064x}'}
 def scan(self):
  self.assertEqual(self.phase,'frozen');self.assertTrue((self.root/'frozen.json').exists())
  cp={'basis':copy.deepcopy(self.bases),'databases':{'pokemon':'a'*64,'platform':'b'*64},'snapshotSha256':'c'*64}
  if self.drift:self.bases['platform']+=1
  if self.scan_error:raise self.scan_error
  return {'checkpoint':cp,'receiptSha256':'d'*64,'schemaSha256':'e'*64}
 def run_window(self):
  return observe_window(self.root,authority=self.authority,status=self.status,mutate=self.mutation,
    witness=self.witness,scan=self.scan,scan_terminal=lambda:self.closed,
    clock=lambda:self.t0,pause=lambda n:setattr(self,'t0',self.t0+n),owner_uid=os.getuid())
 def test_exact_freeze_scan_resume_single_authority(self):
  r=self.run_window();self.assertEqual(r['checkpoint']['basis'],self.bases)
  self.assertEqual(self.calls,['enter','freeze','resume']);self.assertEqual(self.phase,'open')
  self.assertTrue((self.root/'resume-complete.json').exists())
  terminal=self.root/'window-complete.json'
  self.assertTrue(verify_window_receipt(self.root,sha(terminal.read_bytes()),r['receiptSha256'],os.getuid()))
  broken=self.root/'frozen.json';broken.chmod(0o600);broken.write_bytes(b'bad');broken.chmod(0o400)
  with self.assertRaises(Refused):verify_window_receipt(self.root,sha(terminal.read_bytes()),r['receiptSha256'],os.getuid())
  with self.assertRaises(Refused):self.run_window()
  self.assertEqual(self.calls,['enter','freeze','resume'])
 def test_after_scan_basis_drift_never_resume(self):
  self.drift=True
  with self.assertRaisesRegex(Refused,'resume-basis-drift'):self.run_window()
  self.assertEqual(self.calls,['enter','freeze']);self.assertEqual(self.phase,'frozen')
  self.assertTrue((self.root/'resume-refusal.json').exists())
 def test_scanner_refusal_terminal_safe_resume_still_refuses_enrollment(self):
  self.scan_error=Refused('admitted-native-scan')
  with self.assertRaisesRegex(Refused,'admitted-native-scan'):self.run_window()
  self.assertEqual(self.calls,['enter','freeze','resume']);self.assertEqual(self.phase,'open')
  self.assertTrue((self.root/'failure.json').exists())
  self.assertTrue((self.root/'resume-complete.json').exists())
  self.assertFalse((self.root/'observation.json').exists())
 def test_scanner_uncertain_never_resume(self):
  self.closed=False;self.scan_error=Refused('admitted-native-scan')
  with self.assertRaisesRegex(Refused,'needs-reconciliation'):self.run_window()
  self.assertEqual(self.calls,['enter','freeze']);self.assertEqual(self.phase,'frozen')
 def test_enter_unknown_never_repeat_or_resume(self):
  self.enter_error=True
  with self.assertRaisesRegex(Refused,'enter-uncertain'):self.run_window()
  self.assertEqual(self.calls,['enter']);self.assertTrue((self.root/'enter-intent.json').exists())
  self.assertFalse((self.root/'freeze-intent.json').exists())
 def test_resume_response_lost_no_repeat(self):
  self.resume_error=True
  with self.assertRaisesRegex(Refused,'response-lost'):self.run_window()
  self.assertEqual(self.calls,['enter','freeze','resume'])
  self.assertTrue((self.root/'resume-intent.json').exists())
  self.assertFalse((self.root/'resume-complete.json').exists())
  self.assertEqual(reconcile_resume_readonly(self.root,expected_intent=sha((self.root/'intent.json').read_bytes()),
    authority=self.authority,status=self.status,owner_uid=os.getuid())['status'],'SAME_AUTHORITY_RESUME_ALREADY_OPEN_RECONCILED_NO_RELEASE')
  self.assertFalse((self.root/'window-complete.json').exists())
  with self.assertRaises(Refused):self.run_window()
  self.assertEqual(self.calls,['enter','freeze','resume'])
 def test_authority_drift_during_scan_blocks_resume(self):
  original=self.scan
  def drift():
   result=original();self.stable['controllerPid']=99;return result
  self.scan=drift
  with self.assertRaisesRegex(Refused,'authority-drift'):self.run_window()
  self.assertEqual(self.calls,['enter','freeze'])

if __name__=='__main__':unittest.main()
