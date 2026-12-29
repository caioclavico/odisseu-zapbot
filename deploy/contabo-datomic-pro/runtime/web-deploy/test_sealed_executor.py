import hashlib, os, pathlib, tempfile, unittest
from types import SimpleNamespace
from plan_contract import Admission, Refused, canonical, sha
from phase_journal import PHASES
from sealed_executor import SealedLocal,SCRIPTS,GUARD

class SealedExecutorTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.path=pathlib.Path(self.tmp.name).resolve();os.chmod(self.path,0o700)
  for n in ('phases','receipts','proofs'):(self.path/n).mkdir(mode=0o700)
  self.a=Admission('a'*48,'b'*64,'c'*40,'v0.24.4','none',123456789)
  self.raw=b'print("synthetic only")\n'
  for n in SCRIPTS:self.put(self.path/'phases'/(n+'.py'),self.raw)
  self.manifest=canonical({'planSha256':self.a.plan_sha,'scripts':{n:sha(self.raw) for n in SCRIPTS}})
  self.put(self.path/'phase-manifest.json',self.manifest)
  self.sealed=SealedLocal(self.path,os.getuid());self.calls=[]
 def put(self,p,raw):
  p.write_bytes(raw);os.chmod(p,0o400)
 def runner(self,args,**kw):
  self.calls.append((args,kw))
  return SimpleNamespace(returncode=0)
 def result(self,phase,**override):
  return canonical({'ticket':self.a.ticket,'planSha256':self.a.plan_sha,'phase':phase,'status':'verified','proofSha256':sha(b'{"synthetic":true}'),**override})
 def good(self,phase):
  def run(args,**kw):
   self.runner(args,**kw);self.put(self.path/'proofs'/(self.a.ticket+'-'+phase+'.json'),b'{"synthetic":true}');self.put(self.path/'receipts'/(self.a.ticket+'-'+phase+'.json'),self.result(phase))
   return SimpleNamespace(returncode=0)
  return run
 def test_exact_fixed_script_and_receipt(self):
  phase='preflight'
  got=self.sealed.run_phase(self.a,sha(self.manifest),phase,self.good(phase))
  self.assertEqual(got,sha(self.result(phase)))
  args,kw=self.calls[0];self.assertEqual(args[1:4],['-I','-B','-']);self.assertEqual(kw['input'],self.raw);self.assertNotIn('shell',kw)
  with self.assertRaises(Refused):self.sealed.run_phase(self.a,sha(self.manifest),phase,self.runner)
 def test_modified_script_manifest_symlink_and_remote_phase_refuse_before_effect(self):
  phase='writer_drained';p=self.path/'phases'/(phase+'.py')
  with self.assertRaises(Refused):self.sealed.run_phase(self.a,'e'*64,phase,self.runner)
  with self.assertRaises(Refused):self.sealed.run_phase(self.a,sha(self.manifest),'../arbitrary',self.runner)
  p.unlink();self.put(p,b'unexpected')
  with self.assertRaises(Refused):self.sealed.run_phase(self.a,sha(self.manifest),phase,self.runner)
  p.unlink();p.symlink_to(self.path/'phases'/'preflight.py')
  with self.assertRaises((Refused,OSError)):self.sealed.run_phase(self.a,sha(self.manifest),phase,self.runner)
  self.assertEqual(self.calls,[])
 def test_missing_or_incorrect_receipt_never_counts_as_success(self):
  phase='whatsapp_ready'
  with self.assertRaises((Refused,OSError)):self.sealed.run_phase(self.a,sha(self.manifest),phase,self.runner)
  def bad(*args,**kw):
   self.put(self.path/'receipts'/(self.a.ticket+'-'+phase+'.json'),self.result(phase,status='unconfirmed'))
   return SimpleNamespace(returncode=0)
  with self.assertRaises(Refused):self.sealed.run_phase(self.a,sha(self.manifest),phase,bad)
if __name__=='__main__':unittest.main()
