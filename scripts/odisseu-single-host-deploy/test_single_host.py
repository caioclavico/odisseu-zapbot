import os,pathlib,tempfile,time,unittest,json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from contract import *
from linux_fixture import LinuxFixture
from orchestrator import Coordinator
from journal import read,Journal

class Tests(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.tmp.name).resolve();self.j=self.root/'journal';self.j.mkdir(mode=0o700)
    self.owner=Ed25519PrivateKey.generate();self.signer=Ed25519PrivateKey.generate();self.artifact=b'fixture reviewed candidate';self.schema=b'fixture backward compatible';self.now=int(time.time())
    self.p={'protocol':PROTOCOL,'operationId':'a'*64,'hostEnrollmentSha256':'b'*64,'priorSourceSha':'1'*40,'candidateSourceSha':'2'*40,'artifactSha256':sha(self.artifact),'priorImageDigest':'sha256:'+'3'*64,'candidateImageDigest':'sha256:'+'4'*64,'schemaPolicySha256':sha(self.schema),'createdAt':self.now,'expiresAt':self.now+60}
    self.ap=seal({'protocol':PROTOCOL+'-owner','action':'deploy-reviewed-artifact','operationId':self.p['operationId'],'planSha256':digest(self.p),'approvedAt':self.now,'expiresAt':self.now+60},self.owner)
    self.backend=None
 def tearDown(self):
    if self.backend:self.backend.close()
    self.tmp.cleanup()
 def build(self,**kw):
    self.backend=LinuxFixture(self.root,self.p,self.artifact,self.schema,**kw);return Coordinator(self.j,self.backend,self.owner.public_key(),self.signer,lambda:self.now)
 def test_actual_ready_and_exclusion(self):
    c=self.build();old=self.backend.prior
    self.backend.write(old);r=c.run(self.p,self.ap)
    self.assertEqual(r['outcome'],'ready');self.assertGreaterEqual(self.backend.pending503,4)
    self.assertFalse(old.alive());self.assertFalse(old.credential)
    with self.assertRaises(ValueError):self.backend.write(old)
    self.backend.write(self.backend.candidate)
    self.assertEqual(c.run(self.p,self.ap),r);self.assertEqual(self.backend.apply_count['activate-candidate'],1)
 def test_actual_failed_candidate_rolls_back_without_restore_overwrite(self):
    c=self.build(fail=True);r=c.run(self.p,self.ap)
    self.assertEqual(r['outcome'],'rolled-back');self.assertFalse(self.backend.candidate.alive());self.assertFalse(self.backend.candidate.credential);self.assertTrue(self.backend.exclusive())
    with self.assertRaises(ValueError):self.backend.write(self.backend.candidate)
    self.backend.write(self.backend.prior)
 def test_actual_crash_reconciles_consumed_activation_without_replay(self):
    c=self.build();self.backend.inject='activate-candidate'
    with self.assertRaises(SystemExit):c.run(self.p,self.ap)
    live=self.backend.candidate.proc.pid;self.backend.inject=None;self.now+=120
    c2=Coordinator(self.j,self.backend,self.owner.public_key(),self.signer,lambda:self.now)
    r=c2.run(self.p,self.ap)
    self.assertEqual(r['outcome'],'ready');self.assertEqual(self.backend.candidate.proc.pid,live);self.assertEqual(self.backend.apply_count['activate-candidate'],1)
 def test_unsafe_schema_stops_before_fence(self):
    c=self.build(rollback_safe=False);r=c.run(self.p,self.ap)
    self.assertEqual(r['outcome'],'refused');self.assertTrue(self.backend.prior.alive());self.assertFalse(self.backend.prior.drained);self.assertIsNone(self.backend.candidate)
 def test_no_forged_approval(self):
    c=self.build();self.ap['payload']['planSha256']='0'*64
    with self.assertRaises(Exception):c.run(self.p,self.ap)
    self.assertEqual(self.backend.apply_count,{})
 def test_actual_sigkill_durable_intent_and_no_concurrent_lock(self):
    import signal
    c=self.build();rd,wr=os.pipe();pid=os.fork()
    if pid==0:
      os.close(rd)
      with Journal(self.j,self.p,self.ap,self.owner.public_key(),self.signer,lambda:self.now) as j:
        j.append('preflight','intent',{'phase':'preflight','planSha256':digest(self.p)})
        os.write(wr,b'1');signal.pause()
      os._exit(1)
    os.close(wr)
    try:
      self.assertEqual(os.read(rd,1),b'1')
      with self.assertRaises(BlockingIOError):c.run(self.p,self.ap)
      os.kill(pid,signal.SIGKILL);os.waitpid(pid,0);pid=None
      r=c.run(self.p,self.ap);self.assertEqual(r['outcome'],'ready');self.assertEqual(self.backend.apply_count['preflight'],1)
    finally:
      os.close(rd)
      if pid is not None:os.kill(pid,signal.SIGKILL);os.waitpid(pid,0)
 def test_expired_unclaimed_approval_refuses_before_effect(self):
    c=self.build();self.now+=61
    with self.assertRaises(ValueError):c.run(self.p,self.ap)
    self.assertEqual(self.backend.apply_count,{})
 def test_tampered_journal_no_replay(self):
    c=self.build();r=c.run(self.p,self.ap);f=self.j/('op-'+self.p['operationId'])/'event-00000002.json';v=read(f);v['evidence']['artifactVerified']=False;f.write_bytes(canonical(v))
    with self.assertRaises(Exception):c.run(self.p,self.ap)
    self.assertEqual(self.backend.apply_count['activate-candidate'],1)
if __name__=='__main__':unittest.main()
