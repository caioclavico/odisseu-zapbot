import json,os,pathlib,tempfile,unittest
from plan_contract import canonical,sha,Refused
from preparation_bridge import cycle
from release_transport import prep_cycle

class Key:
 def sign(self,msg):return b'x'*64
class Prep(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.base=pathlib.Path(self.tmp.name).resolve();os.chmod(self.base,0o700)
  for name in ('preparation','candidates','inbox','out'):(self.base/name).mkdir(mode=0o700)
  self.raw=b'fake ZIP';self.now=100;self.t={'protocol':'odisseu-contabo-preparation-v1','ticket':'f'*48,'action':'prepare-node-only','sourceSha':'a'*40,'version':'v0.24.4','artifactId':101,'artifactSize':len(self.raw),'artifactSha256':sha(self.raw),'issuedAt':90,'expiresAt':150}
  self.ticket=canonical({'payload':canonical(self.t).decode(),'signature':'a'*86}).decode();self.calls=[]
 def send(self,route,raw,token):
  self.calls.append((route,json.loads(raw)))
  if route=='poll':return 200,{'state':'prepare-poll','job':{'ticket':self.t['ticket'],'envelope':self.ticket}}
  if route=='artifact':return 200,self.raw
  raise AssertionError(route)
 def stage(self):
  return prep_cycle(Key(),'fake',self.base/'out',self.base/'inbox',lambda:self.now,self.send)
 def test_stage_only_then_root_durable_no_retry(self):
  self.assertEqual(self.stage(),'PREPARATION_ARTIFACT_STAGED_NO_AUTHORITY')
  self.assertEqual((self.base/'inbox'/'prepare-artifact.zip').read_bytes(),self.raw)
  calls=[];proofs=[]
  def build(d,t,blob,guard,owner_uid):
   calls.append((t,blob));return {'status':'PUBLIC_SOURCE_NODE_CANDIDATE_BUILT_NO_RELEASE','releaseAuthority':False,'sourceSha':t['sourceSha']}
  def run():
   return cycle(self.base,self.base/'inbox',os.getuid(),lambda *x:True,Key(),lambda n,b:proofs.append(json.loads(b)),lambda:None,lambda:self.now,build,os.getuid())
  self.assertEqual(run(),'PREPARATION_COMPLETED_NO_RELEASE')
  self.now=1000
  self.assertEqual(run(),'PREPARATION_COMPLETED_NO_RELEASE')
  self.assertEqual(len(calls),1);self.assertEqual(len(proofs),2)
  self.assertEqual(json.loads(proofs[-1]['data'])['state'],'completed')
  self.assertNotEqual(proofs[0]['nonce'],proofs[1]['nonce'])
 def test_bad_signature_or_tamper_never_calls_builder(self):
  self.stage()
  def no(*a,**k):raise AssertionError('builder called')
  def run(verify):
   return cycle(self.base,self.base/'inbox',os.getuid(),verify,Key(),no,no,lambda:self.now,no,os.getuid())
  with self.assertRaises(Refused):run(lambda *x:False)
  (self.base/'inbox'/'prepare-artifact.zip').write_bytes(b'bad bytes')
  with self.assertRaises(Refused):run(lambda *x:True)
 def test_failure_preserved_and_not_retried(self):
  self.stage();calls=[];proofs=[]
  def build(*a,**k):calls.append(1);raise ValueError('synthetic failure')
  def run():
   return cycle(self.base,self.base/'inbox',os.getuid(),lambda *x:True,Key(),lambda n,b:proofs.append(json.loads(b)),lambda:None,lambda:self.now,build,os.getuid())
  self.assertEqual(run(),'PREPARATION_FAILED_PRESERVED_NO_RELEASE')
  self.assertEqual(run(),'PREPARATION_FAILED_PRESERVED_NO_RELEASE')
  self.assertEqual(len(calls),1)
  self.assertEqual(json.loads(proofs[-1]['data'])['state'],'failed-preserved')
 def test_transport_disabled_and_hash_reject(self):
  self.assertEqual(prep_cycle(Key(),'fake',self.base/'out',self.base/'inbox',lambda:self.now,lambda *a:(503,{'state':'preparation-not-enrolled'})),'PREPARATION_DISABLED')
  self.t['artifactSha256']='c'*64
  self.ticket=canonical({'payload':canonical(self.t).decode(),'signature':'a'*86}).decode()
  with self.assertRaises(ValueError):self.stage()
  self.assertFalse((self.base/'inbox'/'prepare-ticket.json').exists())
if __name__=='__main__':unittest.main()
