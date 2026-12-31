import copy,os,pathlib,tempfile,types,unittest
from root_service_v2 import *
from test_lifecycle_v2 import live,candidate,plan,proof_records,pin,H,R,NOW,envelope as signed,VERIFY,ticket as release_ticket
import test_lifecycle_v2 as lf
from candidate_pipeline_v2 import CandidatePipeline,TrustedPipeline,PROTOCOL as PIPE
from machine_v2 import envelope as machine
class Key:
 def sign(self,raw):return lf.SIGN(raw)
class Runtime:
 def __init__(self,h,root):
  self.h=h;self.root=root;self.j=h.j;self.profile=h.profile;self.verify=VERIFY
  self.next=candidate(live('v0.24.5','9','9'));self.p=plan(h.live,self.next);pin(self.p,proof_records(self.p))
  self.e=types.SimpleNamespace(verify_consumed=lambda p,t,s:s['identity']['version']==p['version'],
    verify_legacy_terminal=lambda digest,s:digest==H('a'))
  self.pipeline=CandidatePipeline(h.j,h.profile,TrustedPipeline(lambda *a:True,self.observe,
    lambda *a:{'candidate':self.next,'buildReceiptSha256':H('1')},
    lambda *a:{'checkpoint':self.p['checkpoint'],'proofsSha256':sha(canonical(self.p['proofs']))},self.e.verify_consumed),VERIFY)
 def observe(self):return copy.deepcopy(self.h.live)
 def observe_heartbeat(self):return self.observe()
 def baseline_rotation(self,terminal):return canonical({'synthetic':terminal['ticket']})
 def make_plan(self,s,now):return canonical({**self.p,'createdAt':now,'expiresAt':now+300})
 def engine(self,p,on_progress=None):
  self.h.engine.on_progress=on_progress;return self.h.engine
class RootServiceTest(unittest.TestCase):
 def setUp(self):
  self.h=lf.LifecycleTest();self.h.setUp();self.addCleanup(self.h.doCleanups)
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=pathlib.Path(t.name).resolve()
  for n in ('plans','terminal','inbox','outbox'):(self.root/n).mkdir(mode=0o755 if n=='outbox' else 0o700)
  self.rt=Runtime(self.h,self.root);self.now=NOW
  self.box=Outbox(self.root/'outbox',Key(),lambda:self.now,os.getuid())
  self.c=RootCoordinator(self.rt,self.root/'inbox',self.box,H('a'),clock=lambda:self.now,transport_uid=os.getuid(),owner_uid=os.getuid())
  self.art=b'synthetic'
 def put(self,n,b):
  p=self.root/'inbox'/n
  if p.exists():p.unlink()
  exclusive(p,b,0o600)
 def out(self,r):
  e=decode((self.root/'outbox'/filename(r)).read_bytes(),MAX)
  return decode(e['data'].encode('ascii'),MAX)
 def pipe(self,action,tid,**extra):
  return signed(PIPE,{'protocol':PIPE,'ticket':tid*48,'action':action,'sourceSha':self.rt.next['revision'],'version':self.rt.next['version'],'issuedAt':self.now-1,'expiresAt':self.now+60,**extra})
 def prepare_and_prove(self):
  self.put('prepare-artifact.zip',self.art);self.put('prepare-ticket.json',self.pipe('prepare','a',artifactSha256=sha(self.art),artifactSize=len(self.art)))
  self.assertEqual(self.c.cycle(),'V2_PREPARED_NO_RELEASE')
  r=self.out('prepare/receipt')
  self.put('proofs-ticket.json',self.pipe('prove','b',prepareTicket=r['ticket'],prepareReceiptSha256=r['receiptSha256'],observationWindowAuthorized=True))
  self.assertEqual(self.c.cycle(),'V2_PROVED_NO_RELEASE')
  r=self.out('proofs/receipt')
  self.put('proofs-receipt-ack.json',canonical({'ticket':r['ticket'],'receiptSha256':r['receiptSha256'],'at':self.now}))
  self.assertEqual(self.c.cycle(),'V2_READY_AWAITING_OWNER')
  return self.out('release/readiness')
 def test_genesis_only_initial_generation_and_bound_route(self):
  calls=[];g={'kind':'root-genesis-v2','profileSha256':self.rt.profile.sha256,'masterTreeSha':R('a'),'wrapper':{'terminalReceiptSha256':H('a')}}
  self.c.genesis=lambda:(calls.append(1) or g)
  self.assertEqual(self.c.cycle(),'V2_IDLE')
  self.assertEqual(self.out('release/genesis'),g)
  self.assertEqual(self.out('release/heartbeat')['priorReleaseReceiptSha256'],H('a'))
  raw=(self.root/'outbox'/filename('release/genesis')).read_bytes()
  self.assertEqual(forwardable('release/genesis',raw,self.now),raw)
  with self.assertRaises(ValueError):forwardable('release/baseline',raw,self.now)
  ready=self.prepare_and_prove();p=decode(ready['plan'].encode(),MAX)
  self.put('release-ticket.json',release_ticket(p,'9',now=self.now+1));self.now+=1
  self.assertEqual(self.c.cycle(),'V2_RELEASE_EXECUTED_AWAITING_TERMINAL_CONSUME')
  n=len(calls);self.c.cycle();self.assertEqual(len(calls),n)
 def test_incident_and_code_only_genesis_reach_positive_real_coordinator(self):
  for kind,route in (('root-runtime-incident-genesis-v1','release/runtime-incident-genesis-v1'),('root-executor-code-genesis-v1','release/executor-code-v1-genesis')):
   g={'kind':kind,'profileSha256':self.rt.profile.sha256,'rootReceiptSha256':H('a'),'activationCompleteSha256':H('b'),'previousRootReceiptSha256':H('c'),'current':self.rt.h.live['identity'],'releaseAuthority':False}
   self.c.genesis=lambda:g
   self.assertEqual(self.c.cycle(),'V2_IDLE')
   self.assertEqual(self.out(route),g)
   self.assertTrue(self.out('release/heartbeat')['prepareAllowed'])
   self.assertEqual(forwardable(route,(self.root/'outbox'/filename(route)).read_bytes(),self.now),(self.root/'outbox'/filename(route)).read_bytes())
  self.c.genesis=lambda:{'kind':'arbitrary'}
  with self.assertRaisesRegex(Refused,'v2-genesis-kind'):self.c.cycle()
 def test_full_pipeline_publish_and_consumed_heartbeat(self):
  ready=self.prepare_and_prove();p=decode(ready['plan'].encode(),MAX)
  self.put('release-ticket.json',release_ticket(p,'9',now=self.now+1));self.now+=1
  self.assertEqual(self.c.cycle(),'V2_RELEASE_EXECUTED_AWAITING_TERMINAL_CONSUME')
  self.assertFalse(self.out('release/heartbeat')['prepareAllowed'])
  self.c.cycle();r=self.out('release/receipt');self.assertEqual(r['state'],'completed')
  self.assertTrue(self.out('release/heartbeat')['prepareAllowed'])
  self.assertEqual(self.out('release/heartbeat')['priorReleaseReceiptSha256'],r['receiptSha256'])
  self.assertEqual(self.h.calls.count((p['version'],'release_attempted')),1)
 def test_failed_release_is_preserved_and_not_repeated(self):
  ready=self.prepare_and_prove();p=decode(ready['plan'].encode(),MAX);self.h.fail='whatsapp_ready';self.now+=1
  self.put('release-ticket.json',release_ticket(p,'9',now=self.now))
  with self.assertRaises(ValueError):self.c.cycle()
  self.assertEqual(self.out('release/receipt')['state'],'failed-preserved')
  self.assertEqual(self.c.cycle(),'V2_RELEASE_FAILED_PRESERVED')
  self.assertEqual(self.h.calls.count((p['version'],'release_attempted')),1)
 def test_failed_readmission_progress_renewed_from_journal_never_replays(self):
  ready=self.prepare_and_prove();p=decode(ready['plan'].encode(),MAX);self.h.fail='candidate_readmitted';self.now+=1
  transactions=self.root/'transactions';transactions.mkdir(mode=0o700)
  tx=transactions/sha(canonical(p));tx.mkdir(mode=0o700)
  self.put('release-ticket.json',release_ticket(p,'9',now=self.now))
  with self.assertRaises(ValueError):self.c.cycle()
  orig=self.out('release/progress');self.assertEqual(orig['state'],'failed-preserved')
  diagnostic=(tx/'readmit-refusal.json').read_bytes();d=decode(diagnostic)
  self.assertEqual(d['status'],'ROOT_READMISSION_REFUSED_DIAGNOSTIC_NO_AUTHORITY');self.assertFalse(d['releaseAuthority'])
  raw0=(self.root/'outbox'/filename('release/progress')).read_bytes()
  self.now+=60;self.assertEqual(self.c.cycle(),'V2_RELEASE_FAILED_PRESERVED')
  raw=(self.root/'outbox'/filename('release/progress')).read_bytes()
  self.assertNotEqual(raw,raw0);self.assertEqual(forwardable('release/progress',raw,self.now),raw)
  self.assertEqual(self.out('release/progress'),orig)
  self.assertEqual(self.out('release/receipt')['receiptSha256'],orig['receiptSha256'])
  self.assertEqual(self.h.calls.count((p['version'],'candidate_readmitted')),1);self.assertEqual((tx/'readmit-refusal.json').read_bytes(),diagnostic)
 def test_expired_plan_renewal_keeps_all_non_time_fields(self):
  r=self.prepare_and_prove();p=decode(r['plan'].encode(),MAX);self.now+=301
  self.c.cycle();q=decode(self.out('release/readiness')['plan'].encode(),MAX)
  self.assertNotEqual(p['expiresAt'],q['expiresAt'])
  for k in set(p)-{'createdAt','expiresAt'}:self.assertEqual(p[k],q[k])
 def test_checkpoint_gate_refuses_valid_prepare_before_any_candidate_intent(self):
  self.c.prepare_gate=lambda:False
  self.put('prepare-artifact.zip',self.art);self.put('prepare-ticket.json',self.pipe('prepare','a',artifactSha256=sha(self.art),artifactSize=len(self.art)))
  self.assertEqual(self.c.cycle(),'V2_HEALTHY_CHECKPOINT_REQUIRED_NO_RELEASE');self.assertFalse(self.out('release/heartbeat')['prepareAllowed']);self.assertIsNone(self.c.active());self.assertFalse(list(self.c.j.path.glob('candidate-ticket-*.json')))
  self.c.prepare_gate=lambda:True
  self.assertEqual(self.c.cycle(),'V2_PREPARED_NO_RELEASE')
if __name__=='__main__':unittest.main()
