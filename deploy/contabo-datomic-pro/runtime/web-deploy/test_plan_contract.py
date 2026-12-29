from pathlib import Path
import base64,copy,hashlib,hmac,importlib.util,sys,unittest
spec=importlib.util.spec_from_file_location('plan_contract',Path(__file__).with_name('plan_contract.py'));p=importlib.util.module_from_spec(spec);sys.modules[spec.name]=p;spec.loader.exec_module(p)
NOW=1800000000;H=lambda c:c*64;I=lambda c:'sha256:'+H(c)
LIVE=p.Live(H('a'),H('b'),H('c'),I('d'),I('e'),True,True,H('f'))
PLAN={'protocol':p.PROTOCOL,'sourceSha':'1'*40,'version':'v0.24.3','currentEnrollmentSha256':LIVE.enrollment,'currentTopologySha256':LIVE.topology,'currentClaimSha256':LIVE.claim,'currentNodeImage':LIVE.node_image,'currentWriterImage':LIVE.writer_image,'candidateNodeImage':I('2'),'candidateWriterImage':LIVE.writer_image,'candidateProofSha256':H('3'),'checkpointSha256':LIVE.checkpoint_sha,'backupReceiptSha256':H('4'),'rollbackReceiptSha256':H('5'),'createdAt':NOW-10,'expiresAt':NOW+600,'announcement':{'mode':'none','audience':None,'previewSha256':None}}
# Synthetic standalone signature callback proves the contract's exact-byte
# binding. Production must use distinct pinned Ed25519 keys, not this fixture.
KEY=b'synthetic-test-only';signature=lambda raw:hmac.new(KEY,raw,hashlib.sha512).digest()
def request(plan,**changes):
 raw=p.canonical(plan);q={'protocol':p.PROTOCOL,'ticket':'6'*48,'action':'publish-node-only','sourceSha':plan['sourceSha'],'version':plan['version'],'planSha256':p.sha(raw),'enrollmentSha256':plan['currentEnrollmentSha256'],'announcement':plan['announcement'],'issuedAt':NOW-1,'expiresAt':NOW+60};q.update(changes);payload=p.canonical(q).decode('ascii');sig=base64.urlsafe_b64encode(signature(p.PROTOCOL.encode()+b'\n'+payload.encode())).decode().rstrip('=');return raw,p.canonical({'payload':payload,'signature':sig})
def verify(plan=PLAN,*,live=LIVE,local=lambda *_:True,ci=lambda *_:True,announce=False,**changes):
 planraw,ticket=request(plan,**changes);return p.verify_admission(planraw,ticket,now=NOW,live=live,expected_plan_sha=p.sha(planraw),verify_site_signature=lambda raw,sig:hmac.compare_digest(signature(raw),sig),verify_local_proof=local,master_verified=ci,announce_runtime_verified=announce)
class ContractTests(unittest.TestCase):
 def test_exact_plan(self):self.assertEqual(verify().revision,PLAN['sourceSha']);self.assertEqual(verify().announcement_mode,'none')
 def test_no_remote_command(self):
  for changes in ({'cmd':'docker rm all'},{'action':'shell'},{'sourceSha':'2'*40},{'planSha256':'7'*64},{'enrollmentSha256':'9'*64}):
   with self.assertRaises(p.Refused):verify(**changes)
 def test_stale_or_wrong_runtime(self):
  for live in [p.Live(H('9'),LIVE.topology,LIVE.claim,LIVE.node_image,LIVE.writer_image,True,True,LIVE.checkpoint_sha),p.Live(LIVE.enrollment,LIVE.topology,LIVE.claim,LIVE.node_image,LIVE.writer_image,False,True,LIVE.checkpoint_sha)]:
   with self.assertRaises(p.Refused):verify(live=live)
 def test_proofs_mandatory(self):
  for key in ('candidateProofSha256','checkpointSha256','backupReceiptSha256','rollbackReceiptSha256'):
   with self.assertRaises(p.Refused):verify(local=lambda k,v:k!=key)
  with self.assertRaises(p.Refused):verify(ci=lambda *_:False)
 def test_node_only_and_expiry(self):
  for changes in ({'candidateWriterImage':I('7')},{'expiresAt':NOW-1}):
   bad={**PLAN,**changes};
   with self.assertRaises(p.Refused):verify(bad)
  with self.assertRaises(p.Refused):verify(expiresAt=NOW)
  with self.assertRaises(p.Refused):verify(issuedAt=NOW+1)
 def test_signature_mandatory(self):
  raw,e=request(PLAN);with_bad=p.canonical({**p.decode(e),'signature':'A'*86});
  with self.assertRaises(p.Refused):p.verify_admission(raw,with_bad,now=NOW,live=LIVE,expected_plan_sha=p.sha(raw),verify_site_signature=lambda raw,sig:hmac.compare_digest(signature(raw),sig),verify_local_proof=lambda *_:True,master_verified=lambda *_:True)
 def test_announcement_scope_fixed_and_requires_runtime(self):
  ann={'mode':'active-7d','audience':'confirmed-active-groups-168h','previewSha256':H('8')};plan={**PLAN,'announcement':ann}
  with self.assertRaises(p.Refused):verify(plan)
  self.assertEqual(verify(plan,announce=True).announcement_mode,'active-7d')
  with self.assertRaises(p.Refused):verify({**PLAN,'announcement':{**ann,'audience':'all-active-groups'}},announce=True)
  with self.assertRaises(p.Refused):verify(announcement=ann)
 def test_duplicate_json_refused(self):
  with self.assertRaises(p.Refused):p.decode(b'{"a":1,"a":1}')
if __name__=='__main__':unittest.main()
