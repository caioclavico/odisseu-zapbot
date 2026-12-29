import base64,json,pathlib,tempfile,time,unittest
from unittest.mock import Mock,patch
from plan_contract import canonical,Refused,sha
from proof_bridge import verify_request,PROTOCOL,signed,recover
from proof_operations import restore_dockerfile
from proof_transport import poll_envelope

class ProofGenerator(unittest.TestCase):
 def ticket(self,**overrides):
  q=dict(protocol=PROTOCOL,ticket='a'*48,sourceSha='b'*40,version='v0.24.4',action='generate-proofs-no-release',prepReceiptSha256='c'*64,issuedAt=100,expiresAt=190);q.update(overrides)
  return canonical({'payload':canonical(q).decode(),'signature':base64.urlsafe_b64encode(b'x'*64).rstrip(b'=').decode()})
 def test_exact_short_ticket_no_publish(self):
  self.assertEqual(verify_request(self.ticket(),120,lambda a,b:True)['action'],'generate-proofs-no-release')
  for args in [dict(action='publish-node-only'),dict(version='v0.24.3'),dict(expiresAt=191),dict(prepReceiptSha256='invalid')]:
   with self.assertRaises(Refused):verify_request(self.ticket(**args),120,lambda a,b:True)
  for t,v in [(190,True),(120,False)]:
   with self.assertRaises(Refused):verify_request(self.ticket(),t,lambda a,b:v)
 def test_restore_secret_tmpfs_network_none(self):
  b=restore_dockerfile('odisseu-proof-pg:base-'+'a'*16,{'rows':2,'rowSha256':'b'*64,'dumpSha256':'c'*64},'d'*64);self.assertIn(b'--mount=type=tmpfs,target=/proof',b);self.assertIn(b'--mount=type=secret,id=backup-key',b);self.assertIn(b'--mount=type=bind,source=backup.enc',b);self.assertIn(b'openssl enc -d',b);self.assertIn(b'sha256sum -c --status',b);self.assertIn(b'--network=none',b);self.assertIn(b'pg_restore --exit-on-error',b);self.assertIn(b'EXACT_KVS_RESTORE_PARITY_PASS',b);self.assertNotIn(b'COPY',b)
  with self.assertRaises(Refused):restore_dockerfile('evil',{'rows':2,'rowSha256':'b'*64,'dumpSha256':'c'*64},'d'*64)
 def test_machine_prefix_separate(self):
  key=Mock();key.sign.return_value=b'x'*64;poll_envelope(key,100);self.assertIn(b'POST /api/contabo/proofs/poll',key.sign.call_args.args[0]);signed({'kind':'root-proof-heartbeat'},key,100);self.assertIn(b'POST /api/contabo/proofs/progress',key.sign.call_args.args[0]);self.assertNotIn(b'/release/',key.sign.call_args.args[0])

 def test_recovery_claim_preserves_original_and_runs_once(self):
  with tempfile.TemporaryDirectory() as tmp:
   stage=pathlib.Path(tmp).resolve();q={'ticket':'a'*48,'sourceSha':'b'*40};prior=sha(canonical(q));terminal={'phase':'failed-preserved','receiptSha256':prior};intent={'sourceSha':q['sourceSha'],'ticket':q['ticket'],'priorFailureReceiptSha256':prior,'action':'continue-exact-buildkit-secret-limit-refusal-no-release'}
   (stage/'terminal.json').write_bytes(canonical(terminal));(stage/'restore-recovery-request.json').write_bytes(canonical(intent));key=Mock();key.sign.return_value=b'x'*64
   result={'releaseAuthority':False,'rollbackExecutionVerified':False,'priorFailureReceiptSha256':prior}
   with patch('proof_bridge.read_exact',side_effect=lambda p,*a:p.read_bytes()),patch('proof_bridge.directory'),patch('proof_bridge.prepared',return_value=({},b'')),patch('proof_bridge.public') as publish,patch('proof_bridge.restore_continuation',return_value=result) as runner:
    self.assertEqual(recover(stage,stage,q,terminal,stage,key,lambda:101),'completed-no-release');self.assertEqual(recover(stage,stage,q,terminal,stage,key,lambda:102),'completed-no-release');runner.assert_called_once();self.assertEqual((stage/'terminal.json').read_bytes(),canonical(terminal));self.assertTrue((stage/'restore-recovery-v2'/'proofs.json').exists());self.assertIn(b'root-proof-recovery-progress',publish.call_args.args[1])
   intent['priorFailureReceiptSha256']='c'*64;(stage/'restore-recovery-request.json').write_bytes(canonical(intent))
   with patch('proof_bridge.read_exact',side_effect=lambda p,*a:p.read_bytes()):
    with self.assertRaises(Refused):recover(stage,stage,q,terminal,stage,key,lambda:103)
