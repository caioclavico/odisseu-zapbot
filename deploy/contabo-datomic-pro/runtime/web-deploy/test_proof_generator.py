import base64,json,pathlib,tempfile,time,unittest
from unittest.mock import Mock
from plan_contract import canonical,Refused
from proof_bridge import verify_request,PROTOCOL,signed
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
  b=restore_dockerfile('odisseu-proof-pg:base-'+'a'*16,{'rows':2,'rowSha256':'b'*64});self.assertIn(b'--mount=type=tmpfs,target=/proof',b);self.assertIn(b'--mount=type=secret,id=backup',b);self.assertIn(b'--network=none',b);self.assertIn(b'pg_restore --exit-on-error',b);self.assertIn(b'EXACT_KVS_RESTORE_PARITY_PASS',b);self.assertNotIn(b'COPY',b)
  with self.assertRaises(Refused):restore_dockerfile('evil',{'rows':2,'rowSha256':'b'*64})
 def test_machine_prefix_separate(self):
  key=Mock();key.sign.return_value=b'x'*64;poll_envelope(key,100);self.assertIn(b'POST /api/contabo/proofs/poll',key.sign.call_args.args[0]);signed({'kind':'root-proof-heartbeat'},key,100);self.assertIn(b'POST /api/contabo/proofs/progress',key.sign.call_args.args[0]);self.assertNotIn(b'/release/',key.sign.call_args.args[0])
