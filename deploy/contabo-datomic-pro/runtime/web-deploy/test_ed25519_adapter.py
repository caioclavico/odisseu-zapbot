import base64,hashlib,unittest,os
from plan_contract import pinned_ed25519_verifier,Refused
try:
 from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
 from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
except ImportError:Ed25519PrivateKey=None
class NativeSignerTests(unittest.TestCase):
 def test_exact_pinned_key(self):
  if Ed25519PrivateKey is None:
   if os.environ.get('CI')=='true':self.fail('CI requires cryptography for the exact Ed25519 adapter')
   self.skipTest('portable host does not have cryptography')
  key=Ed25519PrivateKey.generate();raw=key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo);encoded=base64.b64encode(raw).decode('ascii');sha=hashlib.sha256(raw).hexdigest();verify=pinned_ed25519_verifier(encoded,sha);msg=b'odisseu-contabo-release-v1\nsynthetic';sig=key.sign(msg);self.assertTrue(verify(msg,sig));self.assertFalse(verify(msg+b'x',sig));self.assertFalse(verify(msg,Ed25519PrivateKey.generate().sign(msg)))
  with self.assertRaises(Refused):pinned_ed25519_verifier(encoded,'a'*64)
