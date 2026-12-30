import os,tempfile,pathlib,base64,unittest
from cryptography.hazmat.primitives.serialization import load_der_public_key
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from recovery_bootstrap_installer_v4 import prepare_identity,checked_token
from plan_contract import sha,Refused
class InertIdentity(unittest.TestCase):
    def test_real_rsa_oaep_token_and_exact_distinct_keys(self):
        with tempfile.TemporaryDirectory() as t:
            d=pathlib.Path(t).resolve()/'inert';p=prepare_identity(d,os.getuid())
            self.assertEqual(len({p['independentRootKeySha256'],p['independentTransportKeySha256'],p['independentEnvelopeKeySha256']}),3)
            self.assertFalse(p['releaseAuthority']);self.assertEqual(set(x.name for x in d.iterdir()),{'identity','identity-public.json'})
            pub=load_der_public_key(base64.b64decode(p['independentEnvelopePublicSPKI']))
            token=b'K'*43;raw=pub.encrypt(token,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=b'odisseu-independent-recovery-v1-token'))
            p['independentTokenEnvelopeSha256']=sha(raw);self.assertEqual(checked_token(d,p,raw,os.getuid()),token)
            with self.assertRaises(Refused):checked_token(d,{**p,'independentRootKeySha256':p['independentTransportKeySha256']},raw,os.getuid())
            with self.assertRaises(Refused):prepare_identity(d,os.getuid())
            with self.assertRaises(Refused):checked_token(d,p,bytes([raw[0]^1])+raw[1:],os.getuid())
