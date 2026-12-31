import unittest,base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from emergency_frozen_authority_v1 import *

def sign(key,domain,body):
 raw=canonical(body);return canonical({'payload':raw.decode(),'signature':base64.b64encode(key.sign(domain.encode()+b'\n'+raw)).decode()})
def verify(key):
 def check(raw,sig):
  try:key.public_key().verify(sig,raw);return True
  except Exception:return False
 return check
class TestFrozenAuthority(unittest.TestCase):
 def setUp(self):
  self.root=Ed25519PrivateKey.generate();self.site=Ed25519PrivateKey.generate();self.clock=100
  i={'revision':BASE_SOURCE,'version':'v0.24.5','images':{'node':BASE_IMAGE,'writer':'sha256:'+'b'*64},'schemaSha256':'c'*64,'claimSha256':'d'*64,'topologySha256':'e'*64,'enrollmentSha256':'f'*64}
  self.e={k:'a'*64 for k in PINS if k.endswith('Sha256')};self.e.update(protocol=EVIDENCE,kind='root-exact-runtime-fence-no-release',priorIdentity=i,stage='release-'+'1'*64,checkpointFloor={'databases':{'pokemon':'2'*64,'platform':'3'*64},'basis':{'pokemon':100,'platform':200},'snapshotSha256':'4'*64},nodeId='5'*64,writerId='6'*64,observedAt=90,releaseAuthority=False)
  self.er=sign(self.root,EVIDENCE,self.e)
  self.p={k:'a'*64 for k in O_FIELDS if k.endswith('Sha256')};self.p.update(protocol=PROTOCOL,oldBuilderTreeSha='a'*40,reviewedBuilderTreeSha='b'*40,reviewedExecutorSourceSha='c'*40,action='stage-supervisor-only-frozen',ticket='7'*48,approvedAt=95,expiresAt=125,priorSourceSha=BASE_SOURCE,reviewedSourceSha=FIXED_SOURCE,version='v0.24.5',oldNodeImage=BASE_IMAGE,oldSupervisorSha256=OLD,newSupervisorSha256=NEW,frozenEvidenceSha256=sha(self.er),releaseAuthority=False,**{k:i[k] for k in ('claimSha256','topologySha256','enrollmentSha256')})
 def check(self,p=None,er=None,now=100):return approval(sign(self.site,OWNER,self.p if p is None else p),verify(self.site),self.er if er is None else er,verify(self.root),now)
 def test_exact_signed_owner_stage(self):
  p,e=self.check();self.assertEqual(p,self.p);self.assertEqual(e,self.e);self.assertFalse(p['releaseAuthority'])
 def test_wrong_claim_artifact_authority_and_source_refuse(self):
  for k,v in [('claimSha256','9'*64),('releaseAuthority',True),('reviewedSourceSha','8'*40),('artifactSha256','bad'),('action','release')]:
   with self.subTest(k=k):
    with self.assertRaises(Exception):self.check({**self.p,k:v})
 def test_expired_owner_wrong_root_and_version_refuse(self):
  with self.assertRaises(Exception):self.check(now=125)
  with self.assertRaises(Exception):self.check(er=sign(self.site,EVIDENCE,self.e))
  with self.assertRaises(Exception):self.check(er=sign(self.root,EVIDENCE,{**self.e,'priorIdentity':{**self.e['priorIdentity'],'version':'v0.24.6'}}))
