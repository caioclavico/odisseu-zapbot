import io,zipfile,unittest,base64
from plan_contract import canonical,sha,Refused
from node_patch import *
def encoded(b):return base64.b64encode(b).decode()
class PatchTests(unittest.TestCase):
 def setUp(self):
  self.old=START+b'a){checkBot:!0};';self.new=START+b'a){forRemoval:!0};'
  self.live=dict(zip(FIXED_PATHS,[b'PRE'+self.old+END+b'POST',b'old-admin',b'{"version": "0.24.3"}',b'{"version": "0.24.3","packages":{"":{"version": "0.24.3"}}}',b'old-log']))
  self.pack=dict(protocol=ART_PROTOCOL,profile='moderation-0244',sourceSha='a'*40,baselineSourceSha='b'*40,previousSourceSha='c'*40,previousVersion='v0.24.3',version='v0.24.4',sourceModerationSha256='d'*64,compiledFunction=dict(oldSha256=sha(self.old),newSha256=sha(self.new),old=encoded(self.old),new=encoded(self.new)),files=dict(groupAdmin=dict(oldSha256=sha(b'old-admin'),sha256=sha(b'new-admin'),data=encoded(b'new-admin')),changelog=dict(oldSha256=sha(b'old-log'),sha256=sha(b'new-log'),data=encoded(b'new-log')),fixture=dict(sha256=sha(b'test'),data=encoded(b'test'))))
 def artifact(self,extra=False):
  io_=io.BytesIO()
  with zipfile.ZipFile(io_,'w') as z:
   z.writestr('contabo-node-patch.json',canonical(self.pack))
   if extra:z.writestr('../arbitrary.py',b'evil')
  b=io_.getvalue();return b,dict(sourceSha='a'*40,version='v0.24.4',artifactSize=len(b),artifactSha256=sha(b))
 def test_exact_patch_preserves_all_other_bytes(self):
  b,p=self.artifact();pack=get_pack(b,p);out,fixture=patch(self.live,pack)
  self.assertEqual(out[FIXED_PATHS[0]],b'PRE'+self.new+END+b'POST')
  self.assertEqual(out[FIXED_PATHS[2]],b'{"version": "0.24.4"}');self.assertEqual(fixture,b'test')
 def test_extra_file_wrong_digest_and_live_drift_refuse(self):
  b,p=self.artifact(True)
  with self.assertRaises(Refused):get_pack(b,p)
  b,p=self.artifact()
  with self.assertRaises(Refused):get_pack(b,{**p,'artifactSha256':'e'*64})
  self.live[FIXED_PATHS[0]]=b'PRE'+self.old+b'UNEXPECTED'+END
  with self.assertRaises(Refused):patch(self.live,self.pack)
 def test_prep_ticket_signature_expiry_action_and_shape(self):
  p=dict(protocol=PREP_PROTOCOL,ticket='a'*48,action='prepare-node-only',sourceSha='b'*40,version='v0.24.4',artifactSha256='c'*64,artifactId=1,artifactSize=100,issuedAt=1000,expiresAt=1060)
  def env(p):return canonical(dict(payload=canonical(p).decode(),signature=base64.urlsafe_b64encode(b'x'*64).rstrip(b'=').decode()))
  self.assertEqual(verify_preparation(env(p),1001,lambda *a:True),p)
  with self.assertRaises(Refused):verify_preparation(env(p),1060,lambda *a:True)
  with self.assertRaises(Refused):verify_preparation(env({**p,'action':'release'}),1001,lambda *a:True)
  with self.assertRaises(Refused):verify_preparation(env(p),1001,lambda *a:False)
if __name__=='__main__':unittest.main()
