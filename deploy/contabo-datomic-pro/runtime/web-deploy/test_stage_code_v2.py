import os,pathlib,tempfile,unittest
from stage_code_v2 import *
from test_lifecycle_v2 import live,plan,candidate,H
from plan_contract import Refused
class StageCodeTest(unittest.TestCase):
 def setUp(self):
  t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=pathlib.Path(t.name).resolve()
  self.tpl=self.root/'templates';self.tpl.mkdir(mode=0o700)
  self.old='ban-0244-v1';self.status='BAN_0244_READMITTED_NO_RELEASE';self.marker='BAN_0244_FROZEN_RELEASE_GUARD_PASS_NO_RELEASE'
  self.bases={'pokemon-db-basis':1,'platform-db-basis':2};self.next_bases={'pokemon-db-basis':3,'platform-db-basis':4}
  self.c=H('1')
  cp=canonical(self.bases).decode()
  c=f"ST='{self.old}'\nOLD_CLAIM='{self.c}'\nBASES={cp}\nSOURCE='immutable-gcp-source'\ndef require_source():return 'TERMINATED'\n".encode()
  f=f"ST='{self.old}'\nPATH='{self.old}'\nSTATUS='{self.status}'\ndef guard():return 'TERMINATED'\n".encode()
  s=f"ST='{self.old}'\nSTATUS='{self.status}'\nC='{sha(c)}'\nP='{sha(f)}'\nMARKER='{self.marker}'\n".encode()
  self.pins={k:exclusive(self.tpl/k,v) for k,v in zip(FILES,(c,f,s))}
  self.p=plan(live(),candidate(live('v0.24.5','d','d')))
 def render(self):return render(self.root,self.tpl,self.pins,self.p,self.old,self.status,self.c,self.bases,self.next_bases,self.marker,owner_uid=os.getuid())
 def test_same_gcp_guard_and_successor_hashes(self):
  r=self.render();d=self.root/r['stage'];raw=(d/'controller.py').read_text()
  self.assertIn('immutable-gcp-source',raw);self.assertIn('TERMINATED',raw);self.assertIn(self.p['current']['claimSha256'],raw)
  self.assertIn(r['stageHashes']['controller.py'],(d/'start-frozen.py').read_text())
 def test_modified_template_refuses(self):
  p=self.tpl/'prove-release.py';p.chmod(0o600);p.write_bytes(b'x=1');p.chmod(0o400)
  with self.assertRaises(Refused):self.render()
if __name__=='__main__':unittest.main()
