import os,pathlib,tempfile,unittest
from plan_contract import canonical,decode,sha,Refused,Admission
from phase_journal import Journal,PHASES
from root_bridge import root_envelope,read_inbox,write_public,terminal_receipt
class Key:
 def sign(self,msg):return b'x'*64
class BridgeTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.p=pathlib.Path(self.tmp.name).resolve();os.chmod(self.p,0o700)
  for name,mode in [('journal',0o700),('inbox',0o700),('out',0o755)]:
   (self.p/name).mkdir(mode=mode)
  self.a=Admission('a'*48,'b'*64,'c'*40,'v0.24.4','none',1100)
 def test_inbox_opaque_and_outbox_root_owned(self):
  p=self.p/'inbox'/'ticket.json';p.write_bytes(b'{}');os.chmod(p,0o600)
  self.assertEqual(read_inbox(p.parent,os.getuid()),b'{}')
  p.unlink();p.symlink_to('/etc/hosts')
  with self.assertRaises(OSError):read_inbox(p.parent,os.getuid())
  raw=root_envelope('readiness',{'kind':'root-readiness','plan':'{}','planSha256':'c'*64},Key(),1000)
  write_public(self.p/'out','readiness.json',raw,os.getuid())
  self.assertEqual((self.p/'out'/'readiness.json').read_bytes(),raw)
 def test_root_terminal_only_for_claimed_exact_plan(self):
  self.assertIsNone(terminal_receipt(self.p,self.a.plan_sha,os.getuid()))
  j=Journal(self.p/'journal',os.getuid())
  with j.lock():
   j.claim(self.a,1000);j.begin(PHASES[0]);j.fail_preserved('manual-reconciliation-required')
  t=terminal_receipt(self.p,self.a.plan_sha,os.getuid())
  self.assertEqual(t['state'],'failed-preserved');self.assertEqual(t['ticket'],self.a.ticket)
  self.assertIsNone(terminal_receipt(self.p,'f'*64,os.getuid()))
if __name__=='__main__':unittest.main()
