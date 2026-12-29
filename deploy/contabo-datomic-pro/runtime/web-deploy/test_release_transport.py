import pathlib,tempfile,os,unittest,json
from release_transport import canonical,cycle,store_ticket,forwardable,PROTOCOL
class Key:
 def sign(self,msg):return b'x'*64
class TransportTests(unittest.TestCase):
 def test_poll_only_stages_opaque_ticket(self):
  with tempfile.TemporaryDirectory() as td:
   p=pathlib.Path(td).resolve();o=p/'out';i=p/'in';o.mkdir(mode=0o700);i.mkdir(mode=0o700)
   ticket=canonical({'payload':'{"synthetic":true}','signature':'a'*86}).decode()
   calls=[]
   def send(route,raw,token):
    calls.append((route,json.loads(raw)));return 200,{'state':'sealed-poll','envelope':ticket}
   self.assertEqual(cycle(Key(),'fake',o,i,lambda:123,send),'SEALED_TICKET_STAGED_NO_AUTHORITY')
   self.assertEqual(calls[0][0],'poll');self.assertEqual((i/'ticket.json').read_text(),ticket)
 def test_reject_bad_ticket_and_stale_root_signature(self):
  with tempfile.TemporaryDirectory() as td:
   with self.assertRaises(ValueError):store_ticket(pathlib.Path(td).resolve(),'{"shell":"rm -rf /"}')
  e={'protocol':PROTOCOL,'at':100,'nonce':'b'*48,'data':'{"kind":"root-readiness"}','signature':'a'*86}
  self.assertEqual(forwardable(canonical(e),'readiness',100),canonical(e))
  with self.assertRaises(ValueError):forwardable(canonical(e),'readiness',126)
  with self.assertRaises(ValueError):forwardable(canonical(e),'receipt',100)
if __name__=='__main__':unittest.main()
