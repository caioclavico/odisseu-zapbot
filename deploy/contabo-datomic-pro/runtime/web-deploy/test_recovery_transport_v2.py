import os,tempfile,unittest
from pathlib import Path
import test_candidate_abandon_v2 as ab
from test_root_service_v2 import Key
from machine_v2 import envelope,filename,forwardable
from transport_v2 import cycle
from candidate_builder import exclusive
from plan_contract import decode,Refused
from candidate_abandon_v2 import completion
from test_lifecycle_v2 import NOW

class RecoveryTransportTest(unittest.TestCase):
    def test_signed_approval_opaque_and_terminal_route_bound(self):
        f=ab.AbandonTest();f.setUp();self.addCleanup(f.doCleanups)
        out=f.root/'out';out.mkdir(mode=0o755);box=f.root/'in';box.mkdir(mode=0o700)
        receipt=f.run_abandon()
        r='release/abandon-complete';raw=envelope(r,receipt,Key(),NOW)
        exclusive(out/filename(r),raw,0o444)
        self.assertEqual(forwardable(r,raw,NOW),raw)
        with self.assertRaises(Refused):forwardable('proofs/receipt',raw,NOW)
        seen=[]
        def http(route,body,token):
            seen.append(route)
            if route==r:
                self.assertEqual(decode(decode(body)['data'].encode()),receipt)
                return 200,{'state':'abandon-completed'}
            if route=='release/abandon-poll':
                return 200,{'state':'abandon-poll','envelope':f.signed().decode()}
            return 200,{'state':{'prepare/poll':'prepare-poll','proofs/poll':'proof-poll','release/poll':'sealed-poll'}[route],
                ('job' if route=='prepare/poll' else 'envelope'):None}
        cycle(Key(),'x'*43,f.profile.sha256,out,box,clock=lambda:NOW,http=http,owner_uid=os.getuid(),root_uid=os.getuid())
        self.assertEqual((box/'abandon-ticket.json').read_bytes(),f.signed())
        self.assertEqual(seen,[r,'release/abandon-poll','prepare/poll','proofs/poll','release/poll'])
        self.assertEqual(completion(f.j,receipt['ticket']),receipt)

if __name__=='__main__':unittest.main()
