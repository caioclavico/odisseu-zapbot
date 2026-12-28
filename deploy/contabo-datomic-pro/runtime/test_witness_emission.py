import hashlib
import unittest
from physical_claim import _canonical,witness_pins
from test_physical_claim import fixture
from witness_emission import build_emitter,payload_bytes,frame_bytes

class EmissionTests(unittest.TestCase):
    def setUp(self):
        c=fixture(version=2)
        self.receipt={"status":"CLAIMED_NO_AUTHORITY","claim":c,"sha256":hashlib.sha256(_canonical(c)).hexdigest()}
        self.pins=witness_pins(self.receipt)
        self.bases={"pokemon-db-id":self.pins["pokemon-db-id"],"platform-db-id":self.pins["platform-db-id"],
                    "pokemon-db-basis":100,"platform-db-basis":200}
    def test_exact_wire(self):
        b=payload_bytes(self.pins,1,1000,9000,self.bases)
        self.assertTrue(b.startswith(b"ODISSEU-PHYSICAL-WITNESS-V1\nscope=contabo-mtls\nendpoint=127.0.0.1:8998\n"))
        self.assertIn(b"sequence=1\nissued-at-ms=1000\nexpires-at-ms=9000\npokemon-db-basis=100\nplatform-db-basis=200\n",b)
        with self.assertRaises(ValueError): payload_bytes(self.pins,1,1000,12000,self.bases)
        with self.assertRaises(ValueError): frame_bytes(b,b"bad")
    def test_repeated_observations_and_permanent_loss(self):
        frames=[];revokes=[];source=[{"status":"SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY","source_fence_sha256":self.pins["source-fence-sha256"],"import_proof_sha256":self.pins["import-proof-sha256"]}]
        topology={"status":"TOPOLOGY_VERIFIED_NO_AUTHORITY","topology_sha256":self.pins["topology-sha256"],"continuity_sha256":"a"*64,"claim_sha256":self.pins["claim-sha256"],"observed_twice":True}
        cycle=build_emitter(self.receipt,lambda _:b"x"*64,lambda _:source[0],lambda:topology,
                            lambda pins,prior:dict(self.bases),frames.append,lambda:revokes.append(True),
                            wall=lambda:1000,mono=lambda:0)
        self.assertTrue(cycle());self.bases["pokemon-db-basis"]=101;self.assertTrue(cycle())
        self.bases["pokemon-db-basis"]=99;self.assertFalse(cycle())
        self.bases["pokemon-db-basis"]=102;self.assertFalse(cycle())
        self.assertEqual(len(frames),2);self.assertEqual(revokes,[True])
    def test_parallel_snapshots_keep_native_barrier_and_deadline(self):
        import threading
        source={"status":"SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY",
                "source_fence_sha256":self.pins["source-fence-sha256"],"import_proof_sha256":self.pins["import-proof-sha256"]}
        topology={"status":"TOPOLOGY_VERIFIED_NO_AUTHORITY","topology_sha256":self.pins["topology-sha256"],
                  "continuity_sha256":"a"*64,"claim_sha256":self.pins["claim-sha256"],"observed_twice":True}
        rendezvous=threading.Barrier(2);completed=[];frames=[];revokes=[]
        def a(_):
            rendezvous.wait(1);completed.append("source");return source
        def b():
            rendezvous.wait(1);completed.append("topology");return topology
        def observe(pins,prior):
            self.assertCountEqual(completed,["source","topology"])
            completed.clear();return self.bases
        clock=iter([0,6.51])
        cycle=build_emitter(self.receipt,lambda _:b"x"*64,a,b,observe,frames.append,lambda:revokes.append(True),
                            wall=lambda:1000,mono=lambda:next(clock))
        self.assertFalse(cycle());self.assertCountEqual(completed,["source","topology"])
        self.assertEqual(frames,[]);self.assertEqual(revokes,[True]);self.assertFalse(cycle())
    def test_expiry_margin_refuses_even_fast_renewal(self):
        source={"status":"SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY",
                "source_fence_sha256":self.pins["source-fence-sha256"],"import_proof_sha256":self.pins["import-proof-sha256"]}
        topology={"status":"TOPOLOGY_VERIFIED_NO_AUTHORITY","topology_sha256":self.pins["topology-sha256"],
                  "continuity_sha256":"a"*64,"claim_sha256":self.pins["claim-sha256"],"observed_twice":True}
        frames=[];revokes=[];wall=iter([1000,8999,16999])
        cycle=build_emitter(self.receipt,lambda _:b"x"*64,lambda _:source,lambda:topology,
                           lambda p,prior:self.bases,frames.append,lambda:revokes.append(True),
                           wall=lambda:next(wall),mono=lambda:0)
        self.assertTrue(cycle());self.assertTrue(cycle());self.assertFalse(cycle())
        self.assertEqual(len(frames),2);self.assertEqual(revokes,[True]);self.assertFalse(cycle())
if __name__=="__main__": unittest.main()
