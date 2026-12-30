import ast,base64,copy,importlib.util,pathlib,unittest
from unittest.mock import patch
import physical_topology as t
from physical_claim import witness_pins
from test_physical_topology import setup,hx
from topology_cycle_guard import TopologyCycleGuard
from topology_guard_wiring import wire_controller,wire_templates,sha,WiringRefused,OLD_TOPOLOGY_SHA,DEPLOYED_WITNESS_SHA

# No production-specific identifiers or credentials. Exact same AST composition
# as deployed 19s controller, with synthetic independent callback names.
SYNTHETIC=f"""HASHES={{'physical_topology.py':'{OLD_TOPOLOGY_SHA}','witness_emission.py':'{DEPLOYED_WITNESS_SHA}' }}
def run():
    require_code()
    import physical_topology as t,witness_emission as w
    cycle=w.build_emitter(receipt,sign,timed('local-retirement',closure),timed('topology',lambda:t.verify_local_preflight(plan,'active')),timed('native',native),timed('publish',publish),revoke)
    try:
        while True:
            elapsed.clear();seq+=1;st=time.monotonic();ok=cycle();print(ok)
            if not ok:break
    finally:
        revoke()
""".encode()

class Wiring(unittest.TestCase):
    def test_exact_AST_manifest_and_callbacks(self):
        out=wire_controller(SYNTHETIC,sha(SYNTHETIC),'a'*64,'b'*64)
        a=ast.parse(out)
        h=ast.literal_eval(a.body[0].value)
        self.assertEqual(h,{'physical_topology.py':'a'*64,'witness_emission.py':DEPLOYED_WITNESS_SHA,'topology_cycle_guard.py':'b'*64})
        self.assertIn(b'topology_guard.begin()',out);self.assertIn(b'topology_guard.finish(ok)',out)
        self.assertIn(b"timed('topology', topology_guard.observe)",out)
        self.assertIn(b"timed('local-retirement', closure)",out)
        self.assertIn(b"timed('native', native)",out)
        self.assertIn(b"timed('publish', publish)",out)
    def test_all_three_immutable_template_pins(self):
        proof=f"def main():\n    need(a=='{OLD_TOPOLOGY_SHA}' and b=='{DEPLOYED_WITNESS_SHA}')\n".encode()
        start=f"def main():\n    need(controller=='{sha(SYNTHETIC)}' and proof=='{sha(proof)}')\n    expected_hashes={{'physical_topology.py':'{OLD_TOPOLOGY_SHA}','witness_emission.py':'{DEPLOYED_WITNESS_SHA}'}}\n".encode()
        pins={"controller.py":sha(SYNTHETIC),"prove-release.py":sha(proof),"start-frozen.py":sha(start)}
        out=wire_templates(SYNTHETIC,proof,start,pins,"a"*64,"b"*64)
        self.assertIn(sha(out["controller.py"]).encode(),out["start-frozen.py"])
        self.assertIn(sha(out["prove-release.py"]).encode(),out["start-frozen.py"])
        for template in out.values():self.assertIn(b"a"*64,template);self.assertNotIn(OLD_TOPOLOGY_SHA.encode(),template)
        self.assertIn(b"b"*64,out["controller.py"]);self.assertIn(b"b"*64,out["start-frozen.py"])
        self.assertIn(DEPLOYED_WITNESS_SHA.encode(),out["prove-release.py"])
        with self.assertRaises(WiringRefused):wire_templates(SYNTHETIC,proof,start,{**pins,"start-frozen.py":"f"*64},"a"*64,"b"*64)
    def test_refuse_changed_source_or_unsafe_shape(self):
        for bad in (SYNTHETIC.replace(DEPLOYED_WITNESS_SHA.encode(),b'f'*64),SYNTHETIC.replace(b"timed('topology',lambda:t.verify_local_preflight(plan,'active'))",b"timed('topology',other)"),SYNTHETIC.replace(b'ok=cycle();',b'ok=cycle();cycle();'),SYNTHETIC.replace(b'    require_code()\n',b'')):
            with self.assertRaises(WiringRefused):wire_controller(bad,sha(bad),'a'*64,'b'*64)
        with self.assertRaises(WiringRefused):wire_controller(SYNTHETIC,'f'*64,'a'*64,'b'*64)

class DeployedWitness(unittest.TestCase):
    def setUp(self):
        fixture=pathlib.Path(__file__).with_name('test_fixtures')/'deployed_witness_emission_19s.py'
        self.assertEqual(sha(fixture.read_bytes()),DEPLOYED_WITNESS_SHA)
        spec=importlib.util.spec_from_file_location('historical_19s_witness_fixture',fixture)
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);self.w=mod
        self.plan,self.receipt,self.good=setup('active',2);self.pins=witness_pins(self.receipt)
        self.missing=copy.deepcopy(self.good);self.cid=self.plan['roles']['writer']['id']
        self.net=next(n for n in self.missing['networks'] if n['Name']=='client');del self.net['Containers'][self.cid]
        self.frames=[];self.revoked=[];self.native_calls=[];self.sources=[]
        self.patches=[patch.object(t,'read_root_claim',return_value=self.receipt),patch('mtls_material.verify_material',return_value=self.plan['transport_material_sha256']),patch('mtls_material.verify_kernel',return_value=True)]
        for p in self.patches:p.start();self.addCleanup(p.stop)
        self.guard=TopologyCycleGuard(lambda **kw:t.verify_local_preflight(self.plan,'active',**kw))
        def source(pins):
            self.sources.append(True)
            return {'status':'SOURCE_FENCED_AND_IMPORT_PARITY_VERIFIED_NO_AUTHORITY','source_fence_sha256':pins['source-fence-sha256'],'import_proof_sha256':pins['import-proof-sha256']}
        def native(pins,prior):
            self.native_calls.append(True)
            n=len(self.native_calls);return {**{k:pins[k] for k in ('pokemon-db-id','platform-db-id')},'pokemon-db-basis':100+n,'platform-db-basis':200+n}
        self.emitter=self.w.build_emitter(self.receipt,lambda _:b'x'*64,source,self.guard.observe,native,self.frames.append,lambda:self.revoked.append(True),wall=lambda:1000)
    def run_cycle(self,rows):
        self.guard.begin()
        with patch.object(t,'collect_local_inventory',side_effect=rows) as collect:
            ok=self.emitter();self.guard.finish(ok)
            return ok,collect.call_count
    def prime(self):
        self.assertEqual(self.run_cycle([self.good]*4),(True,4));self.assertIsNotNone(self.guard.previous)
    def test_exact_missing_view_recovered_once_and_witness_unchanged(self):
        self.prime()
        self.assertEqual(self.run_cycle([self.missing,self.good,self.good,self.good,self.good]),(True,5))
        self.assertEqual(len(self.frames),2);self.assertEqual(len(self.native_calls),2);self.assertEqual(len(self.sources),4)
        self.assertEqual(self.revoked,[])
        raw=base64.b64decode(self.frames[-1].split(b'"')[1]);self.assertIn(b'issued-at-ms=1000\nexpires-at-ms=20000\n',raw)
    def test_persistent_missing_revokes_without_publication(self):
        self.prime();self.assertEqual(self.run_cycle([self.missing,self.missing]),(False,2))
        self.assertEqual(len(self.frames),1);self.assertEqual(self.revoked,[True])
        with self.assertRaises(t.TopologyRefused):self.guard.begin()
    def test_extra_member_not_resampled(self):
        self.prime();self.net['Containers'][hx('e')]={'EndpointID':hx('f')}
        self.assertEqual(self.run_cycle([self.missing]),(False,1))
        self.assertEqual(len(self.frames),1);self.assertEqual(self.revoked,[True])
    def test_continuity_drift_fences_before_witness(self):
        self.prime();changed=copy.deepcopy(self.good)
        next(c for c in changed['containers'] if c['Id']==self.cid)['State']['Pid']+=1
        self.assertEqual(self.run_cycle([self.missing,changed]),(False,2));self.assertEqual(len(self.frames),1);self.assertEqual(self.revoked,[True])
