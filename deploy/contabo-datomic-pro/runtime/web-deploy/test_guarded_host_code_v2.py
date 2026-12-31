import unittest,pathlib
from admitted_host_v2 import HOST_CODE,GUARD_MODULE,GUARDED_TOPOLOGY_SHA,GUARD_SHA,DEPLOYED_WITNESS_19S_SHA,COHERENT_HOST_CODE,COHERENT_HOST_CODE_V1,valid_host_code
from plan_contract import sha
class GuardedHostManifest(unittest.TestCase):
 def test_exact_optional_dependency_and_no_unreviewed_extra(self):
  root=pathlib.Path(__file__).resolve().parent.parent
  self.assertEqual(sha((root/'test_fixtures/first_guard/physical_topology.py').read_bytes()),GUARDED_TOPOLOGY_SHA)
  self.assertEqual(sha((root/'test_fixtures/first_guard'/GUARD_MODULE).read_bytes()),GUARD_SHA)
  old={n:'a'*64 for n in HOST_CODE}
  self.assertTrue(valid_host_code(old))
  new={**old,'physical_topology.py':GUARDED_TOPOLOGY_SHA,GUARD_MODULE:GUARD_SHA,'witness_emission.py':DEPLOYED_WITNESS_19S_SHA}
  self.assertTrue(valid_host_code(new))
  for bad in ({**old,'physical_topology.py':GUARDED_TOPOLOGY_SHA},{**old,GUARD_MODULE:GUARD_SHA},{**new,GUARD_MODULE:'b'*64},{**new,'physical_topology.py':'b'*64},{**new,'witness_emission.py':'c'*64},{**new,'arbitrary.py':'d'*64}):self.assertFalse(valid_host_code(bad))

 def test_coherent_exact_four_file_closure(self):
  root=pathlib.Path(__file__).resolve().parent.parent
  self.assertTrue(all(sha((root/n).read_bytes())==v for n,v in COHERENT_HOST_CODE.items()))
  code={**{n:'a'*64 for n in HOST_CODE},'witness_emission.py':DEPLOYED_WITNESS_19S_SHA,**COHERENT_HOST_CODE}
  self.assertTrue(valid_host_code(code))
  for n in COHERENT_HOST_CODE:
   self.assertFalse(valid_host_code({k:v for k,v in code.items() if k!=n}))
   self.assertFalse(valid_host_code({**code,n:'b'*64}))
  self.assertFalse(valid_host_code({**code,'arbitrary.py':'b'*64}))

 def test_historical_coherent_closure_is_exact_not_mixed(self):
  base={**{n:'a'*64 for n in HOST_CODE},'witness_emission.py':DEPLOYED_WITNESS_19S_SHA}
  self.assertTrue(valid_host_code({**base,**COHERENT_HOST_CODE_V1}))
  self.assertTrue(valid_host_code({**base,**COHERENT_HOST_CODE}))
  for n in ('physical_topology.py','coherent_topology_observation.py'):
   self.assertFalse(valid_host_code({**base,**COHERENT_HOST_CODE,n:COHERENT_HOST_CODE_V1[n]}))
   self.assertFalse(valid_host_code({**base,**COHERENT_HOST_CODE_V1,n:COHERENT_HOST_CODE[n]}))
