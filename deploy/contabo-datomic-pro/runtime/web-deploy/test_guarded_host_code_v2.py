import unittest,pathlib
from admitted_host_v2 import HOST_CODE,GUARD_MODULE,GUARDED_TOPOLOGY_SHA,GUARD_SHA,DEPLOYED_WITNESS_19S_SHA,valid_host_code
from plan_contract import sha
class GuardedHostManifest(unittest.TestCase):
 def test_exact_optional_dependency_and_no_unreviewed_extra(self):
  root=pathlib.Path(__file__).resolve().parent.parent
  self.assertEqual(sha((root/'physical_topology.py').read_bytes()),GUARDED_TOPOLOGY_SHA)
  self.assertEqual(sha((root/GUARD_MODULE).read_bytes()),GUARD_SHA)
  old={n:'a'*64 for n in HOST_CODE}
  self.assertTrue(valid_host_code(old))
  new={**old,'physical_topology.py':GUARDED_TOPOLOGY_SHA,GUARD_MODULE:GUARD_SHA,'witness_emission.py':DEPLOYED_WITNESS_19S_SHA}
  self.assertTrue(valid_host_code(new))
  for bad in ({**old,'physical_topology.py':GUARDED_TOPOLOGY_SHA},{**old,GUARD_MODULE:GUARD_SHA},{**new,GUARD_MODULE:'b'*64},{**new,'physical_topology.py':'b'*64},{**new,'witness_emission.py':'c'*64},{**new,'arbitrary.py':'d'*64}):self.assertFalse(valid_host_code(bad))
