import unittest,copy,time,types
from unittest.mock import patch,Mock
import physical_topology as t
import coherent_topology_observation as co
from test_physical_topology import setup_application,hx
from topology_cycle_guard import TopologyCycleGuard
class Preflight(unittest.TestCase):
 def setUp(self):
  self.plan,self.receipt,self.good=setup_application('active');self.bad=copy.deepcopy(self.good)
  self.cid=self.plan['roles']['node']['id']
  next(c for c in self.bad['containers'] if c['Id']==self.cid)['State'].update(Running=False,Status='exited',Pid=0)
  self.kernel=lambda m:{r:(pid,'exact-birth') for r,(cid,pid) in m.items()}
  marker=Mock();marker.lstat.return_value=types.SimpleNamespace(st_mode=0o100444,st_uid=0,st_nlink=1)
  marker.resolve.return_value=marker;marker.read_bytes.return_value=b'ODISSEU_APP_BRIDGE_V1\n'
  pp=Mock();pp.__truediv__=Mock(return_value=marker)
  for p in (patch.object(t,'read_root_claim',return_value=self.receipt),patch('mtls_material.verify_material',return_value=self.plan['transport_material_sha256']),patch('mtls_material.verify_kernel',return_value=True),patch.object(t,'Path',return_value=pp),patch.object(co,'capture',side_effect=lambda s,p:self.capture(s,p,self.kernel)),patch.object(co,'eligible',side_effect=lambda s,p,pr:self.eligible(s,p,pr,self.kernel))):
   p.start();self.addCleanup(p.stop)
 def capture(self,*a):return ORIGINAL_CAPTURE(*a)
 def eligible(self,*a):return ORIGINAL_ELIGIBLE(*a)
 def guard(self):
  return TopologyCycleGuard(lambda **kw:t.verify_local_preflight(self.plan,'active',**kw))
 def seed(self,g):
  with patch.object(t,'collect_local_inventory',side_effect=[self.good]*4):
   g.begin();g.observe();g.observe();g.finish(True)
 def test_two_fresh_complete_observations_after_proven_disagreement(self):
  g=self.guard();self.seed(g)
  with patch.object(t,'collect_local_inventory',side_effect=[self.bad,self.good,self.good,self.good,self.good]) as collect:
   g.begin();g.observe();g.observe();g.finish(True);self.assertEqual(collect.call_count,5)
 def test_persistent_and_process_drift_refused(self):
  for mode in ('persistent','drift','foreign','wrong-endpoint','no-baseline'):
   g=self.guard()
   if mode!='no-baseline':self.seed(g)
   self.kernel=(lambda m:{}) if mode=='drift' else (lambda m:{r:(pid,'exact-birth') for r,(cid,pid) in m.items()})
   bad=copy.deepcopy(self.bad)
   if mode=='foreign':bad['networks'][-1]['Containers'][hx('9')]={'EndpointID':hx('f')}
   if mode=='wrong-endpoint':bad['networks'][-1]['Containers'][self.cid]['EndpointID']=hx('f')
   with patch.object(t,'collect_local_inventory',side_effect=[bad,bad,self.good]) as collect:
    g.begin()
    with self.assertRaises(t.TopologyRefused):g.observe()
    self.assertEqual(collect.call_count,2 if mode=='persistent' else 1)
ORIGINAL_CAPTURE=co.capture
ORIGINAL_ELIGIBLE=co.eligible
