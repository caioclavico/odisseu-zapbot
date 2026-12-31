import copy,time,unittest,io,contextlib,hashlib
from unittest.mock import patch
import physical_topology as t
from test_physical_topology import setup,hx
class Membership(unittest.TestCase):
 def setUp(self):
  self.plan,self.receipt,self.good=setup("active",2)
  self.missing=copy.deepcopy(self.good)
  self.cid=self.plan['roles']['writer']['id']
  self.client=next(n for n in self.missing['networks'] if n['Name']=='client')
  del self.client['Containers'][self.cid]
  self.deadline=time.monotonic()+15.5
  self.consumed=0
  def consume():
   self.consumed+=1
   return self.consumed==1
  self.consume=consume
  self.patches=[patch.object(t,'read_root_claim',return_value=self.receipt),patch('mtls_material.verify_material',return_value=self.plan['transport_material_sha256']),patch('mtls_material.verify_kernel',return_value=True)]
  for p in self.patches:p.start();self.addCleanup(p.stop)
  with patch.object(t,'collect_local_inventory',side_effect=[self.good,self.good]):
   self.prior=t.verify_local_preflight(self.plan,'active')['holder_continuity_sha256']
 def check(self,rows,prior=True,deadline=None):
  with patch.object(t,'collect_local_inventory',side_effect=rows) as self.collect:
   return t.verify_local_preflight(self.plan,'active',prior_continuity=self.prior if prior else None,absolute_deadline=self.deadline if deadline is None else deadline,consume_resample=self.consume)
 def test_transient_omission_exact_two_fresh_pairs(self):
  result=self.check([self.missing,self.good,self.good]);self.assertEqual(self.collect.call_count,3);self.assertEqual(self.consumed,1)
  self.assertEqual(result['holder_continuity_sha256'],self.prior);self.assertTrue(result['observed_twice'])
 def test_second_observation_omitted_discards_first(self):
  result=self.check([self.good,self.missing,self.good,self.good]);self.assertTrue(result['observed_twice']);self.assertEqual(self.collect.call_count,4)
 def test_persistent_omission_fences(self):
  with self.assertRaises(t.NetworkMembershipOmission):self.check([self.missing,self.missing])
  self.assertEqual(self.collect.call_count,2);self.assertEqual(self.consumed,1)
 def test_extra_member_even_with_missing_never_retries(self):
  self.client['Containers'][hx('e')]={'EndpointID':hx('f')}
  with self.assertRaisesRegex(t.TopologyRefused,'unexpected-protected-network-member'):self.check([self.missing,self.good,self.good])
  self.assertEqual(self.collect.call_count,1);self.assertEqual(self.consumed,0)
 def test_extra_classification_sanitized_and_hard_fence(self):
  for category,cid in [('unknown-holder',hx('f')),('wrong-network',self.plan['roles']['postgres']['id']),('enrolled-runtime-disagreement',self.cid)]:
   sample=copy.deepcopy(self.good)
   net=next(n for n in sample['networks'] if n['Name']=='client')
   if category=='enrolled-runtime-disagreement':
    next(c for c in sample['containers'] if c['Id']==cid)['State']['Running']=False
   else:net['Containers'][cid]={'EndpointID':hx('e')}
   log=io.StringIO()
   with contextlib.redirect_stdout(log),self.assertRaisesRegex(t.TopologyRefused,'unexpected-protected-network-member'):
    self.check([sample,self.good,self.good])
   text=log.getvalue()
   self.assertIn(category,text);self.assertIn(hashlib.sha256(cid.encode()).hexdigest(),text);self.assertNotIn(cid,text)
   self.assertEqual(self.collect.call_count,1);self.assertEqual(self.consumed,0)
 def test_wrong_endpoint_never_retries(self):
  first=next(iter(self.client['Containers']));self.client['Containers'][first]['EndpointID']=hx('f')
  with self.assertRaises(t.TopologyRefused):self.check([self.missing,self.good,self.good])
  self.assertEqual(self.collect.call_count,1);self.assertEqual(self.consumed,0)
 def test_wrong_role_image_never_retries(self):
  next(c for c in self.missing['containers'] if c['Id']==self.cid)['Image']='sha256:'+hx('f')
  with self.assertRaises(t.TopologyRefused):self.check([self.missing,self.good,self.good])
  self.assertEqual(self.collect.call_count,1);self.assertEqual(self.consumed,0)
 def test_restart_before_omission_never_retries(self):
  next(c for c in self.missing['containers'] if c['Id']==self.cid)['State']['Pid']+=1
  with self.assertRaises(t.NetworkMembershipOmission):self.check([self.missing,self.good,self.good])
  self.assertEqual(self.collect.call_count,1);self.assertEqual(self.consumed,0)
 def test_restart_after_omission_never_authorizes(self):
  changed=copy.deepcopy(self.good);next(c for c in changed['containers'] if c['Id']==self.cid)['State']['Pid']+=1
  with self.assertRaises(t.TopologyRefused):self.check([self.missing,changed,self.good])
  self.assertEqual(self.collect.call_count,2)
 def test_no_prior_bootstrap_fences(self):
  with self.assertRaises(t.NetworkMembershipOmission):self.check([self.missing,self.good,self.good],False)
  self.assertEqual(self.collect.call_count,1);self.assertEqual(self.consumed,0)
 def test_deadline_refuses_before_collection(self):
  with self.assertRaises(t.TopologyRefused):self.check([self.missing,self.good,self.good],deadline=time.monotonic()-1)
  self.assertEqual(self.collect.call_count,0)
 def test_deadline_while_collecting_refuses_before_resample(self):
  def delayed(*a):self.deadline=0;return self.missing
  with patch.object(t,'collect_local_inventory',side_effect=lambda *a:self.missing),patch.object(t.time,'monotonic',side_effect=[0,20]):
   with self.assertRaises(t.TopologyRefused):t.verify_local_preflight(self.plan,'active',prior_continuity=self.prior,absolute_deadline=10,consume_resample=self.consume)
  self.assertEqual(self.consumed,0)
