import unittest,copy
from test_physical_topology import setup_application,hx
import coherent_topology_observation as c
class Coherence(unittest.TestCase):
 def test_exact_proven_incarnation_only(self):
  plan,_,good=setup_application('active')
  k=lambda mapping:{r:(pid,'birth-tick','net-mnt','same-cgroup','same-mount') for r,(cid,pid) in mapping.items()}
  prior=c.capture(good,plan,k)
  bad=copy.deepcopy(good);node=next(x for x in bad['containers'] if x['Id']==plan['roles']['node']['id'])
  node['State'].update(Running=False,Status='exited',Pid=0)
  self.assertEqual(c.eligible(bad,plan,prior,k),('node',))
  pidzero=copy.deepcopy(good);next(x for x in pidzero['containers'] if x['Id']==node['Id'])['State']['Pid']=0
  self.assertEqual(c.eligible(pidzero,plan,prior,k),('node',))
  self.assertFalse(c.eligible(pidzero,plan,prior,lambda m:{}))
  self.assertFalse(c.eligible(bad,plan,prior,lambda m:{}))
  for mutate in (
    lambda x:x['State'].update(OOMKilled=True),
    lambda x:x['State'].update(Pid=99999),
    lambda x:x['State'].update(FinishedAt='2026-12-30T20:57:00Z'),
    lambda x:x.update(Image='sha256:'+hx('f')),
    lambda x:x.update(RestartCount=1)):
   x=copy.deepcopy(bad);mutate(next(row for row in x['containers'] if row['Id']==node['Id']))
   self.assertFalse(c.eligible(x,plan,prior,k))
  for mode in ('foreign','wrong-endpoint','wrong-network'):
   x=copy.deepcopy(bad);n=x['networks'][-1]
   if mode=='foreign':n['Containers'][hx('9')]={'EndpointID':hx('f')}
   elif mode=='wrong-endpoint':n['Containers'][node['Id']]['EndpointID']=hx('f')
   else:n['Containers'][plan['roles']['postgres']['id']]={'EndpointID':hx('f')}
   self.assertFalse(c.eligible(x,plan,prior,k))

 def test_only_keyed_collection_order_is_ignored(self):
  plan,_,good=setup_application('active')
  k=lambda mapping:{r:(pid,'birth','net','cg','mt') for r,(cid,pid) in mapping.items()}
  before=c.capture(good,plan,k);flipped=copy.deepcopy(good)
  for a in ('containers','networks','volumes'):flipped[a].reverse()
  for x in flipped['containers']:x['Mounts'].reverse()
  self.assertEqual(c.capture(flipped,plan,k),before)
  bad=copy.deepcopy(flipped);next(v for v in bad['containers'] if v['Id']==plan['roles']['node']['id'])['State']['Pid']=0
  self.assertEqual(c.eligible(bad,plan,before,k),('node',))
  for mutate,label in (
   (lambda x:x['volumes'][0].update(Driver='other'),'inventory-volumes'),
   (lambda x:x['networks'][0].update(Internal=False if x['networks'][0].get('Internal') else True),'inventory-networks'),
   (lambda x:next(v for v in x['containers'] if v['Mounts'])['Mounts'][0].update(RW='wrong'),'static-Mounts'),
   (lambda x:x['containers'][0]['Config'].update(Env=['B=2','A=1']),'static-Config')):
   x=copy.deepcopy(good);mutate(x);after=c.capture(x,plan,k)
   self.assertNotEqual(after,before);self.assertIn(label,c.mismatch_categories(before,after))
  for mutate in (lambda x:x['volumes'].append(copy.deepcopy(x['volumes'][0])),lambda x:x['networks'].append(copy.deepcopy(x['networks'][0])),lambda x:next(v for v in x['containers'] if v['Mounts'])['Mounts'].append(copy.deepcopy(next(v for v in x['containers'] if v['Mounts'])['Mounts'][0]))):
   x=copy.deepcopy(good);mutate(x)
   from holder_kernel_continuity import KernelContinuityRefused
   with self.assertRaises(KernelContinuityRefused):c.capture(x,plan,k)
